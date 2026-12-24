use chrono::Utc;
use openidconnect::{
    AccessTokenHash, AuthUrl, AuthorizationCode, ClientId, CsrfToken, IssuerUrl, JsonWebKeySetUrl,
    Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, SyncHttpClient,
    TokenResponse, TokenUrl,
    core::{CoreAuthenticationFlow, CoreClient, CoreJsonWebKeySet, CoreJwsSigningAlgorithm},
    reqwest::{blocking::Client, redirect::Policy},
    url::Url,
};
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq, Eq)]
pub struct Identity {
    pub issuer: String,
    pub subject: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum LoginError {
    Configuration,
    Callback,
    Provider,
    Identity,
}

fn transport() -> Result<Client, LoginError> {
    Client::builder()
        .https_only(true)
        .redirect(Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| LoginError::Provider)
}

fn clean_url(url: &Url) -> bool {
    url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

/// Keep this single-use transaction in the application, never in the browser.
struct PendingLogin {
    issuer: IssuerUrl,
    client_id: ClientId,
    secret: openidconnect::ClientSecret,
    redirect: RedirectUrl,
    state: CsrfToken,
    nonce: Nonce,
    verifier: PkceCodeVerifier,
    started: Instant,
}

impl PendingLogin {
    fn begin(
        issuer: &str,
        client_id: &str,
        secret: &str,
        callback: &str,
    ) -> Result<(Self, Url), LoginError> {
        let issuer = IssuerUrl::new(issuer.into()).map_err(|_| LoginError::Configuration)?;
        let redirect = RedirectUrl::new(callback.into()).map_err(|_| LoginError::Configuration)?;
        if !clean_url(issuer.url())
            || issuer.url().scheme() != "https"
            || issuer.ends_with('/')
            || client_id.is_empty()
            || !clean_url(redirect.url())
            || secret.is_empty()
            || redirect.url().scheme() != "https"
        {
            return Err(LoginError::Configuration);
        }
        let client_id = ClientId::new(client_id.into());
        let authorization = AuthUrl::new(format!("{issuer}/protocol/openid-connect/auth"))
            .map_err(|_| LoginError::Configuration)?;
        let client = CoreClient::new(
            client_id.clone(),
            issuer.clone(),
            CoreJsonWebKeySet::default(),
        )
        .set_auth_uri(authorization)
        .set_redirect_uri(redirect.clone());
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let (url, state, nonce) = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .set_pkce_challenge(challenge)
            .url();
        Ok((
            Self {
                issuer,
                client_id,
                secret: openidconnect::ClientSecret::new(secret.into()),
                redirect,
                state,
                nonce,
                verifier,
                started: Instant::now(),
            },
            url,
        ))
    }

    fn code(&self, callback: &str) -> Result<AuthorizationCode, LoginError> {
        if self.started.elapsed() >= Duration::from_secs(300)
            || callback.split_once('?').map(|(url, _)| url) != Some(self.redirect.as_str())
            || callback.contains('#')
        {
            return Err(LoginError::Callback);
        }
        let url = Url::parse(callback).map_err(|_| LoginError::Callback)?;
        let mut code = None;
        let mut state = None;
        let mut issuer = None;
        for (key, value) in url.query_pairs() {
            match key.as_ref() {
                "code" if code.is_none() && !value.is_empty() => code = Some(value),
                "state" if state.is_none() => state = Some(value),
                "iss" if issuer.is_none() => issuer = Some(value),
                "code" | "state" | "iss" | "error" => return Err(LoginError::Callback),
                _ => {}
            }
        }
        if state.as_deref() != Some(self.state.secret())
            || issuer.is_some_and(|v| v != self.issuer.as_str())
        {
            return Err(LoginError::Callback);
        }
        Ok(AuthorizationCode::new(
            code.ok_or(LoginError::Callback)?.into_owned(),
        ))
    }

    fn exchange(self, callback: &str, http: &impl SyncHttpClient) -> Result<Identity, LoginError> {
        let code = self.code(callback)?;
        let endpoint = format!("{}/protocol/openid-connect", self.issuer);
        let certs = JsonWebKeySetUrl::new(format!("{endpoint}/certs"))
            .map_err(|_| LoginError::Configuration)?;
        let token_url =
            TokenUrl::new(format!("{endpoint}/token")).map_err(|_| LoginError::Configuration)?;
        let keys = CoreJsonWebKeySet::fetch(&certs, http).map_err(|_| LoginError::Provider)?;
        let client = CoreClient::new(self.client_id.clone(), self.issuer, keys)
            .set_client_secret(self.secret)
            .set_redirect_uri(self.redirect)
            .set_token_uri(token_url);
        let tokens = client
            .exchange_code(code)
            .set_pkce_verifier(self.verifier)
            .request(http)
            .map_err(|_| LoginError::Provider)?;
        let token = tokens.id_token().ok_or(LoginError::Identity)?;
        let verifier = client
            .id_token_verifier()
            .set_allowed_algs([CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256]);
        let claims = token
            .claims(&verifier, &self.nonce)
            .map_err(|_| LoginError::Identity)?;
        if claims.subject().is_empty()
            || claims.audiences().len() != 1
            || claims
                .authorized_party()
                .is_some_and(|azp| azp != &self.client_id)
            || claims.issue_time() > Utc::now() + chrono::Duration::seconds(30)
        {
            return Err(LoginError::Identity);
        }
        if let Some(expected) = claims.access_token_hash() {
            let actual = AccessTokenHash::from_token(
                tokens.access_token(),
                token.signing_alg().map_err(|_| LoginError::Identity)?,
                token
                    .signing_key(&verifier)
                    .map_err(|_| LoginError::Identity)?,
            )
            .map_err(|_| LoginError::Identity)?;
            if actual != *expected {
                return Err(LoginError::Identity);
            }
        }
        Ok(Identity {
            issuer: claims.issuer().to_string(),
            subject: claims.subject().to_string(),
        })
    }
}

/// One value per browser session. Keep it in the server-side session store.
/// On success, replace the previous store key and Secure, HttpOnly, SameSite=Lax cookie with id().
pub struct Session {
    id: CsrfToken,
    pending: Option<PendingLogin>,
    identity: Option<Identity>,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            id: CsrfToken::new_random_len(32),
            pending: None,
            identity: None,
        }
    }
}

impl Session {
    pub fn id(&self) -> &str {
        self.id.secret()
    }

    pub fn identity(&self) -> Option<&Identity> {
        self.identity.as_ref()
    }

    pub fn login(
        &mut self,
        issuer: &str,
        client_id: &str,
        secret: &str,
        callback: &str,
    ) -> Result<Url, LoginError> {
        let (attempt, url) = PendingLogin::begin(issuer, client_id, secret, callback)?;
        self.pending = Some(attempt);
        Ok(url)
    }

    /// Use a blocking worker. Supply the registered origin and the actual callback path and query.
    pub fn callback(&mut self, url: &str) -> Result<(), LoginError> {
        self.complete(url, &transport()?)
    }

    fn complete(&mut self, url: &str, http: &impl SyncHttpClient) -> Result<(), LoginError> {
        let identity = self
            .pending
            .take()
            .ok_or(LoginError::Callback)?
            .exchange(url, http)?;
        self.id = CsrfToken::new_random_len(32);
        self.identity = Some(identity);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
