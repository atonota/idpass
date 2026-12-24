use super::*;
use openidconnect::{
    AccessToken, Audience, EmptyAdditionalClaims, HttpRequest, HttpResponse, PrivateSigningKey,
    StandardClaims, SubjectIdentifier,
    core::{CoreIdToken, CoreIdTokenClaims, CoreRsaPrivateSigningKey},
    http::Response,
    url::form_urlencoded,
};
use rsa::{
    RsaPrivateKey,
    pkcs1::{EncodeRsaPrivateKey, LineEnding},
};
use std::{collections::HashMap, sync::LazyLock};

const ISSUER: &str = "https://id.example/realms/tauri";
const CLIENT: &str = "tauri-189";
const CALLBACK: &str = "dev.idpass.demo://auth/callback";

fn new_key() -> CoreRsaPrivateSigningKey {
    let rsa = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
    let pem = rsa.to_pkcs1_pem(LineEnding::LF).unwrap();
    CoreRsaPrivateSigningKey::from_pem(&pem, None).unwrap()
}
static SIGNING: LazyLock<CoreRsaPrivateSigningKey> = LazyLock::new(new_key);

fn params(url: &Url) -> HashMap<String, String> {
    assert_eq!(
        url.as_str().split('?').next().unwrap(),
        format!("{ISSUER}/protocol/openid-connect/auth")
    );
    let params: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(params["client_id"], CLIENT);
    assert_eq!(params["scope"], "openid");
    assert_eq!(params["response_type"], "code");
    assert_eq!(params["redirect_uri"], CALLBACK);
    assert_eq!(params["code_challenge_method"], "S256");
    assert!(!params.contains_key("client_secret"));
    params
}

fn provider(url: &Url, fault: &str) -> impl SyncHttpClient {
    let p = params(url);
    let now = Utc::now();
    let exp = if fault == "expired" { -1 } else { 60 };
    let token = CoreIdToken::new(
        CoreIdTokenClaims::new(
            IssuerUrl::new(
                if fault == "issuer" {
                    "https://foreign.example"
                } else {
                    ISSUER
                }
                .into(),
            )
            .unwrap(),
            vec![Audience::new(
                if fault == "audience" { "other" } else { CLIENT }.into(),
            )],
            now + chrono::Duration::seconds(exp),
            now,
            StandardClaims::new(SubjectIdentifier::new("demo".into())),
            EmptyAdditionalClaims {},
        )
        .set_nonce(Some(Nonce::new(if fault == "nonce" {
            "wrong".into()
        } else {
            p["nonce"].clone()
        })))
        .set_authorized_party(Some(ClientId::new(
            if fault == "azp" { "other" } else { CLIENT }.into(),
        ))),
        &*SIGNING,
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
        Some(&AccessToken::new("opaque".into())),
        None,
    )
    .unwrap();
    let key = if fault == "signature" {
        new_key().as_verification_key()
    } else {
        SIGNING.as_verification_key()
    };
    move |request: HttpRequest| -> Result<HttpResponse, std::io::Error> {
        let json = if request.method() == "GET" {
            assert_eq!(
                request.uri().to_string(),
                format!("{ISSUER}/protocol/openid-connect/certs")
            );
            serde_json::json!({"keys":[key]})
        } else {
            assert_eq!(
                request.uri().to_string(),
                format!("{ISSUER}/protocol/openid-connect/token")
            );
            assert_eq!(request.method(), "POST");
            let body: HashMap<_, _> = form_urlencoded::parse(request.body())
                .into_owned()
                .collect();
            assert!(!request.headers().contains_key("authorization"));
            assert!(!body.contains_key("client_secret"));
            assert_eq!(body["client_id"], CLIENT);
            assert_eq!(body["redirect_uri"], CALLBACK);
            assert_eq!(body["code"], "abc");
            assert_eq!(body["grant_type"], "authorization_code");
            let v = PkceCodeVerifier::new(body["code_verifier"].clone());
            assert_eq!(
                PkceCodeChallenge::from_code_verifier_sha256(&v).as_str(),
                p["code_challenge"]
            );
            serde_json::json!({"token_type":"Bearer","access_token":"opaque", "id_token":token.to_string()})
        };
        Ok(Response::builder()
            .header("Content-Type", "application/json")
            .body(serde_json::to_vec(&json).unwrap())
            .unwrap())
    }
}

fn no_network(_: HttpRequest) -> Result<HttpResponse, std::io::Error> {
    panic!("An invalid callback must not reach the provider")
}

fn callback(url: &Url) -> String {
    format!("{CALLBACK}?code=abc&state={}", params(url)["state"])
}

fn begin() -> (PendingLogin, Url) {
    let mut launched = None;
    let login = PendingLogin::launch(ISSUER, CLIENT, CALLBACK, |url| {
        launched = Some(Url::parse(url).unwrap());
        Ok(())
    })
    .unwrap();
    (login, launched.unwrap())
}

#[test]
fn id_189_a_system_browser_returns_a_verified_identity() {
    let (login, url) = begin();
    let account = login
        .exchange(&callback(&url), &provider(&url, ""))
        .unwrap();
    assert_eq!(
        account,
        Identity {
            issuer: ISSUER.into(),
            subject: "demo".into()
        }
    );
}

#[test]
fn id_189_b_foreign_state_and_other_deep_links_are_rejected() {
    let (login, url) = begin();
    let (_, other) = begin();
    assert_eq!(
        login.exchange(&callback(&other), &no_network),
        Err(LoginError::Callback)
    );
    let (login, _) = begin();
    assert_eq!(
        login.exchange(&callback(&url), &no_network),
        Err(LoginError::Callback)
    );
    let (login, url) = begin();
    let path = callback(&url).replace(CALLBACK, "dev.foreign.app://auth/callback");
    assert_eq!(
        login.exchange(&path, &no_network),
        Err(LoginError::Callback)
    );
    let (login, url) = begin();
    assert_eq!(
        login.exchange(&format!("{}&state=other", callback(&url)), &no_network),
        Err(LoginError::Callback)
    );
}

#[test]
fn invalid_tokens_are_rejected() {
    for fault in ["issuer", "audience", "expired", "nonce", "signature", "azp"] {
        let (login, url) = begin();
        assert_eq!(
            login.exchange(&callback(&url), &provider(&url, fault)),
            Err(LoginError::Identity),
            "{fault}"
        );
    }
}

#[test]
fn only_registered_app_links_can_start_and_stale_results_are_discarded() {
    assert!(matches!(
        PendingLogin::launch(ISSUER, CLIENT, "http://portal.example/", |_| panic!(
            "opened"
        )),
        Err(LoginError::Configuration)
    ));
    assert!(matches!(
        PendingLogin::launch(ISSUER, CLIENT, CALLBACK, |_| Err(std::io::Error::other(
            "denied"
        ))),
        Err(LoginError::Browser)
    ));
    let (mut login, url) = begin();
    login.started -= Duration::from_secs(300);
    assert_eq!(
        login.exchange(&callback(&url), &no_network),
        Err(LoginError::Callback)
    );
}
