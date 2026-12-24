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

const ISSUER: &str = "https://id.example/realms/rust";
const CLIENT: &str = "rust-201";
const CALLBACK: &str = "https://portal.example/idpass/callback";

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
            assert!(
                request.headers()["authorization"]
                    .to_str()
                    .unwrap()
                    .starts_with("Basic ")
            );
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

fn begin() -> (Session, Url) {
    let mut session = Session::default();
    let url = session
        .login(ISSUER, CLIENT, "test-only", CALLBACK)
        .unwrap();
    (session, url)
}

#[test]
fn id_201_a_verified_identity_rotates_only_once() {
    let (mut session, url) = begin();
    let prior = session.id().to_owned();
    session
        .complete(&callback(&url), &provider(&url, ""))
        .unwrap();
    assert_ne!(prior, session.id());
    assert_eq!(
        session.identity(),
        Some(&Identity {
            issuer: ISSUER.into(),
            subject: "demo".into()
        })
    );
    assert_eq!(
        session.complete(&callback(&url), &no_network),
        Err(LoginError::Callback)
    );
}

#[test]
fn id_201_b_invalid_callback_never_opens_a_session() {
    for suffix in [
        "wrong",
        "{state}&state=wrong",
        "{state}&code=other",
        "{state}&iss=other",
        "{state}#part",
    ] {
        let (mut session, url) = begin();
        let path = format!(
            "{CALLBACK}?code=abc&state={}",
            suffix.replace("{state}", &params(&url)["state"])
        );
        assert_eq!(
            session.complete(&path, &no_network),
            Err(LoginError::Callback)
        );
        assert!(session.identity().is_none());
    }
}

#[test]
fn invalid_tokens_leave_the_session_unchanged() {
    for fault in ["issuer", "audience", "expired", "nonce", "signature", "azp"] {
        let (mut session, url) = begin();
        let prior = session.id().to_owned();
        assert_eq!(
            session.complete(&callback(&url), &provider(&url, fault)),
            Err(LoginError::Identity),
            "{fault}"
        );
        assert!(session.identity().is_none());
        assert_eq!(prior, session.id());
    }
}

#[test]
fn an_unregistered_origin_or_stale_attempt_is_rejected_before_exchange() {
    let (mut session, url) = begin();
    let foreign = callback(&url).replace("portal.example", "other.example");
    assert_eq!(
        session.complete(&foreign, &no_network),
        Err(LoginError::Callback)
    );
    let (mut session, url) = begin();
    session.pending.as_mut().unwrap().started -= Duration::from_secs(300);
    assert_eq!(
        session.complete(&callback(&url), &no_network),
        Err(LoginError::Callback)
    );
}
