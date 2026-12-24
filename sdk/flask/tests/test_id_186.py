import base64
import hashlib
import time
from secrets import token_urlsafe
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
import responses
from cachelib import SimpleCache
from cryptography.hazmat.primitives.asymmetric import rsa
from flask import Flask
from jwt.algorithms import RSAAlgorithm

from sdk.flask.login import install_idpass

ISSUER = "https://id.example/realms/flask"
CLIENT_ID = "flask-186"
CALLBACK = "https://testserver/idpass/callback"
ENDPOINT = ISSUER + "/protocol/openid-connect"


@pytest.fixture
def client():
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=token_urlsafe(48),
        SERVER_NAME="testserver",
        PREFERRED_URL_SCHEME="https",
        TESTING=True,
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    install_idpass(
        app,
        issuer=ISSUER,
        client_id=CLIENT_ID,
        client_secret=token_urlsafe(32),
        callback_url=CALLBACK,
        transaction_cache=SimpleCache(),
    )
    return app.test_client()


@pytest.fixture
def flow(client):
    response = client.get("/idpass/login")
    assert response.status_code == 302
    assert response.headers["Location"].split("?")[0] == ENDPOINT + "/auth"
    params = {k: v[0] for k, v in parse_qs(urlsplit(response.headers["Location"]).query).items()}
    assert params["client_id"] == CLIENT_ID
    assert params["response_type"] == "code"
    assert params["redirect_uri"] == CALLBACK
    assert params["code_challenge_method"] == "S256"
    assert params["nonce"] and params["state"]
    return params


@pytest.fixture(scope="module")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def provider(flow, signing_key, *, change=None):
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": "account-186",
        "iat": now,
        "exp": now + 90,
        "nonce": flow["nonce"],
        "azp": CLIENT_ID,
    }
    key = signing_key
    if change == "signature":
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    elif change:
        claims.update(change)
    signed = jwt.encode(claims, key, algorithm="RS256", headers={"kid": "test"})
    jwk = RSAAlgorithm.to_jwk(signing_key.public_key(), as_dict=True)
    responses.post(
        ENDPOINT + "/token",
        json={
            "id_token": signed,
            "access_token": "local-only",
            "token_type": "Bearer",
        },
    )
    responses.get(
        ENDPOINT + "/certs", json={"keys": [dict(jwk, kid="test", alg="RS256", use="sig")]}
    )


@responses.activate
def test_id_186_a_verified_login(client, flow, signing_key):
    provider(flow, signing_key)
    with client.session_transaction() as session:
        assert "code_verifier" not in str(session)
        assert flow["nonce"] not in str(session)
    path = "/idpass/callback?code=sample&state=" + flow["state"]
    response = client.get(path)
    assert response.status_code == 302
    assert response.headers["Location"] == "/"
    raw = responses.calls[0].request.body
    assert isinstance(raw, str)
    body = parse_qs(raw)
    assert body["grant_type"] == ["authorization_code"]
    assert body["redirect_uri"] == [CALLBACK]
    assert body["code"] == ["sample"]
    digest = hashlib.sha256(body["code_verifier"][0].encode()).digest()
    assert base64.urlsafe_b64encode(digest).decode().rstrip("=") == flow["code_challenge"]
    with client.session_transaction() as session:
        assert dict(session) == {"idpass": {"iss": ISSUER, "sub": "account-186"}}
    assert client.get(path).status_code == 400
    assert len(responses.calls) == 2


@responses.activate
@pytest.mark.parametrize(
    "query",
    [
        "state=wrong",
        "state=wrong&state={state}",
        "state={state}&code=twice",
        "state={state}&iss=foreign",
    ],
)
def test_id_186_b_wrong_state_or_ambiguous_request(client, flow, query):
    path = "/idpass/callback?code=sample&" + query.format(**flow)
    assert client.get(path).status_code == 400
    assert not responses.calls
    with client.session_transaction() as session:
        assert "idpass" not in session


@responses.activate
@pytest.mark.parametrize(
    "change",
    [
        {"iss": "https://other.example"},
        {"aud": "other"},
        {"azp": "other"},
        {"nonce": "wrong"},
        {"exp": 1},
        {"sub": ""},
        "signature",
    ],
)
def test_invalid_identity(client, flow, signing_key, change):
    provider(flow, signing_key, change=change)
    path = "/idpass/callback?code=sample&state=" + flow["state"]
    assert client.get(path).status_code == 400
    with client.session_transaction() as session:
        assert "idpass" not in session


@responses.activate
@pytest.mark.parametrize("redirect", [False, True])
def test_provider_cannot_substitute_userinfo_or_redirect_secrets(client, flow, redirect):
    if redirect:
        responses.post(
            ENDPOINT + "/token", status=307, headers={"Location": "https://other.example/collect"}
        )
    else:
        responses.post(
            ENDPOINT + "/token",
            json={
                "access_token": "local",
                "token_type": "Bearer",
                "userinfo": {"iss": ISSUER, "sub": "unverified"},
            },
        )
    path = "/idpass/callback?code=sample&state=" + flow["state"]
    assert client.get(path).status_code == 400
    assert len(responses.calls) == 1
    with client.session_transaction() as session:
        assert "idpass" not in session


@responses.activate
def test_another_browser_cannot_consume_the_callback(client, flow, signing_key):
    other = client.application.test_client()
    path = "/idpass/callback?code=sample&state=" + flow["state"]
    assert other.get(path).status_code == 400
    assert not responses.calls
    with other.session_transaction() as session:
        assert "idpass" not in session

    # The first browser still owns its cache entry and can complete login.
    provider(flow, signing_key)
    assert client.get(path).status_code == 302
    with client.session_transaction() as session:
        assert session["idpass"] == {"iss": ISSUER, "sub": "account-186"}
