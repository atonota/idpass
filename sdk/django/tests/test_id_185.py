import base64
import hashlib
import time
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
import responses
from cryptography.hazmat.primitives.asymmetric import rsa
from django.contrib.auth import SESSION_KEY
from django.test import Client
from jwt.algorithms import RSAAlgorithm

ISSUER = "https://id.example/realms/django"
CLIENT_ID = "django-185"
CALLBACK = "https://testserver/idpass/callback"
ENDPOINT = ISSUER + "/protocol/openid-connect"


@pytest.fixture
def client(db, django_user_model):
    django_user_model.objects.create_user(username="demo")
    return Client()


def get(client, path):
    return client.get(path, secure=True)


@pytest.fixture
def flow(client):
    response = get(client, "/idpass/login")
    assert response.status_code == 302
    assert response["Location"].split("?")[0] == ENDPOINT + "/auth"
    params = {k: v[0] for k, v in parse_qs(urlsplit(response["Location"]).query).items()}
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
        "sub": "account-185",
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
def test_id_185_a_verified_login(client, flow, signing_key):
    provider(flow, signing_key)
    original = client.session.session_key
    path = "/idpass/callback?code=sample&state=" + flow["state"]
    response = get(client, path)
    assert response.status_code == 302
    assert response["Location"] == "/"
    raw = responses.calls[0].request.body
    assert isinstance(raw, str)
    body = parse_qs(raw)
    assert body["grant_type"] == ["authorization_code"]
    assert body["redirect_uri"] == [CALLBACK]
    assert body["code"] == ["sample"]
    digest = hashlib.sha256(body["code_verifier"][0].encode()).digest()
    assert base64.urlsafe_b64encode(digest).decode().rstrip("=") == flow["code_challenge"]
    assert client.session.session_key != original
    assert response.wsgi_request.user.get_username() == "demo"
    assert SESSION_KEY in client.session
    assert "oidc_access_token" not in client.session
    assert "oidc_id_token" not in client.session
    assert get(client, path).status_code == 400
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
def test_id_185_b_wrong_state_or_ambiguous_request(client, flow, query):
    path = "/idpass/callback?code=sample&" + query.format(**flow)
    assert get(client, path).status_code == 400
    assert not responses.calls
    assert SESSION_KEY not in client.session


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
        {"sub": "unlinked"},
    ],
)
def test_invalid_identity(client, flow, signing_key, change):
    provider(flow, signing_key, change=change)
    path = "/idpass/callback?code=sample&state=" + flow["state"]
    assert get(client, path).status_code == 400
    assert SESSION_KEY not in client.session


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
    assert get(client, path).status_code == 400
    assert len(responses.calls) == 1
    assert SESSION_KEY not in client.session


@responses.activate
def test_inactive_linked_account_cannot_log_in(client, django_user_model, flow, signing_key):
    django_user_model.objects.filter(username="demo").update(is_active=False)
    provider(flow, signing_key)
    path = "/idpass/callback?code=sample&state=" + flow["state"]
    assert get(client, path).status_code == 400
    assert len(responses.calls) == 2
    assert SESSION_KEY not in client.session
