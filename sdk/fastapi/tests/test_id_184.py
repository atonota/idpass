"""A local Keycloak-shaped issuer signs real ID tokens. No login credentials."""

import hashlib
import secrets
import time
from base64 import urlsafe_b64encode
from urllib.parse import parse_qs, urlsplit

try:
    import httpx2 as httpx
except ImportError:
    import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from joserfc import jwt
from joserfc.jwk import RSAKey
from starlette.middleware.sessions import SessionMiddleware

from sdk.fastapi.login import login_router

ISSUER = "https://id.example/realms/demo"
CALLBACK = "https://app.example/idpass/callback"


@pytest.fixture
def flow(monkeypatch):
    key = RSAKey.generate_key()
    key.ensure_kid()
    ctx = {"claims": {}, "exchanges": 0, "key": key}

    async def provider(self, request):
        assert request.url.host == "id.example"
        if request.url.path.endswith("/certs"):
            return httpx.Response(200, json={"keys": [key.as_dict(private=False)]})
        assert request.url.path.endswith("/token")
        params = parse_qs(request.content.decode())
        assert params["code"] == ["demo"]
        assert params["redirect_uri"] == [CALLBACK]
        digest = hashlib.sha256(params["code_verifier"][0].encode()).digest()
        assert urlsafe_b64encode(digest).rstrip(b"=").decode() == ctx["code_challenge"]
        ctx["exchanges"] += 1
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "sub": "account-a",
            "aud": "portal",
            "iat": now,
            "exp": now + 60,
            "nonce": ctx["nonce"],
            "email": "private@example.com",
        }
        claims.update(ctx["claims"])
        signed = jwt.encode({"alg": "RS256", "kid": key.kid}, claims, ctx["key"])
        return httpx.Response(
            200,
            json={"id_token": signed, "access_token": "unused", "token_type": "Bearer"},
        )

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", provider)
    app = FastAPI()
    app.add_middleware(
        SessionMiddleware,
        secret_key=secrets.token_urlsafe(32),
        https_only=True,
        max_age=300,
    )
    app.include_router(login_router(ISSUER, "portal", CALLBACK))

    @app.get("/check")
    def check(request: Request):
        return {
            "identity": getattr(request.state, "idpass", None),
            "session": request.session,
        }

    with TestClient(
        app, base_url="https://app.example", follow_redirects=False
    ) as client:
        response = client.get("/idpass/login")
        assert response.status_code == 302
        target = urlsplit(response.headers["location"])
        assert target.path == "/realms/demo/protocol/openid-connect/auth"
        ctx.update({k: v[0] for k, v in parse_qs(target.query).items()})
        assert ctx["code_challenge_method"] == "S256"
        assert ctx["redirect_uri"] == CALLBACK
        assert ctx["response_type"] == "code"
        yield client, ctx


def test_login_is_request_scoped(flow):
    client, ctx = flow
    params = {"state": ctx["state"], "code": "demo"}
    result = client.get(CALLBACK, params=params)
    assert result.status_code == 200
    assert result.json() == {"iss": ISSUER, "sub": "account-a"}
    assert client.get("/check").json() == {"identity": None, "session": {}}
    assert client.get(CALLBACK, params=params).status_code == 400
    assert ctx["exchanges"] == 1


def test_invalid_state_is_rejected_before_exchange(flow):
    client, ctx = flow
    assert (
        client.get(CALLBACK, params={"code": "demo", "state": "wrong"}).status_code
        == 400
    )
    assert ctx["exchanges"] == 0


@pytest.mark.parametrize(
    "change",
    [
        {"iss": "https://other.example"},
        {"exp": 1},
        {"nonce": "wrong"},
        {"aud": "other"},
        {"sub": ""},
        {"azp": "other"},
        "wrong-key",
    ],
)
def test_untrusted_id_token_is_rejected(flow, change):
    client, ctx = flow
    if change == "wrong-key":
        ctx["key"] = RSAKey.generate_key()
    else:
        ctx["claims"] = change
    result = client.get(CALLBACK, params={"code": "demo", "state": ctx["state"]})
    assert result.status_code == 400
    assert "private" not in result.text
    assert client.get("/check").json()["identity"] is None


def test_callback_must_use_registered_origin(flow):
    client, ctx = flow
    result = client.get(
        CALLBACK,
        params={"state": ctx["state"], "code": "demo"},
        headers={"Host": "alternate.example"},
    )
    assert result.status_code == 400
    assert ctx["exchanges"] == 0
