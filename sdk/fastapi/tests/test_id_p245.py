"""IP-B33: the callback and a protected page run in separate HTTP requests.

A local Keycloak-shaped issuer signs real ID tokens. No real accounts.
"""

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
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from joserfc import jwt
from joserfc.jwk import RSAKey
from starlette.middleware.sessions import SessionMiddleware

from sdk.fastapi.login import login_router

ISSUER = "https://id.example/realms/demo"
CALLBACK = "https://app.example/idpass/callback"
COOKIE = "__Host-idpass"


class MemoryStore:
    """Stands in for a cache shared by all workers."""

    def __init__(self):
        self.items = {}

    def get(self, key):
        return self.items.get(key)

    def set(self, key, value, timeout):
        assert 0 < timeout <= 3600
        self.items[key] = value

    def delete(self, key):
        self.items.pop(key, None)


@pytest.fixture
def app_flow(monkeypatch):
    key = RSAKey.generate_key()
    key.ensure_kid()
    ctx = {"sub": "account-a"}

    async def provider(self, request):
        assert request.url.host == "id.example"
        if request.url.path.endswith("/certs"):
            return httpx.Response(200, json={"keys": [key.as_dict(private=False)]})
        params = parse_qs(request.content.decode())
        digest = hashlib.sha256(params["code_verifier"][0].encode()).digest()
        assert urlsafe_b64encode(digest).rstrip(b"=").decode() == ctx["code_challenge"]
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "sub": ctx["sub"],
            "aud": "portal",
            "iat": now,
            "exp": now + 60,
            "nonce": ctx["nonce"],
        }
        signed = jwt.encode({"alg": "RS256", "kid": key.kid}, claims, key)
        return httpx.Response(200, json={"id_token": signed, "token_type": "Bearer"})

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", provider)
    store = MemoryStore()
    router = login_router(ISSUER, "portal", CALLBACK, sessions=store)
    app = FastAPI()
    app.add_middleware(
        SessionMiddleware,
        secret_key=secrets.token_urlsafe(32),
        https_only=True,
        max_age=300,
    )
    app.include_router(router)

    @app.get("/account")
    def account(identity: dict = Depends(router.identity)):
        return identity

    def sign_in(client):
        response = client.get("/idpass/login")
        assert response.status_code == 302
        query = parse_qs(urlsplit(response.headers["location"]).query)
        ctx.update({k: v[0] for k, v in query.items()})
        return client.get(CALLBACK, params={"state": ctx["state"], "code": "demo"})

    with TestClient(app, base_url="https://app.example", follow_redirects=False) as client:
        yield client, ctx, store, sign_in


def test_next_request_recognizes_same_person(app_flow):
    client, ctx, store, sign_in = app_flow
    assert client.get("/account").status_code == 401
    result = sign_in(client)
    assert result.status_code == 200
    cookie = result.headers["set-cookie"]
    for part in (COOKIE + "=", "HttpOnly", "Secure", "Path=/", "SameSite=lax"):
        assert part in cookie
    assert "account-a" not in cookie
    # A new HTTP request with only the browser cookie finds the same person.
    page = client.get("/account")
    assert page.status_code == 200
    assert page.json() == {"iss": ISSUER, "sub": "account-a"}
    assert page.headers["cache-control"] == "no-store"
    assert len(store.items) == 1


def test_second_request_after_logout_is_rejected(app_flow):
    client, ctx, store, sign_in = app_flow
    sign_in(client)
    stolen = client.cookies[COOKIE]
    assert client.get("/account").status_code == 200
    # A cross-site GET must not end the session.
    assert client.get("/idpass/logout").status_code == 405
    out = client.post("/idpass/logout")
    assert out.status_code == 204
    assert COOKIE + '=""' in out.headers["set-cookie"]
    assert store.items == {}
    assert client.get("/account").status_code == 401
    # A copy of the old cookie no longer works after logout.
    client.cookies.set(COOKIE, stolen, domain="app.example")
    assert client.get("/account").status_code == 401


def test_new_login_replaces_old_session(app_flow):
    client, ctx, store, sign_in = app_flow
    sign_in(client)
    first = client.cookies[COOKIE]
    ctx["sub"] = "account-b"
    sign_in(client)
    assert client.cookies[COOKIE] != first
    assert client.get("/account").json()["sub"] == "account-b"
    assert all(not key.endswith(":" + first) for key in store.items)
    assert len(store.items) == 1


def test_forged_or_expired_session_is_rejected(app_flow):
    client, ctx, store, sign_in = app_flow
    client.cookies.set(COOKIE, "guess", domain="app.example")
    assert client.get("/account").status_code == 401
    sign_in(client)
    (entry,) = store.items.values()
    entry["exp"] = time.time() - 1
    assert client.get("/account").status_code == 401
    assert store.items == {}


@pytest.mark.parametrize("issuer,client_id", [(ISSUER, "other"), (ISSUER + "-b", "portal")])
def test_shared_cache_isolates_clients_and_issuers(app_flow, issuer, client_id):
    client, _, store, sign_in = app_flow
    assert sign_in(client).status_code == 200
    router = login_router(issuer, client_id, CALLBACK, sessions=store)
    other = FastAPI()
    other.include_router(router)

    @other.get("/account")
    def account(identity: dict = Depends(router.identity)):
        return identity

    with TestClient(other, base_url="https://app.example") as peer:
        peer.cookies.set(COOKIE, client.cookies[COOKIE], domain="app.example")
        assert peer.get("/account").status_code == 401
        assert peer.post("/idpass/logout").status_code == 204
    assert client.get("/account").status_code == 200


@pytest.mark.parametrize("field", ["iss", "client_id"])
def test_mismatched_cache_entry_is_rejected(app_flow, field):
    client, _, store, sign_in = app_flow
    assert sign_in(client).status_code == 200
    (entry,) = store.items.values()
    entry[field] = "other"
    assert client.get("/account").status_code == 401
