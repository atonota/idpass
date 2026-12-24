"""Use the Frappe API boundary and an in-process test issuer with a real RSA key."""

import hashlib
import importlib.util
import sys
import time
from base64 import urlsafe_b64encode
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

try:
    import httpx2 as httpx
except ImportError:
    import httpx
import pytest
from joserfc import jwt
from joserfc.jwk import RSAKey
from werkzeug.datastructures import MultiDict

ISSUER = "https://id.example/realms/demo"
CALLBACK = "https://site.example/api/method/idpass_cloud.login.callback"


@pytest.fixture
def flow(monkeypatch):
    cache = {}
    cookies = {}
    key = RSAKey.generate_key()
    key.ensure_kid()
    ctx = {"claims": {}, "key": key, "exchanges": 0}

    def save(key, value, *, ex, nx):
        assert ex == 300 and nx
        cache[key] = value
        return True

    def set_cookie(name, value, **options):
        assert (
            options["secure"] and options["httponly"] and options["samesite"] == "Lax"
        )
        if value:
            cookies[name] = value
        else:
            ctx["expired"] = (name, options)
            cookies.pop(name, None)

    def provider(self, request):
        assert request.url.host == "id.example"
        if request.url.path.endswith("/certs"):
            assert "Authorization" not in request.headers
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
            "aud": "frappe",
            "iat": now,
            "exp": now + 60,
            "nonce": ctx["nonce"],
            "email": "administrator@example.com",
        }
        claims.update(ctx["claims"])
        signed = jwt.encode({"alg": "RS256", "kid": key.kid}, claims, ctx["key"])
        return httpx.Response(
            200,
            json={"id_token": signed, "access_token": "unused", "token_type": "Bearer"},
        )

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", provider)
    cookie_manager = SimpleNamespace(
        set_cookie=set_cookie, delete_cookie=lambda name: cookies.pop(name, None)
    )
    local = SimpleNamespace(login_manager=Mock(), cookie_manager=cookie_manager)

    def whitelist(**kwargs):
        def register(fn):
            ctx.setdefault("routes", {})[fn.__name__] = kwargs
            return fn

        return register

    frappe = SimpleNamespace(
        whitelist=whitelist,
        AuthenticationError=PermissionError,
        CSRFTokenError=PermissionError,
        session=SimpleNamespace(data=SimpleNamespace(csrf_token="test-csrf")),
        conf={
            "idpass": {
                "issuer": ISSUER,
                "client_id": "frappe",
                "redirect_uri": CALLBACK,
                "users": {ISSUER: {"account-a": "user@example.com"}},
            }
        },
        request=SimpleNamespace(
            cookies=cookies, base_url=CALLBACK, headers={}, form=MultiDict()
        ),
        db=SimpleNamespace(get_value=Mock(return_value=1)),
        local=local,
        response={},
        cache=SimpleNamespace(
            make_key=lambda x: x, set=save, getdel=lambda k: cache.pop(k, None)
        ),
    )
    monkeypatch.setitem(sys.modules, "frappe", frappe)
    spec = importlib.util.spec_from_file_location(
        "example_login", Path(__file__).parents[1] / "login.py"
    )
    login = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(login)
    login.start()
    target = urlsplit(frappe.response["location"])
    assert target.path == "/realms/demo/protocol/openid-connect/auth"
    ctx.update({k: v[0] for k, v in parse_qs(target.query).items()})
    assert ctx["code_challenge_method"] == "S256"
    assert ctx["redirect_uri"] == CALLBACK
    assert ctx["response_type"] == "code"
    frappe.request.args = MultiDict({"code": "demo", "state": ctx["state"]})
    return login, frappe, ctx


def test_linked_user_only(flow):
    login, frappe, ctx = flow
    login.callback()
    frappe.local.login_manager.login_as.assert_called_once_with("user@example.com")
    assert frappe.response["location"] == "/app"
    name, options = ctx["expired"]
    assert name == "__Host-idpass-login"
    assert options["expires"] == 0 and options["max_age"] == 0
    with pytest.raises(PermissionError):
        login.callback()
    assert ctx["exchanges"] == 1


def test_state_is_bound_to_the_browser(flow):
    login, frappe, ctx = flow
    frappe.request.args = MultiDict({"code": "demo", "state": "wrong"})
    with pytest.raises(PermissionError):
        login.callback()
    assert ctx["exchanges"] == 0
    frappe.local.login_manager.login_as.assert_not_called()


@pytest.mark.parametrize(
    "change",
    [
        {"iss": "https://other.example"},
        {"aud": "other"},
        {"exp": 1},
        {"nonce": "wrong"},
        {"sub": "unknown"},
        {"azp": "other"},
        "wrong-key",
        "disabled",
    ],
)
def test_invalid_identity_never_opens_local_session(flow, change):
    login, frappe, ctx = flow
    if change == "wrong-key":
        ctx["key"] = RSAKey.generate_key()
    elif change == "disabled":
        frappe.db.get_value.return_value = 0
    else:
        ctx["claims"] = change
    with pytest.raises(PermissionError):
        login.callback()
    frappe.local.login_manager.login_as.assert_not_called()


def test_explicit_sign_out_hands_the_browser_to_keycloak(flow):
    login, frappe, ctx = flow
    assert ctx["routes"]["sign_out"] == {"allow_guest": False, "methods": ["POST"]}
    frappe.request.args["next"] = "https://wrong.invalid/"
    frappe.conf["idpass"]["client_id"] = "frappe&post_logout_redirect_uri=bad"
    frappe.request.form["csrf_token"] = "test-csrf"
    response = login.sign_out()
    frappe.local.login_manager.logout.assert_called_once_with()
    assert response.status_code == 303
    target = urlsplit(response.location)
    assert (target.scheme, target.netloc, target.path) == (
        "https",
        "id.example",
        "/realms/demo/protocol/openid-connect/logout",
    )
    assert parse_qs(target.query) == {
        "client_id": ["frappe&post_logout_redirect_uri=bad"]
    }
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Referrer-Policy"] == "no-referrer"


def test_sign_out_rejects_an_untrusted_issuer(flow):
    login, frappe, _ = flow
    frappe.request.headers["X-Frappe-CSRF-Token"] = "test-csrf"
    frappe.conf["idpass"]["issuer"] = "http://wrong.invalid/"
    with pytest.raises(ValueError):
        login.sign_out()
    frappe.local.login_manager.logout.assert_not_called()


@pytest.mark.parametrize(
    "saved,supplied",
    [(None, None), (None, "token"), ("token", None), ("token", "wrong")],
)
def test_sign_out_requires_valid_csrf_even_before_desk_boot(flow, saved, supplied):
    login, frappe, _ = flow
    frappe.session.data.csrf_token = saved
    if supplied:
        frappe.request.form["csrf_token"] = supplied
    with pytest.raises(frappe.CSRFTokenError):
        login.sign_out()
    frappe.local.login_manager.logout.assert_not_called()
