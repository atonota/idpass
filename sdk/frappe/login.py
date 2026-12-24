"""Copy this module into the installed Frappe 16 app as idpass_cloud/login.py.
Install Authlib 1.10 and joserfc in the bench environment. Use its httpx client.

Register its HTTPS /api/method/idpass_cloud.login.callback URL as a public client.
Set site_config.idpass to issuer, client_id, redirect_uri and users, a
server-owned {issuer: {subject: "enabled Frappe user"}} mapping. Start with
/api/method/idpass_cloud.login.start. Redis 6.2+ atomically consumes each attempt.
For single sign-out, submit a browser form with the Frappe csrf_token via POST to
/api/method/idpass_cloud.login.sign_out and confirm on Keycloak. The ordinary
Frappe logout remains local. Cancelling at Keycloak leaves its session active.
"""

import json
import re
import secrets
from urllib.parse import urlencode, urlsplit

import frappe
from authlib.common.errors import AuthlibBaseError
from authlib.integrations.httpx_client import OAuth2Client
from authlib.oidc.core import CodeIDToken
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet
from werkzeug.utils import redirect

_COOKIE = "__Host-idpass-login"


def _settings():
    settings = frappe.conf["idpass"]
    for url in (settings["issuer"], settings["redirect_uri"]):
        parsed = urlsplit(url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.query
            or parsed.fragment
            or parsed.geturl() != url
        ):
            raise ValueError("HTTPS adresi gerekli.")
    if not settings["client_id"] or settings["issuer"].endswith("/"):
        raise ValueError("Uygulama ayarları geçersiz.")
    return settings


def _client(cfg):
    return OAuth2Client(
        cfg["client_id"],
        redirect_uri=cfg["redirect_uri"],
        scope="openid",
        code_challenge_method="S256",
        token_endpoint_auth_method="none",
        timeout=10,
        follow_redirects=False,
    )


def _key(handle):
    return frappe.cache.make_key("idpass:login:" + handle)


@frappe.whitelist(allow_guest=True, methods=["GET"])
def start():
    """Keep the verifier on the server and an opaque handle in the browser."""
    cfg = _settings()
    handle = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    with _client(cfg) as client:
        location, state = client.create_authorization_url(
            cfg["issuer"] + "/protocol/openid-connect/auth",
            nonce=nonce,
            code_verifier=verifier,
        )
    pending = json.dumps(
        [state, nonce, verifier, cfg["issuer"], cfg["client_id"], cfg["redirect_uri"]]
    )
    if not frappe.cache.set(_key(handle), pending, ex=300, nx=True):
        raise frappe.AuthenticationError
    frappe.local.cookie_manager.set_cookie(
        _COOKIE, handle, httponly=True, secure=True, samesite="Lax", max_age=300
    )
    frappe.response.update(type="redirect", location=location)


def _subject(cfg, code, verifier, nonce):
    endpoint = cfg["issuer"] + "/protocol/openid-connect"
    with _client(cfg) as client:
        token = client.fetch_token(
            endpoint + "/token",
            grant_type="authorization_code",
            code=code,
            code_verifier=verifier,
        )
        response = client.request("GET", endpoint + "/certs", withhold_token=True)
        response.raise_for_status()
        keys = KeySet.import_key_set(response.json())
    decoded = jwt.decode(token["id_token"], keys, algorithms=["RS256"])
    claims = CodeIDToken(
        decoded.claims,
        decoded.header,
        options={"iss": {"value": cfg["issuer"]}},
        params={
            "client_id": cfg["client_id"],
            "nonce": nonce,
            "access_token": token["access_token"],
        },
    )
    claims.validate(leeway=0)
    subject = claims["sub"]
    if not isinstance(subject, str) or not subject.strip():
        raise ValueError
    return subject


@frappe.whitelist(allow_guest=True, methods=["GET"])
def callback():
    """Link by verified issuer and subject only. Never trust a returned email."""
    cfg = _settings()
    args = frappe.request.args
    handle = frappe.request.cookies.get(_COOKIE, "")
    if (
        not re.fullmatch(r"[a-zA-Z0-9_-]{43}", handle)
        or frappe.request.base_url != cfg["redirect_uri"]
        or any(len(args.getlist(k)) != 1 or not args[k] for k in ("code", "state"))
        or "error" in args
        or args.getlist("iss") not in ([], [cfg["issuer"]])
    ):
        raise frappe.AuthenticationError
    pending = frappe.cache.getdel(_key(handle))
    # Frappe 16 delete_cookie omits Secure, so browsers ignore it for __Host-.
    frappe.local.cookie_manager.set_cookie(
        _COOKIE, "", expires=0, max_age=0, secure=True, httponly=True, samesite="Lax"
    )
    if not pending:
        raise frappe.AuthenticationError
    try:
        state, nonce, verifier, issuer, client_id, uri = json.loads(pending)
        if (issuer, client_id, uri) != (
            cfg["issuer"],
            cfg["client_id"],
            cfg["redirect_uri"],
        ) or not secrets.compare_digest(state, args["state"]):
            raise ValueError
        subject = _subject(cfg, args["code"], verifier, nonce)
        user = cfg["users"][issuer][subject]
    except (AuthlibBaseError, JoseError, ValueError, TypeError, KeyError):
        raise frappe.AuthenticationError from None
    if (
        not isinstance(user, str)
        or not user
        or user.strip() != user
        or user.casefold() in ("guest", "administrator")
        or frappe.db.get_value("User", user, "enabled") != 1
    ):
        raise frappe.AuthenticationError
    frappe.local.login_manager.login_as(user)
    frappe.response.update(type="redirect", location="/app")


@frappe.whitelist(allow_guest=False, methods=["POST"])
def sign_out():
    """End this Frappe session and ask Keycloak to confirm browser sign-out."""
    # Frappe 16 can skip its default check before the first page issues a token.
    expected = frappe.session.data.csrf_token
    supplied = frappe.request.headers.get(
        "X-Frappe-CSRF-Token"
    ) or frappe.request.form.get("csrf_token")
    if (
        not expected
        or not supplied
        or not secrets.compare_digest(expected.encode(), supplied.encode())
    ):
        raise frappe.CSRFTokenError
    cfg = _settings()
    query = urlencode({"client_id": cfg["client_id"]})
    target = cfg["issuer"] + "/protocol/openid-connect/logout?" + query
    frappe.local.login_manager.logout()
    # Never forward the form body, a token or a caller-controlled return URL.
    response = redirect(target, code=303)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response
