"""Install idpass login on a Flask application with a shared server-side cache."""

from urllib.parse import urlsplit

from authlib.common.errors import AuthlibBaseError
from authlib.integrations.flask_client import OAuth
from authlib.oidc.core import UserInfo
from flask import Blueprint, abort, redirect, request, session
from joserfc.errors import JoseError
from requests import RequestException


def install_idpass(app, *, issuer, client_id, client_secret, callback_url, transaction_cache):
    """Install /idpass/login and /idpass/callback. Use a cache shared by all workers."""
    for address in (issuer, callback_url):
        url = urlsplit(address)
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username is not None
            or url.query
            or url.fragment
            or address.endswith("/")
        ):
            raise ValueError("Invalid idpass HTTPS address")
    if urlsplit(callback_url).path != "/idpass/callback":
        raise ValueError("Register /idpass/callback with the provider")
    if not client_id or not client_secret or not transaction_cache or not app.secret_key:
        raise ValueError("Missing idpass client, cache or session key")
    if (
        not app.config["SESSION_COOKIE_SECURE"]
        or not app.config["SESSION_COOKIE_HTTPONLY"]
        or app.config["SESSION_COOKIE_SAMESITE"] != "Lax"
    ):
        raise ValueError("Set session cookies to Secure, HttpOnly and SameSite=Lax")

    endpoint = issuer + "/protocol/openid-connect"
    oauth = OAuth(app, cache=transaction_cache)
    client = oauth.register(
        "idpass",
        client_id=client_id,
        client_secret=client_secret,
        issuer=issuer,
        authorize_url=endpoint + "/auth",
        access_token_url=endpoint + "/token",
        jwks_uri=endpoint + "/certs",
        id_token_signing_alg_values_supported=["RS256"],
        client_kwargs={"scope": "openid", "code_challenge_method": "S256", "default_timeout": 10},
    )
    client.framework.expires_in = 300
    routes = Blueprint("idpass", __name__, url_prefix="/idpass")

    @routes.before_request
    def registered_host():
        if not request.is_secure or request.host_url != callback_url.removesuffix(
            "idpass/callback"
        ):
            abort(400)

    @routes.after_request
    def prevent_caching(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @routes.get("/login")
    def login():
        return client.authorize_redirect(callback_url)

    @routes.get("/callback")
    def callback():
        args = request.args
        if (
            "error" in args
            or any(len(args.getlist(k)) != 1 or not args[k] for k in ("code", "state"))
            or args.getlist("iss") not in ([], [issuer])
        ):
            abort(400)
        try:
            token = client.authorize_access_token(leeway=0, allow_redirects=False)
        except (AuthlibBaseError, JoseError, RequestException, ValueError, KeyError, TypeError):
            abort(400)
        claims = token.get("userinfo")
        # Only Authlib's verified ID token can create an identity. Ignore an
        # unverified "userinfo" field returned by the token endpoint.
        if (
            not token.get("id_token")
            or not isinstance(claims, UserInfo)
            or claims.get("iss") != issuer
            or claims.get("aud") not in (client_id, [client_id])
            or claims.get("azp", client_id) != client_id
            or not isinstance(claims.get("sub"), str)
            or not claims["sub"]
        ):
            abort(400)
        session.clear()
        session["idpass"] = {"iss": issuer, "sub": claims["sub"]}
        regenerate = getattr(app.session_interface, "regenerate", None)
        if regenerate:
            regenerate(session)
        return redirect("/")

    app.register_blueprint(routes)
