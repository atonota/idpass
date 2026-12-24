"""Settings for a confidential Keycloak client. Use before Django loads apps."""

from urllib.parse import urlsplit

from django.core.exceptions import ImproperlyConfigured


def idpass_settings(*, issuer, client_id, client_secret, callback_url, find_user):
    """Bind the issuer, callback and a server-side lookup by (issuer, subject)."""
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
            raise ImproperlyConfigured("Invalid idpass HTTPS address")
    if not client_id or not client_secret or not callable(find_user):
        raise ImproperlyConfigured("Missing idpass client or account lookup")
    endpoint = issuer + "/protocol/openid-connect"
    return {
        "AUTHENTICATION_BACKENDS": ["sdk.django.login.IdpassBackend"],
        "IDPASS_ISSUER": issuer,
        "IDPASS_CALLBACK_URL": callback_url,
        "IDPASS_FIND_USER": find_user,
        "OIDC_RP_CLIENT_ID": client_id,
        "OIDC_RP_CLIENT_SECRET": client_secret,
        "OIDC_RP_SCOPES": "openid",
        "OIDC_RP_SIGN_ALGO": "RS256",
        "OIDC_OP_AUTHORIZATION_ENDPOINT": endpoint + "/auth",
        "OIDC_OP_TOKEN_ENDPOINT": endpoint + "/token",
        "OIDC_OP_JWKS_ENDPOINT": endpoint + "/certs",
        "OIDC_OP_USER_ENDPOINT": endpoint + "/userinfo",
        "OIDC_USE_PKCE": True,
        "OIDC_PKCE_CODE_CHALLENGE_METHOD": "S256",
        "OIDC_USE_NONCE": True,
        "OIDC_TIMEOUT": 10,
        "OIDC_CREATE_USER": False,
        "SESSION_COOKIE_SECURE": True,
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "CSRF_COOKIE_SECURE": True,
    }
