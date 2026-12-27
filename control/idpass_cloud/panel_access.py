"""Let a customer's own panel server act for a signed-in person, on a short list of endpoints.

A panel on another site cannot use the Frappe cookie of this site. Its server sends the person's own
access token instead: `Authorization: Bearer <token>`. The token never goes to a browser.

The token only says who the person is. Every endpoint still checks the organization itself, with
the same rules as for a cookie session. The panel server gets no right of its own.

The hook works only on PATHS and only with the site setting "idpass_panel_access":

    {"issuer": "https://<login address>/realms/<realm>",
     "audience": "identity-console",
     "clients": ["<Keycloak client of the panel server>"]}

"issuer" must be the realm in which people sign in to this site: the token subject is looked up in
"User Social Login". Without the setting, or with a broken one, every token is refused.

Payment, plan, key and closing endpoints are deliberately not in PATHS.
"""

from __future__ import annotations

import json
import re
import threading
import time
import urllib.parse
import urllib.request
from collections.abc import Mapping

try:  # Frappe is only present on a real site. The core logic runs without it.
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None

SETTING = "idpass_panel_access"
SETTING_FIELDS = {"issuer", "audience", "clients"}
PATHS = frozenset(
    "/api/method/idpass_cloud." + name
    for name in (
        "organizations.create_organization",
        "console.organizations",
        "console.applications",
        "applications.register",
        "applications.application",
        "callbacks.add",
        "team.invite",
        "team.invitations",
        "usage.summary",
    )
)
KEYCLOAK_PROVIDER = "keycloak"
SYSTEM_USERS = frozenset({"", "Guest", "Administrator"})
SUBJECT = re.compile(r"^[A-Za-z0-9._~-]{1,255}$")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")
MAX_TOKEN_LENGTH = 8192
MAX_LIFETIME_SECONDS = 3600
LEEWAY = 30
KEY_TTL_SECONDS = 600
KEY_RETRY_SECONDS = 30
# A short outage of the issuer must not lock out people whose key is already known.
KEY_STALE_SECONDS = 3600
KEY_WAIT_SECONDS = 1
MAX_KEY_BYTES = 256 * 1024
FETCH_TIMEOUT = 5


class TokenRefused(Exception):
    """The message is a fixed word without token content."""


class KeysUnavailable(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _fetch_json(url: str) -> object:
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.build_opener(_NoRedirect()).open(request, timeout=FETCH_TIMEOUT) as response:
        body = response.read(MAX_KEY_BYTES + 1)
    if len(body) > MAX_KEY_BYTES:
        raise ValueError("key set too large")
    return json.loads(body)


class KeySet:
    """Signing keys of one issuer.

    An unknown key id reads the set again at most every 30 seconds. A failed read also waits that long:
    a request needs no valid token to get here, so it must not hold a worker for the network each time.
    A key that is already known stays usable for at most one hour while the set cannot be read.
    """

    def __init__(self, fetch=_fetch_json, clock=time.monotonic):
        self._fetch = fetch
        self._clock = clock
        self._lock = threading.Lock()
        self._sets: dict = {}
        self._failed_at: dict = {}

    def key(self, issuer: str, kid: object):
        if not isinstance(kid, str) or not kid:
            raise TokenRefused("unknown_key")
        now = self._clock()
        fetched_at, keys = self._sets.get(issuer, (None, {}))
        age = None if fetched_at is None else now - fetched_at
        known = kid in keys and age < KEY_STALE_SECONDS
        if known and age < KEY_TTL_SECONDS:
            return keys[kid]
        if age is not None and kid not in keys and age < KEY_RETRY_SECONDS:
            raise TokenRefused("unknown_key")
        # A known key never waits behind another request's network read. Any other key waits shortly, so a
        # stranger's key id cannot hold a worker for long.
        if not self._lock.acquire(timeout=0 if known else KEY_WAIT_SECONDS):
            if known:
                return keys[kid]
            raise KeysUnavailable("signing keys are being read")
        try:
            keys = self._fresh(issuer, kid)
        except KeysUnavailable:
            if known:
                return keys[kid]
            raise
        finally:
            self._lock.release()
        if kid not in keys:
            raise TokenRefused("unknown_key")
        return keys[kid]

    def _fresh(self, issuer: str, kid: str) -> dict:
        """The caller holds the lock. Another request may have read the set or failed meanwhile."""
        now = self._clock()
        fetched_at, keys = self._sets.get(issuer, (None, {}))
        if fetched_at is not None:
            age = now - fetched_at
            if age < (KEY_TTL_SECONDS if kid in keys else KEY_RETRY_SECONDS):
                return keys
        failed_at = self._failed_at.get(issuer)
        if failed_at is not None and now - failed_at < KEY_RETRY_SECONDS:
            raise KeysUnavailable("signing keys unavailable")
        try:
            keys = self._read(issuer)
        except KeysUnavailable:
            self._failed_at[issuer] = self._clock()
            raise
        self._failed_at.pop(issuer, None)
        self._sets[issuer] = (now, keys)
        return keys

    def _read(self, issuer: str) -> dict:
        import jwt

        try:
            body = self._fetch(issuer + "/protocol/openid-connect/certs")
            rows = body["keys"]
            return {
                row["kid"]: jwt.PyJWK(row, algorithm="RS256").key
                for row in rows
                if row.get("kty") == "RSA" and row.get("use", "sig") == "sig" and row.get("alg", "RS256") == "RS256"
            }
        except Exception as error:
            raise KeysUnavailable("signing keys unavailable") from error


def _checked_settings(config: object) -> tuple[str, str, frozenset]:
    refused = TokenRefused("not_configured")
    if not isinstance(config, Mapping) or set(config) != SETTING_FIELDS:
        raise refused
    issuer, audience, clients = config["issuer"], config["audience"], config["clients"]
    if not isinstance(issuer, str) or not issuer.isascii() or any(ch.isspace() for ch in issuer):
        raise refused
    address = urllib.parse.urlsplit(issuer)
    if (
        address.scheme != "https"
        or not address.hostname
        or address.username is not None
        or address.query
        or address.fragment
        or issuer.endswith("/")
    ):
        raise refused
    if not isinstance(audience, str) or not NAME.fullmatch(audience):
        raise refused
    if (
        not isinstance(clients, (list, tuple))
        or not clients
        or not all(isinstance(client, str) and NAME.fullmatch(client) for client in clients)
    ):
        raise refused
    return issuer, audience, frozenset(clients)


def verified_subject(token: object, config: object, keys: KeySet) -> str:
    """Return the person's subject, or raise TokenRefused. KeysUnavailable means "try again later"."""
    import jwt

    issuer, audience, clients = _checked_settings(config)
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_LENGTH:
        raise TokenRefused("malformed")
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256":
            raise TokenRefused("wrong_algorithm")
        claims = jwt.decode(
            token,
            keys.key(issuer, header.get("kid")),
            algorithms=["RS256"],
            issuer=issuer,
            audience=audience,
            leeway=LEEWAY,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except jwt.PyJWTError:
        raise TokenRefused("invalid") from None
    # The token must be made for this service alone. A token for two services could be replayed here.
    if claims["aud"] not in (audience, [audience]):
        raise TokenRefused("wrong_audience")
    if claims.get("azp") not in clients:
        raise TokenRefused("wrong_client")
    if claims.get("typ") != "Bearer":
        raise TokenRefused("wrong_type")
    if claims["exp"] - claims["iat"] > MAX_LIFETIME_SECONDS:
        raise TokenRefused("too_long")
    subject = claims["sub"]
    if not isinstance(subject, str) or not SUBJECT.fullmatch(subject) or subject in (".", ".."):
        raise TokenRefused("wrong_subject")
    return subject


def _linked_user(f, subject: str) -> str | None:
    user = f.db.get_value(
        "User Social Login",
        {"parenttype": "User", "provider": KEYCLOAK_PROVIDER, "userid": subject},
        "parent",
    )
    if not isinstance(user, str) or user in SYSTEM_USERS:
        return None
    return user if f.db.get_value("User", user, "enabled") else None


def authenticate(f, keys: KeySet) -> None:
    request = getattr(f.local, "request", None)
    if request is None or request.method == "OPTIONS" or request.path not in PATHS:
        return
    scheme, _, token = (f.get_request_header("Authorization") or "").partition(" ")
    if scheme.lower() != "bearer":
        return
    if f.session.user not in ("", "Guest"):
        f.throw("İstek hem oturum hem erişim anahtarı taşıyamaz", f.AuthenticationError)
    if f.form_dict.get("cmd"):
        f.throw("İstekte izin verilmeyen alan var", f.AuthenticationError)
    try:
        subject = verified_subject(token.strip(), f.conf.get(SETTING), keys)
    except KeysUnavailable:
        from .outage import temporary_failure

        temporary_failure(f, "Erişim anahtarı şu anda denetlenemiyor. Biraz sonra yeniden deneyin")
    except TokenRefused:
        f.throw("Erişim anahtarı doğrulanamadı", f.AuthenticationError)
    user = _linked_user(f, subject)
    if user is None:
        # The caller may show "open your account first". The answer names nobody.
        f.local.response["idpass_error"] = "account_missing"
        f.throw("Bu kişinin burada etkin hesabı yok", f.PermissionError)
    # set_user empties form_dict. Keep the request fields.
    form_dict = f.local.form_dict
    f.set_user(user)
    f.local.form_dict = form_dict


_KEYS = KeySet()


def validate() -> None:
    """Frappe auth hook."""
    authenticate(_frappe, _KEYS)
