"""ID-146: Keep test applications apart from live applications.

Every API key and every application belongs to exactly one environment: "test" or "live".
Both environments are read from the server records. The key text itself is never trusted for
this, so a key named "idp_live_..." does not become a live key.

A key only connects to an application of the same organization and the same environment.
A test key with a live application is refused. Each environment has its own Keycloak realm
(identity area). The client is looked up only in the realm of that environment, so a test key
can never reach live users. Live settings are never copied to the test environment.

Only a SHA-256 hash of the key is looked up. The key itself is not stored or returned.

ID-P271: The organization owner issues, inspects, rotates and closes management keys.
The secret key value is returned only once at creation or rotation, never stored in
plaintext and never readable again. Replacing a key closes the old one immediately.

Standalone use: connection_for(), issue_key(), list_keys(), rotate_key() and revoke_key()
take injected dependencies.
Production use: connection(), create_key(), keys(), rotate() and revoke() wire Frappe.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass

try:  # Frappe is only present on a real site. The core logic runs without it.
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    from contextlib import nullcontext as _allow_record

    _frappe = None
    BACKEND_ERRORS = (LookupError, OSError, RuntimeError, TypeError, ValueError)
else:
    from .records import BACKEND_ERRORS, _allow_record

ORGANIZATION_DOCTYPE = "Idpass Organization"
API_KEY_DOCTYPE = "Idpass API Key"
APPLICATION_DOCTYPE = "Idpass Application"
ENVIRONMENTS = ("test", "live")
ALLOWED_FIELDS = frozenset({"client_id"})
ISSUE_FIELDS = frozenset({"organization", "environment"})
KEY_TARGET_FIELDS = frozenset({"organization", "key_id"})
LIST_KEY_FIELDS = frozenset({"organization", "key_id"})
API_KEY = re.compile(r"^idp_[A-Za-z0-9_-]{24,200}$")
KEY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,139}$")
CLIENT_ID = re.compile(r"^idpass-[0-9a-f]{32}$")
ORGANIZATION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,139}$")
REALM_NAME = re.compile(r"^[A-Za-z0-9._-]{1,255}$")
HASH = re.compile(r"^[0-9a-f]{64}$")
KEY_ATTEMPTS = 5


class ConnectionRefused(Exception):
    """Base error. The message is safe to show to the caller."""


class InvalidRequest(ConnectionRefused):
    pass


class InvalidKey(ConnectionRefused):
    pass


class NotFound(ConnectionRefused):
    pass


class EnvironmentMismatch(ConnectionRefused):
    pass


class Unavailable(ConnectionRefused):
    pass


class NotSignedIn(ConnectionRefused):
    pass


class PermissionDenied(ConnectionRefused):
    pass


class Conflict(ConnectionRefused):
    pass


class SaveFailed(ConnectionRefused):
    pass


class ConfigError(Exception):
    """The server's environment settings are wrong. Nothing is connected."""


@dataclass(frozen=True)
class Realm:
    base_url: str
    realm: str

    @property
    def issuer(self) -> str:
        return f"{self.base_url}/realms/{urllib.parse.quote(self.realm, safe='')}"


def _clean_base(value: object) -> str:
    if not isinstance(value, str):
        raise ConfigError("Keycloak adresi eksik")
    invalid = ConfigError("Keycloak adresi geçersiz")
    if not value.isascii() or any(ch.isspace() or ord(ch)<32 for ch in value):
        raise invalid
    try:
        parts = urllib.parse.urlsplit(value)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise invalid from None
    if not host or parts.netloc.endswith(":") or port == 0 or "@" in parts.netloc:
        raise invalid
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) for label in host.split(".")):
        raise invalid
    if parts.scheme != "https" and not (parts.scheme == "http" and host in ("localhost", "127.0.0.1")):
        raise ConfigError("Keycloak adresi HTTPS olmalı")
    if "?" in value or "#" in value or "//" in parts.path:
        raise invalid
    path = parts.path.rstrip("/")
    if any(not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]*", part) for part in path.split("/")[1:]):
        raise invalid
    default = 443 if parts.scheme == "https" else 80
    port_text = "" if port in (None, default) else f":{port}"
    return f"{parts.scheme}://{host}{port_text}{path}"


def load_realms(config: object) -> dict:
    """Read {"test": {"url", "realm"}, "live": {"url", "realm"}}. Both must differ."""
    if not isinstance(config, Mapping) or set(config) != set(ENVIRONMENTS):
        raise ConfigError("Ortam ayarları eksik")
    realms = {}
    for environment in ENVIRONMENTS:
        item = config[environment]
        if not isinstance(item, Mapping):
            raise ConfigError("Ortam ayarları eksik")
        name = item.get("realm")
        if not isinstance(name, str) or name in (".", "..") or not REALM_NAME.fullmatch(name):
            raise ConfigError("Keycloak alanı geçersiz")
        realms[environment] = Realm(_clean_base(item.get("url")), name)
    if realms["test"].issuer == realms["live"].issuer:
        # One shared realm would let a test key see live users.
        raise ConfigError("Deneme ve canlı ortam aynı kimlik alanını kullanamaz")
    return realms


def hash_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("ascii")).hexdigest()


def connection_for(
    api_key: object, body: object, *, keys, applications, realms: Mapping, directory
) -> dict:
    """Return the Keycloak connection for one application, only inside the key's environment.

    keys.find_key(key_hash) -> {key_hash, organization, environment, enabled} | None
    applications.find_application(client_id) -> {client_id, organization, environment} | None
    realms -> {"test": Realm, "live": Realm}   from load_realms()
    directory.client_exists(realm: Realm, client_id) -> bool
    """
    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    if set(body) - ALLOWED_FIELDS:
        # An environment or realm in the request is never used.
        raise InvalidRequest("İstekte izin verilmeyen alan var")
    client_id = body.get("client_id")
    if not isinstance(client_id, str) or not CLIENT_ID.fullmatch(client_id):
        raise InvalidRequest("Uygulama numarası geçersiz")

    bad_key = InvalidKey("Anahtar geçersiz")
    if not isinstance(api_key, str) or not API_KEY.fullmatch(api_key):
        raise bad_key
    key_hash = hash_key(api_key)
    try:
        key = keys.find_key(key_hash)
    except BACKEND_ERRORS:
        raise Unavailable("Bağlantı şu anda doğrulanamıyor") from None
    if (
        not isinstance(key, Mapping)
        or not isinstance(key.get("key_hash"), str)
        or not hmac.compare_digest(key["key_hash"], key_hash)
        or key.get("enabled") not in (True, 1)
        or not isinstance(key.get("organization"), str)
        or not ORGANIZATION_ID.fullmatch(key["organization"])
        or key.get("environment") not in ENVIRONMENTS
    ):
        raise bad_key
    organization = key["organization"]
    environment = key["environment"]

    missing = NotFound("Uygulama bulunamadı")
    try:
        application = applications.find_application(client_id)
    except BACKEND_ERRORS:
        raise Unavailable("Bağlantı şu anda doğrulanamıyor") from None
    # Another organization's application looks the same as a missing one.
    if (
        not isinstance(application, Mapping)
        or application.get("client_id") != client_id
        or application.get("organization") != organization
    ):
        raise missing
    if application.get("environment") not in ENVIRONMENTS:
        raise Unavailable("Uygulamanın ortamı belirsiz")
    if application["environment"] != environment:
        if environment == "test":
            raise EnvironmentMismatch("Deneme anahtarı canlı uygulamaya bağlanamaz")
        raise EnvironmentMismatch("Canlı anahtar deneme uygulamasına bağlanamaz")

    realm = realms.get(environment) if isinstance(realms, Mapping) else None
    other = (
        realms.get("live" if environment == "test" else "test")
        if isinstance(realms, Mapping)
        else None
    )
    if (
        not isinstance(realm, Realm)
        or not isinstance(other, Realm)
        or realm.issuer == other.issuer
    ):
        raise Unavailable("Ortam ayarları eksik")

    try:
        exists = directory.client_exists(realm, client_id)
    except BACKEND_ERRORS:
        raise Unavailable("Bağlantı şu anda doğrulanamıyor") from None
    if exists is not True:
        raise missing

    return {"environment": environment, "issuer": realm.issuer, "client_id": client_id}


def _default_api_key() -> str:
    return "idp_" + secrets.token_urlsafe(32)


def _exact_fields(body: object, allowed: frozenset) -> Mapping:
    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    if set(body) != allowed:
        raise InvalidRequest("İstekte izin verilmeyen ya da eksik alan var")
    return body


def _clean_organization(value: object) -> str:
    if (
        not isinstance(value, str)
        or not ORGANIZATION_ID.fullmatch(value)
        or value != value.strip()
    ):
        raise InvalidRequest("Kurum numarası geçersiz")
    return value


def _clean_key_id(value: object) -> str:
    if (
        not isinstance(value, str)
        or not KEY_ID.fullmatch(value)
        or API_KEY.fullmatch(value)
        or HASH.fullmatch(value)
    ):
        raise InvalidRequest("Anahtar numarası geçersiz")
    return value


def _valid_stored_key_id(value: object) -> str:
    if (
        not isinstance(value, str)
        or not KEY_ID.fullmatch(value)
        or API_KEY.fullmatch(value)
        or HASH.fullmatch(value)
    ):
        raise SaveFailed("Anahtar bilgisi doğrulanamadı")
    return value


def _session_user(session) -> str:
    from .team import NotSignedIn as TeamNotSignedIn

    try:
        user = session.current_user()
    except NotSignedIn:
        raise
    except (TeamNotSignedIn, *BACKEND_ERRORS):
        raise NotSignedIn("Oturum doğrulanamadı") from None
    if not isinstance(user, str) or user.strip() in ("", "Guest"):
        raise NotSignedIn("Oturum doğrulanamadı")
    return user


def _require_owner(session, access, keys, organization: str, *, write: bool) -> str:
    user = _session_user(session)
    denied = PermissionDenied("Kurum anahtarlarını yalnız kurum sahibi yönetebilir")
    lock = getattr(keys, "lock_organization", None) if write else None
    try:
        allowed = access.is_owner(user, organization) is True
        if allowed and lock is not None:
            allowed = lock(organization) is True and access.is_owner(user, organization) is True
    except BACKEND_ERRORS:
        raise denied from None
    if not allowed:
        raise denied
    return user


def _mint_key(keys, token, *, exclude_hash: str | None = None) -> tuple[str, str]:
    for _ in range(KEY_ATTEMPTS):
        candidate = token()
        if not isinstance(candidate, str) or not API_KEY.fullmatch(candidate):
            raise SaveFailed("Anahtar üretilemedi")
        digest = hash_key(candidate)
        if exclude_hash is not None and hmac.compare_digest(digest, exclude_hash):
            continue
        try:
            existing = keys.find_key(digest)
        except BACKEND_ERRORS:
            raise SaveFailed("Anahtar üretilemedi") from None
        if existing is None:
            return candidate, digest
    raise SaveFailed("Anahtar üretilemedi")


def _clean_key_summary(row: object, organization: str) -> dict:
    if not isinstance(row, Mapping) or row.get("organization") != organization:
        raise SaveFailed("Anahtar listesi okunamadı")
    key_id = _valid_stored_key_id(row.get("key_id"))
    environment = row.get("environment")
    enabled = row.get("enabled")
    if environment not in ENVIRONMENTS or enabled not in (True, False, 0, 1):
        raise SaveFailed("Anahtar listesi okunamadı")
    return {
        "key_id": key_id,
        "environment": environment,
        "enabled": bool(enabled),
    }


def issue_key(
    body: object, *, session, access, keys, token=_default_api_key
) -> dict:
    """Create one active management key for an organization and return its secret once."""
    body = _exact_fields(body, ISSUE_FIELDS)
    organization = _clean_organization(body.get("organization"))
    environment = body.get("environment")
    if environment not in ENVIRONMENTS:
        raise InvalidRequest("Anahtar ortamı geçersiz")

    _require_owner(session, access, keys, organization, write=True)
    raw_key, digest = _mint_key(keys, token)

    try:
        record = keys.create_key(
            organization=organization, environment=environment, key_hash=digest
        )
        saved = keys.find_key(digest)
    except BACKEND_ERRORS:
        raise SaveFailed("Anahtar kaydedilemedi") from None
    if (
        not isinstance(record, Mapping)
        or record.get("organization") != organization
        or record.get("environment") != environment
        or record.get("enabled") not in (True, 1)
        or not isinstance(saved, Mapping)
        or not isinstance(saved.get("key_hash"), str)
        or not hmac.compare_digest(saved["key_hash"], digest)
        or saved.get("organization") != organization
        or saved.get("environment") != environment
        or saved.get("enabled") not in (True, 1)
    ):
        raise SaveFailed("Anahtar kaydedilemedi")
    key_id = _valid_stored_key_id(record.get("key_id"))
    return {
        "key_id": key_id,
        "organization": organization,
        "environment": environment,
        "api_key": raw_key,
        "enabled": True,
    }


def rotate_key(
    body: object, *, session, access, keys, token=_default_api_key
) -> dict:
    """Replace an active organization key with a new one and close the old key."""
    body = _exact_fields(body, KEY_TARGET_FIELDS)
    organization = _clean_organization(body.get("organization"))
    key_id = _clean_key_id(body.get("key_id"))

    _require_owner(session, access, keys, organization, write=True)

    try:
        current = keys.get_key(organization, key_id)
    except BACKEND_ERRORS:
        raise SaveFailed("Anahtar bilgisi okunamadı") from None
    if (
        not isinstance(current, Mapping)
        or current.get("organization") != organization
        or current.get("key_id") != key_id
    ):
        raise NotFound("Anahtar bulunamadı")
    environment = current.get("environment")
    if environment not in ENVIRONMENTS:
        raise SaveFailed("Anahtar bilgisi okunamadı")
    if current.get("enabled") not in (True, 1):
        raise Conflict("Kapalı anahtar değiştirilemez")
    old_hash = current.get("key_hash") if isinstance(current.get("key_hash"), str) else None

    raw_key, digest = _mint_key(keys, token, exclude_hash=old_hash)
    try:
        record = keys.replace_key(
            organization=organization, key_id=key_id, key_hash=digest
        )
        old_after = keys.get_key(organization, key_id)
        new_saved = keys.find_key(digest)
        old_saved = keys.find_key(old_hash) if old_hash and HASH.fullmatch(old_hash) else None
    except Conflict:
        raise
    except BACKEND_ERRORS:
        raise SaveFailed("Anahtar değiştirilemedi") from None

    if (
        not isinstance(record, Mapping)
        or record.get("organization") != organization
        or record.get("environment") != environment
        or record.get("revoked_key_id") != key_id
        or record.get("enabled") not in (True, 1)
        or not isinstance(old_after, Mapping)
        or old_after.get("enabled") not in (False, 0)
        or (isinstance(old_saved, Mapping) and old_saved.get("enabled") not in (False, 0))
        or not isinstance(new_saved, Mapping)
        or not isinstance(new_saved.get("key_hash"), str)
        or not hmac.compare_digest(new_saved["key_hash"], digest)
        or new_saved.get("organization") != organization
        or new_saved.get("environment") != environment
        or new_saved.get("enabled") not in (True, 1)
    ):
        raise SaveFailed("Anahtar değiştirilemedi")
    new_key_id = _valid_stored_key_id(record.get("key_id"))
    if new_key_id == key_id:
        raise SaveFailed("Anahtar değiştirilemedi")
    return {
        "organization": organization,
        "environment": environment,
        "revoked_key_id": key_id,
        "key_id": new_key_id,
        "api_key": raw_key,
        "enabled": True,
    }


def revoke_key(body: object, *, session, access, keys) -> dict:
    """Close an organization management key so it can no longer connect."""
    body = _exact_fields(body, KEY_TARGET_FIELDS)
    organization = _clean_organization(body.get("organization"))
    key_id = _clean_key_id(body.get("key_id"))

    _require_owner(session, access, keys, organization, write=True)

    try:
        current = keys.get_key(organization, key_id)
    except BACKEND_ERRORS:
        raise SaveFailed("Anahtar bilgisi okunamadı") from None
    if (
        not isinstance(current, Mapping)
        or current.get("organization") != organization
        or current.get("key_id") != key_id
    ):
        raise NotFound("Anahtar bulunamadı")
    environment = current.get("environment")
    if environment not in ENVIRONMENTS:
        raise SaveFailed("Anahtar bilgisi okunamadı")

    try:
        disabled = keys.disable_key(organization=organization, key_id=key_id)
        after = keys.get_key(organization, key_id)
    except BACKEND_ERRORS:
        raise SaveFailed("Anahtar kapatılamadı") from None
    if (
        disabled is not True
        or not isinstance(after, Mapping)
        or after.get("enabled") not in (False, 0)
    ):
        raise SaveFailed("Anahtar kapatılamadı")
    return {
        "organization": organization,
        "key_id": key_id,
        "environment": environment,
        "enabled": False,
    }


def list_keys(body: object, *, session, access, keys) -> dict:
    """List key metadata for an organization. Secret values and hashes are never returned."""
    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    if set(body) - LIST_KEY_FIELDS or "organization" not in body:
        raise InvalidRequest("İstekte izin verilmeyen ya da eksik alan var")
    organization = _clean_organization(body.get("organization"))
    target_id = _clean_key_id(body["key_id"]) if "key_id" in body else None

    _require_owner(session, access, keys, organization, write=False)

    if target_id is not None:
        try:
            row = keys.get_key(organization, target_id)
        except BACKEND_ERRORS:
            raise SaveFailed("Anahtar listesi okunamadı") from None
        if row is None:
            raise NotFound("Anahtar bulunamadı")
        return {
            "organization": organization,
            "keys": [_clean_key_summary(row, organization)],
        }

    try:
        rows = keys.list_keys(organization)
    except BACKEND_ERRORS:
        raise SaveFailed("Anahtar listesi okunamadı") from None
    if not isinstance(rows, (list, tuple)):
        raise SaveFailed("Anahtar listesi okunamadı")
    items = []
    seen = set()
    for row in rows:
        item = _clean_key_summary(row, organization)
        if item["key_id"] in seen:
            raise SaveFailed("Anahtar listesi okunamadı")
        seen.add(item["key_id"])
        items.append(item)
    return {"organization": organization, "keys": items}


def _require_frappe(module):
    module = module if module is not None else _frappe
    if module is None:
        raise RuntimeError("Frappe bulunamadı")
    return module


class FrappeKeyStore:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def lock_organization(self, organization: str) -> bool:
        found = self._frappe.db.get_value(
            ORGANIZATION_DOCTYPE, organization, "name", for_update=True
        )
        return found == organization

    def find_key(self, key_hash: str):
        if not HASH.fullmatch(key_hash):
            return None
        return self._frappe.db.get_value(
            API_KEY_DOCTYPE,
            {"key_hash": key_hash},
            ["key_hash", "organization", "environment", "enabled"],
            as_dict=True,
        )

    def get_key(self, organization: str, key_id: str, *, for_update: bool = False):
        row = self._frappe.db.get_value(
            API_KEY_DOCTYPE,
            {"name": key_id, "organization": organization},
            ["name", "organization", "environment", "key_hash", "enabled"],
            as_dict=True,
            for_update=for_update,
        )
        if not row:
            return None
        return {
            "key_id": row.get("name"),
            "organization": row.get("organization"),
            "environment": row.get("environment"),
            "key_hash": row.get("key_hash"),
            "enabled": row.get("enabled"),
        }

    def list_keys(self, organization: str) -> list:
        rows = self._frappe.get_all(
            API_KEY_DOCTYPE,
            filters={"organization": organization},
            fields=["name", "organization", "environment", "enabled"],
            order_by="creation asc",
        )
        return [
            {
                "key_id": row.get("name"),
                "organization": row.get("organization"),
                "environment": row.get("environment"),
                "enabled": row.get("enabled"),
            }
            for row in rows
        ]

    def create_key(self, *, organization: str, environment: str, key_hash: str) -> dict:
        if not HASH.fullmatch(key_hash):
            raise ValueError("key_hash")
        doc = self._frappe.get_doc(
            {
                "doctype": API_KEY_DOCTYPE,
                "organization": organization,
                "environment": environment,
                "key_hash": key_hash,
                "enabled": 1,
            }
        )
        with _allow_record(doc):
            doc.insert(ignore_permissions=True)
        return {
            "key_id": doc.name,
            "organization": doc.get("organization"),
            "environment": doc.get("environment"),
            "enabled": bool(doc.get("enabled")),
        }

    def disable_key(self, *, organization: str, key_id: str) -> bool:
        row = self.get_key(organization, key_id, for_update=True)
        if not row:
            return False
        if row.get("enabled") in (True, 1):
            self._frappe.db.set_value(API_KEY_DOCTYPE, key_id, "enabled", 0)
        return self._frappe.db.get_value(API_KEY_DOCTYPE, key_id, "enabled") in (False, 0)

    def replace_key(self, *, organization: str, key_id: str, key_hash: str) -> dict:
        if not HASH.fullmatch(key_hash):
            raise ValueError("key_hash")
        old = self.get_key(organization, key_id, for_update=True)
        if not old:
            raise LookupError("api_key")
        if old.get("enabled") not in (True, 1):
            raise Conflict("Kapalı anahtar değiştirilemez")
        created = self.create_key(
            organization=organization,
            environment=old["environment"],
            key_hash=key_hash,
        )
        try:
            self._frappe.db.set_value(API_KEY_DOCTYPE, key_id, "enabled", 0)
            if self._frappe.db.get_value(API_KEY_DOCTYPE, key_id, "enabled") not in (
                False,
                0,
            ):
                raise RuntimeError("disable failed")
        except Exception:
            self._frappe.db.set_value(API_KEY_DOCTYPE, created["key_id"], "enabled", 0)
            raise
        return {
            "key_id": created["key_id"],
            "revoked_key_id": key_id,
            "organization": organization,
            "environment": created["environment"],
            "enabled": created["enabled"],
        }


class FrappeApplicationStore:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def find_application(self, client_id: str):
        return self._frappe.db.get_value(
            APPLICATION_DOCTYPE,
            {"client_id": client_id},
            ["client_id", "organization", "environment"],
            as_dict=True,
        )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class KeycloakRealmDirectory:
    """Looks a client up with the admin account of that same realm only."""

    def __init__(self, credentials: Mapping, *, timeout: float = 10.0, opener=None):
        # credentials: {issuer: (admin_client_id, admin_secret)}, one entry per realm.
        self._credentials = dict(credentials)
        self._timeout = timeout
        self._open = (opener or urllib.request.build_opener(_NoRedirect)).open

    def _json(self, request):
        with self._open(request, timeout=self._timeout) as response:
            if response.status != 200:
                raise RuntimeError("Keycloak yanıtı geçersiz")
            return json.loads(response.read())

    def client_exists(self, realm: Realm, client_id: str) -> bool:
        admin = self._credentials.get(realm.issuer)
        if not admin:
            raise RuntimeError("Keycloak yönetim bilgisi eksik")
        admin_id, admin_secret = admin
        form = urllib.parse.urlencode(
            {
                "grant_type": "client_credentials",
                "client_id": admin_id,
                "client_secret": admin_secret,
                # Link kc-admin-api to each lookup client. Keycloak 26.8 requires it for admin reads.
                "scope": "kc-admin-api",
            }
        ).encode()
        token = self._json(
            urllib.request.Request(
                realm.issuer + "/protocol/openid-connect/token",
                data=form,
                method="POST",
            )
        )
        access = token.get("access_token") if isinstance(token, Mapping) else None
        if not isinstance(access, str) or not access:
            raise RuntimeError("Keycloak token alınamadı")
        query = urllib.parse.urlencode({"clientId": client_id, "search": "false"})
        url = f"{realm.base_url}/admin/realms/{urllib.parse.quote(realm.realm, safe='')}/clients?{query}"
        found = self._json(
            urllib.request.Request(url, headers={"Authorization": "Bearer " + access})
        )
        if not isinstance(found, list):
            raise TypeError("Keycloak yanıtı geçersiz")
        return (
            sum(
                1
                for item in found
                if isinstance(item, Mapping) and item.get("clientId") == client_id
            )
            == 1
        )


def realms_from_frappe(frappe_module=None):
    """Read idpass_environments from site_config. Returns (realms, directory)."""
    config = _require_frappe(frappe_module).conf.get("idpass_environments")
    realms = load_realms(config)
    credentials = {}
    for environment, realm in realms.items():
        item = config[environment]
        admin_id, secret = item.get("admin_client_id"), item.get("admin_client_secret")
        if not admin_id or not secret:
            raise ConfigError("Keycloak yönetim bilgisi eksik")
        credentials[realm.issuer] = (admin_id, secret)
    return realms, KeycloakRealmDirectory(credentials)


def _key_endpoint(fn):
    if _frappe is None:
        return fn
    # The caller proves itself with the API key, not with a Frappe session.
    return _frappe.whitelist(allow_guest=True, methods=["POST"])(fn)


def _session_endpoint(methods):
    def wrap(fn):
        if _frappe is None:
            return fn
        return _frappe.whitelist(methods=methods)(fn)

    return wrap


def _call_owner_key_action(fn, body):
    from .team import FrappeSessionUser, FrappeTeamAccess

    body.pop("cmd", None)
    f = _require_frappe(None)
    try:
        return fn(
            body,
            session=FrappeSessionUser(f),
            access=FrappeTeamAccess(f),
            keys=FrappeKeyStore(f),
        )
    except (NotSignedIn, PermissionDenied) as error:
        f.throw(str(error), f.PermissionError)
    except NotFound as error:
        f.throw(str(error), f.DoesNotExistError)
    except ConnectionRefused as error:
        f.throw(str(error), f.ValidationError)


@_key_endpoint
def connection(**body):
    """Frappe endpoint: idpass_cloud.environments.connection (X-Idpass-Key: <key>)"""
    body.pop("cmd", None)
    f = _require_frappe(None)
    try:
        realms, directory = realms_from_frappe()
        return connection_for(
            f.get_request_header("X-Idpass-Key"),
            body,
            keys=FrappeKeyStore(),
            applications=FrappeApplicationStore(),
            realms=realms,
            directory=directory,
        )
    except ConfigError:
        f.throw("Ortam ayarları eksik", f.ValidationError)
    except InvalidKey as error:
        f.throw(str(error), f.AuthenticationError)
    except EnvironmentMismatch as error:
        f.throw(str(error), f.PermissionError)
    except NotFound as error:
        f.throw(str(error), f.DoesNotExistError)
    except ConnectionRefused as error:
        f.throw(str(error), f.ValidationError)


@_session_endpoint(["POST"])
def create_key(**body):
    """Frappe endpoint: idpass_cloud.environments.create_key"""
    return _call_owner_key_action(issue_key, body)


@_session_endpoint(["POST"])
def rotate(**body):
    """Frappe endpoint: idpass_cloud.environments.rotate"""
    return _call_owner_key_action(rotate_key, body)


@_session_endpoint(["POST"])
def revoke(**body):
    """Frappe endpoint: idpass_cloud.environments.revoke"""
    return _call_owner_key_action(revoke_key, body)


@_session_endpoint(["GET"])
def keys(**body):
    """Frappe endpoint: idpass_cloud.environments.keys"""
    return _call_owner_key_action(list_keys, body)
