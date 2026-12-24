"""ID-146: Keep test applications apart from live applications.

Every API key and every application belongs to exactly one environment: "test" or "live".
Both environments are read from the server records. The key text itself is never trusted for
this, so a key named "idp_live_..." does not become a live key.

A key only connects to an application of the same organization and the same environment.
A test key with a live application is refused. Each environment has its own Keycloak realm
(identity area). The client is looked up only in the realm of that environment, so a test key
can never reach live users. Live settings are never copied to the test environment.

Only a SHA-256 hash of the key is looked up. The key itself is not stored or returned.

Standalone use: connection_for() takes injected keys, applications, realms and directory.
Production use: the connection() endpoint wires the Frappe records and Keycloak.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass

try:  # Frappe is only present on a real site. The core logic runs without it.
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None
    BACKEND_ERRORS = (LookupError, OSError, RuntimeError, TypeError, ValueError)
else:
    from .records import BACKEND_ERRORS

API_KEY_DOCTYPE = "Idpass API Key"
APPLICATION_DOCTYPE = "Idpass Application"
ENVIRONMENTS = ("test", "live")
ALLOWED_FIELDS = frozenset({"client_id"})
API_KEY = re.compile(r"^idp_[A-Za-z0-9_-]{24,200}$")
CLIENT_ID = re.compile(r"^idpass-[0-9a-f]{32}$")
ORGANIZATION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,139}$")
REALM_NAME = re.compile(r"^[A-Za-z0-9._-]{1,255}$")
HASH = re.compile(r"^[0-9a-f]{64}$")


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


def _require_frappe(module):
    module = module if module is not None else _frappe
    if module is None:
        raise RuntimeError("Frappe bulunamadı")
    return module


class FrappeKeyStore:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def find_key(self, key_hash: str):
        if not HASH.fullmatch(key_hash):
            return None
        return self._frappe.db.get_value(
            API_KEY_DOCTYPE,
            {"key_hash": key_hash},
            ["key_hash", "organization", "environment", "enabled"],
            as_dict=True,
        )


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
