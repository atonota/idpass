"""ID-145: Keep the Keycloak client of an application equal to its Frappe record.

The Frappe record is the source. The Keycloak client always uses the record's fixed client id,
so the same record never produces a second client. The sync first looks the client up by that
id. It creates the client only when none exists. If a create request was cut off but Keycloak
did create the client, the next try finds it and only updates it. Keycloak also refuses a second
client with the same id (HTTP 409); that answer is treated as "already there".

The client is always public (no secret) and only the authorization code flow with PKCE (S256)
stays on. Implicit flow, password grant, service accounts and device grant are switched off.
Return addresses come only from the saved and checked Frappe list, never from the request.

The admin token asks for Keycloak's built-in "kc-admin-api" scope. Keycloak 26.8 answers 401 to
admin calls without it. The operator links that scope to the panel's admin client.

Success is reported only after Keycloak was read back and matches. Any error or timeout from
Keycloak leaves the Frappe record unmarked, so the panel shows no success and the user can retry.

Standalone use: sync_application() takes injected session, access, store and keycloak.
Production use: the sync() endpoint wires the real Frappe objects and the Keycloak admin API.
"""

from __future__ import annotations

import http.client
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping

try:  # Frappe is only present on a real site. The core logic runs without it.
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None

if _frappe is None:
    BACKEND_ERRORS = (LookupError, OSError, RuntimeError, TypeError, ValueError)
else:
    from .records import BACKEND_ERRORS

APPLICATION_DOCTYPE = "Idpass Application"
REDIRECT_DOCTYPE = "Idpass Redirect URI"
ALLOWED_FIELDS = frozenset({"client_id"})
CLIENT_ID = re.compile(r"^idpass-[0-9a-f]{32}$")
KEYCLOAK_ID = re.compile(r"^[A-Za-z0-9-]{1,64}$")
REALM = re.compile(r"^[A-Za-z0-9._-]{1,255}$")
MAX_NAME_LENGTH = 140
MAX_REDIRECTS = 50
ADMIN_API_SCOPE = "kc-admin-api"

# Flags that must have exactly these values on the Keycloak client.
REQUIRED_FLAGS = {
    "enabled": True,
    "protocol": "openid-connect",
    "publicClient": True,
    "bearerOnly": False,
    "standardFlowEnabled": True,
    "implicitFlowEnabled": False,
    "directAccessGrantsEnabled": False,
    "serviceAccountsEnabled": False,
}
# Keycloak may leave these out when they are off.
OPTIONAL_FALSE_FLAGS = {"authorizationServicesEnabled": False}
REQUIRED_ATTRIBUTES = {
    "pkce.code.challenge.method": "S256",
    "oauth2.device.authorization.grant.enabled": "false",
    "oidc.ciba.grant.enabled": "false",
}
SYNC_FAILED = "Keycloak kaydı tamamlanamadı. Kaydı yeniden deneyebilirsiniz."


class SyncError(Exception):
    """Base error. The message is safe to show to the user."""


class InvalidRequest(SyncError):
    pass


class NotSignedIn(SyncError):
    pass


class PermissionDenied(SyncError):
    pass


class SyncFailed(SyncError):
    pass


class ClientExists(Exception):
    """Keycloak answered 409: a client with this client id is already there."""


def desired_client(client_id: str, name: str, redirect_uris) -> dict:
    """The only Keycloak client shape idpass creates for an application."""
    return {
        "clientId": client_id,
        "name": name,
        **REQUIRED_FLAGS,
        **OPTIONAL_FALSE_FLAGS,
        "redirectUris": sorted(redirect_uris),
        "webOrigins": ["+"],
        "attributes": dict(REQUIRED_ATTRIBUTES),
    }


def client_matches(found: object, desired: Mapping) -> bool:
    if not isinstance(found, Mapping) or found.get("clientId") != desired["clientId"]:
        return False
    if found.get("name") != desired["name"]:
        return False
    for key, value in REQUIRED_FLAGS.items():
        if found.get(key) != value:
            return False
    for key, value in OPTIONAL_FALSE_FLAGS.items():
        if found.get(key, False) != value:
            return False
    redirects = found.get("redirectUris")
    if not isinstance(redirects, list) or sorted(redirects) != desired["redirectUris"]:
        return False
    if found.get("webOrigins") != desired["webOrigins"]:
        return False
    attributes = found.get("attributes")
    if not isinstance(attributes, Mapping):
        return False
    return all(attributes.get(key) == value for key, value in REQUIRED_ATTRIBUTES.items())


def _find_one(keycloak, client_id: str):
    found = keycloak.find_clients(client_id)
    if not isinstance(found, list):
        raise SyncFailed(SYNC_FAILED)
    exact = [item for item in found if isinstance(item, Mapping) and item.get("clientId") == client_id]
    if len(exact) > 1:
        # Never pick one of several clients. A person must clean this up first.
        raise SyncFailed("Keycloak'ta bu uygulama için birden çok kayıt var")
    if not exact:
        return None
    if not isinstance(exact[0].get("id"), str) or not KEYCLOAK_ID.fullmatch(exact[0]["id"]):
        raise SyncFailed(SYNC_FAILED)
    return exact[0]


def _apply(keycloak, desired: dict, expected_id) -> tuple[str, str]:
    client_id = desired["clientId"]
    status = "unchanged"
    found = _find_one(keycloak, client_id)
    if expected_id and (found is None or found["id"] != expected_id):
        raise SyncFailed(SYNC_FAILED)
    if found is None:
        try:
            keycloak.create_client(desired)
            status = "created"
        except ClientExists:
            # Made by an earlier, cut-off try. Use that one.
            status = "updated"
        found = _find_one(keycloak, client_id)
        if found is None:
            raise SyncFailed(SYNC_FAILED)
    matched_id = found["id"]
    if not client_matches(found, desired):
        keycloak.update_client(found["id"], {**desired, "id": found["id"]})
        if status == "unchanged":
            status = "updated"
        found = _find_one(keycloak, client_id)
    if found is None or found["id"] != matched_id or not client_matches(found, desired):
        raise SyncFailed(SYNC_FAILED)
    return status, found["id"]


def _clean_record(record: object, client_id: str, validate_redirect_uri) -> tuple[str, list]:
    if not isinstance(record, Mapping) or record.get("client_id") != client_id:
        raise SyncFailed(SYNC_FAILED)
    if record.get("public_client") not in (True, 1):
        # A record that is not public is never pushed as a public client.
        raise SyncFailed(SYNC_FAILED)
    if record.get("disabled") in (True, 1):
        # ID-P280: a closed application is never switched back on by a sync.
        raise SyncFailed("Bu uygulama kapatıldı")
    name = record.get("application_name")
    if not isinstance(name, str) or not name.strip() or len(name) > MAX_NAME_LENGTH:
        raise SyncFailed(SYNC_FAILED)
    redirects = record.get("redirect_uris")
    if not isinstance(redirects, (list, tuple)) or len(redirects) > MAX_REDIRECTS:
        raise SyncFailed(SYNC_FAILED)
    try:
        checked = [validate_redirect_uri(uri) for uri in redirects]
    except ValueError:
        # A bad saved address is never sent on to Keycloak.
        raise SyncFailed("Kayıtlı dönüş adreslerinden biri geçersiz") from None
    if len(set(checked)) != len(checked):
        raise SyncFailed(SYNC_FAILED)
    return name, checked


def sync_application(body: object, *, session, access, store, keycloak, check_redirect) -> dict:
    """Create or update the one Keycloak client of an application.

    session.current_user() -> str
    access.can_manage_application(user, client_id) -> bool
    store.lock_application(client_id) -> bool          False when it does not exist
    store.get_application(client_id) -> {client_id, application_name, public_client, redirect_uris}
    store.mark_synced(client_id, keycloak_id) -> None
    keycloak.find_clients(client_id) -> list[dict]
    keycloak.create_client(representation) -> None     raises ClientExists on 409
    keycloak.update_client(keycloak_id, representation) -> None
    """
    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    if set(body) - ALLOWED_FIELDS:
        raise InvalidRequest("İstekte izin verilmeyen alan var")
    client_id = body.get("client_id")
    if not isinstance(client_id, str) or not CLIENT_ID.fullmatch(client_id):
        raise InvalidRequest("Uygulama numarası geçersiz")

    try:
        user = session.current_user()
    except NotSignedIn:
        raise
    except BACKEND_ERRORS:
        raise NotSignedIn("Oturum doğrulanamadı") from None
    if not isinstance(user, str) or user.strip() in ("", "Guest"):
        raise NotSignedIn("Oturum doğrulanamadı")

    denied = PermissionDenied("Bu uygulama için yetkiniz yok")
    try:
        exists = store.lock_application(client_id) is True
        allowed = exists and access.can_manage_application(user, client_id) is True
    except BACKEND_ERRORS:
        raise denied from None
    if not allowed:
        raise denied

    try:
        record = store.get_application(client_id)
    except BACKEND_ERRORS:
        raise SyncFailed(SYNC_FAILED) from None
    name, redirects = _clean_record(record, client_id, check_redirect)
    desired = desired_client(client_id, name.strip(), redirects)

    try:
        if keycloak is None:
            keycloak = KeycloakClientAdmin.from_frappe(record["environment"])
        status, keycloak_id = _apply(keycloak, desired, record.get("keycloak_id"))
    except SyncFailed:
        raise
    except (*BACKEND_ERRORS, http.client.HTTPException):
        # Timeouts and every other Keycloak error end here. Nothing is marked as done.
        raise SyncFailed(SYNC_FAILED) from None

    try:
        store.mark_synced(client_id, keycloak_id)
    except BACKEND_ERRORS:
        raise SyncFailed(SYNC_FAILED) from None

    return {
        "client_id": client_id,
        "status": status,
        "public_client": True,
        "flows": ["authorization_code"],
    }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The admin token must never follow a redirect to another address."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class KeycloakClientAdmin:
    """Keycloak admin REST calls for clients of one realm."""

    def __init__(self, base_url: str, realm: str, admin_client_id: str, admin_secret: str,
                 *, timeout: float = 10.0, opener=None):
        parts = urllib.parse.urlsplit(base_url or "")
        local = parts.hostname in ("localhost", "127.0.0.1")
        if not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError("Keycloak adresi geçersiz")
        if parts.scheme != "https" and not (parts.scheme == "http" and local):
            raise ValueError("Keycloak adresi HTTPS olmalı")
        if not isinstance(realm, str) or not REALM.fullmatch(realm):
            raise ValueError("Keycloak alanı geçersiz")
        if not admin_client_id or not admin_secret:
            raise ValueError("Keycloak yönetim bilgisi eksik")
        self._base = base_url.rstrip("/")
        self._realm = realm
        self._admin_client_id = admin_client_id
        self._admin_secret = admin_secret
        self._timeout = timeout
        self._open = (opener or urllib.request.build_opener(_NoRedirect)).open

    def _send(self, request):
        with self._open(request, timeout=self._timeout) as response:
            raw = response.read()
            return response.status, (json.loads(raw) if raw else None)

    def _token(self) -> str:
        form = urllib.parse.urlencode({
            "grant_type": "client_credentials",
            "client_id": self._admin_client_id,
            "client_secret": self._admin_secret,
            # Keycloak 26.8 refuses admin calls (401) unless the token carries this scope.
            "scope": ADMIN_API_SCOPE,
        }).encode()
        url = f"{self._base}/realms/{urllib.parse.quote(self._realm, safe='')}/protocol/openid-connect/token"
        request = urllib.request.Request(url, data=form, method="POST",
                                         headers={"Content-Type": "application/x-www-form-urlencoded"})
        status, data = self._send(request)
        token = data.get("access_token") if isinstance(data, Mapping) else None
        if status != 200 or not isinstance(token, str) or not token:
            raise RuntimeError("Keycloak token alınamadı")
        return token

    def _admin(self, method: str, path: str, body=None):
        url = f"{self._base}/admin/realms/{urllib.parse.quote(self._realm, safe='')}{path}"
        headers = {"Authorization": "Bearer " + self._token(), "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        return self._send(urllib.request.Request(url, data=data, method=method, headers=headers))

    def find_clients(self, client_id: str) -> list:
        query = urllib.parse.urlencode({"clientId": client_id, "search": "false"})
        status, data = self._admin("GET", "/clients?" + query)
        if status != 200 or not isinstance(data, list):
            raise RuntimeError("Keycloak yanıtı geçersiz")
        return data

    def create_client(self, representation: dict) -> None:
        try:
            status, _ = self._admin("POST", "/clients", representation)
        except urllib.error.HTTPError as error:
            if error.code == 409:
                raise ClientExists() from None
            raise
        if status != 201:
            raise RuntimeError("Keycloak istemcisi oluşturulamadı")

    def update_client(self, keycloak_id: str, representation: dict) -> None:
        if not KEYCLOAK_ID.fullmatch(keycloak_id):
            raise ValueError("Keycloak numarası geçersiz")
        status, _ = self._admin("PUT", "/clients/" + urllib.parse.quote(keycloak_id, safe=""), representation)
        if status != 204:
            raise RuntimeError("Keycloak istemcisi güncellenemedi")

    @classmethod
    def from_frappe(cls, environment, frappe_module=None):
        from .environments import load_realms

        config = _require_frappe(frappe_module).conf.get("idpass_environments")
        if environment not in load_realms(config):
            raise SyncFailed(SYNC_FAILED)
        settings = config[environment]
        return cls(
            settings["url"],
            settings["realm"],
            settings["admin_client_id"],
            settings["admin_client_secret"],
        )


def _registered_redirect(uri):
    from .callbacks import InvalidRedirect, validate_redirect_uri

    try:
        return validate_redirect_uri(uri)
    except InvalidRedirect:
        raise ValueError from None


def _require_frappe(module):
    module = module if module is not None else _frappe
    if module is None:
        raise RuntimeError("Frappe bulunamadı")
    return module


class FrappeSessionUser:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def current_user(self) -> str:
        user = getattr(getattr(self._frappe, "session", None), "user", None)
        if not isinstance(user, str) or user in ("", "Guest"):
            raise NotSignedIn("Oturum açmanız gerekiyor")
        return user


def _application_name(frappe_module, client_id: str, for_update: bool = False):
    return frappe_module.db.get_value(APPLICATION_DOCTYPE, {"client_id": client_id}, "name", for_update=for_update)


class FrappeApplicationAccess:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def can_manage_application(self, user: str, client_id: str) -> bool:
        name = _application_name(self._frappe, client_id)
        if not name:
            return False
        f = self._frappe
        organization = f.db.get_value(APPLICATION_DOCTYPE, name, "organization")
        if not organization:
            return False
        if f.has_permission(APPLICATION_DOCTYPE, ptype="write", doc=name, user=user) and f.db.exists(
            "Idpass Organization Member",
            {"organization": organization, "user": user, "role": "Admin"},
        ):
            return True
        try:
            from .team import is_accepted_developer
        except ImportError:
            return False
        return is_accepted_developer(f, user, client_id, organization)


class FrappeSyncStore:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def _name(self, client_id: str) -> str:
        name = _application_name(self._frappe, client_id)
        if not name:
            raise LookupError("application")
        return name

    def lock_application(self, client_id: str) -> bool:
        # SELECT ... FOR UPDATE keeps two parallel syncs of one record apart.
        return bool(_application_name(self._frappe, client_id, for_update=True))

    def get_application(self, client_id: str) -> dict:
        name = self._name(client_id)
        row = self._frappe.db.get_value(
            APPLICATION_DOCTYPE, name, ["client_id", "application_name", "public_client", "environment", "keycloak_id", "disabled"], as_dict=True
        )
        redirects = self._frappe.get_all(REDIRECT_DOCTYPE, filters={"application": name}, pluck="redirect_uri")
        return {
            "client_id": row.get("client_id"),
            "application_name": row.get("application_name"),
            "public_client": row.get("public_client"),
            "environment": row.get("environment"),
            "keycloak_id": row.get("keycloak_id"),
            "disabled": row.get("disabled"),
            "redirect_uris": list(redirects),
        }

    def mark_synced(self, client_id: str, keycloak_id: str) -> None:
        self._frappe.db.set_value(APPLICATION_DOCTYPE, self._name(client_id), "keycloak_id", keycloak_id)


def _post_endpoint(fn):
    if _frappe is None:
        return fn
    return _frappe.whitelist(methods=["POST"])(fn)


@_post_endpoint
def sync(**body):
    """Frappe endpoint: idpass_cloud.client_sync.sync"""
    body.pop("cmd", None)
    try:
        return sync_application(
            body,
            session=FrappeSessionUser(),
            access=FrappeApplicationAccess(),
            store=FrappeSyncStore(),
            keycloak=None,
            check_redirect=_registered_redirect,
        )
    except (NotSignedIn, PermissionDenied) as error:
        _require_frappe(None).throw(str(error), _frappe.PermissionError)
    except SyncError as error:
        # Raising rolls the request transaction back, so nothing is marked as synced.
        _require_frappe(None).throw(str(error), _frappe.ValidationError)
