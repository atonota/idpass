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

save_with_client() is used by the endpoints that save a return address. It writes the address to
Keycloak first and saves the record after that. No row lock is held while Keycloak answers.
"""

from __future__ import annotations

import http.client
import json
import logging
import re
import time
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

from .environments import ConfigError

_LOG = logging.getLogger("idpass_cloud")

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
# The person waits for these calls. The customer panel gives up after 5 seconds in total.
SAVE_BUDGET = 4.5
SAVE_TIMEOUT = 3.0
TURN_WAIT = 2
MAX_SAVE_ROUNDS = 5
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


def _apply(keycloak, desired: dict, expected_id, link=None) -> tuple[str, str]:
    """Make the client look as desired. A new one first gets no address and is then linked.

    Until it is linked, nobody can sign in with it, also when Keycloak creates it late.
    """
    client_id = desired["clientId"]
    status = "unchanged"
    found = _find_one(keycloak, client_id)
    if expected_id and (found is None or found["id"] != expected_id):
        raise SyncFailed(SYNC_FAILED)
    if found is None:
        try:
            keycloak.create_client({**desired, "redirectUris": []} if link else desired)
            status = "created"
        except ClientExists:
            # Made by an earlier, cut-off try. Use that one.
            status = "updated"
        found = _find_one(keycloak, client_id)
        if found is None:
            raise SyncFailed(SYNC_FAILED)
    matched_id = found["id"]
    if found.get("enabled") is False:
        # Closed at Keycloak while the record is open: a closing was cut off, or an operator closed
        # it. Opening it here could undo a closing that is repeated at the same time.
        raise SyncFailed("Uygulama giriş hizmetinde kapalı. Kapatma işlemini yeniden yapın.")
    if not expected_id and link:
        link(matched_id)
    if not client_matches(found, desired):
        # Keycloak keeps a field that is not sent. An update that is carried out after its timeout
        # can then not open a client again that was closed in the meantime.
        change = {**desired, "id": found["id"]}
        if found.get("enabled") is True:
            del change["enabled"]
        keycloak.update_client(found["id"], change)
        if status == "unchanged":
            status = "updated"
        found = _find_one(keycloak, client_id)
    if found is None or found["id"] != matched_id or not client_matches(found, desired):
        raise SyncFailed(SYNC_FAILED)
    return status, found["id"]


def _push_redirects(keycloak, client_id: str, wanted: list, keycloak_id: str) -> None:
    """Give a known client these return addresses and read them back.

    Only the addresses are sent. Keycloak keeps every field that is not sent, so this call never
    opens a closed client again and never undoes another setting.
    """
    for attempt in range(2):
        found = _find_one(keycloak, client_id)
        if found is None or found["id"] != keycloak_id or found.get("enabled") is not True:
            raise SyncFailed(SYNC_FAILED)
        redirects = found.get("redirectUris")
        if isinstance(redirects, list) and sorted(redirects) == wanted:
            return
        if attempt == 0:
            keycloak.update_client(keycloak_id, {"clientId": client_id, "redirectUris": wanted})
    raise SyncFailed(SYNC_FAILED)


def _undo_push(store, keycloak, client_id: str, environment: str, keycloak_id: str) -> None:
    """The save failed after Keycloak may have changed. Give Keycloak the saved addresses again.

    Keycloak and the database share no transaction, so these cases stay open:
    - Keycloak stays away. Only the log line is left.
    - Keycloak carries out an update after its timeout and after this clean-up. No line reports the
      difference. The late list can also miss an address that was added in the meantime.
    - The process is killed between the update and the commit. Nothing is logged.
    - The database connection was lost and another request has the turn. Only the log line is left.
    The next save or sync of this application then repairs the client of its current environment.
    After a failed move to live, the live client can keep the addresses until the application moves
    to live or is closed.
    """
    for attempt in range(2):
        try:
            _restore_saved(store, keycloak, client_id, environment, keycloak_id)
            return
        except Exception as error:  # noqa: BLE001 - must not hide the first error
            if attempt:
                _LOG.error("Keycloak client differs from the record: %s %s", client_id, type(error).__name__)


def _restore_saved(store, keycloak, client_id: str, environment: str, keycloak_id: str) -> None:
    for attempt in range(3):
        found = _find_one(keycloak, client_id)
        if found is None or found["id"] != keycloak_id:
            return  # Not the client that got the addresses.
        record = store.read_locked(client_id)
        store.release()
        linked = record["environment"] == environment and record["keycloak_id"] == keycloak_id
        # A client that belongs to no record gets no address, so nobody can sign in with it.
        saved = sorted(record["redirect_uris"]) if linked else []
        if sorted(found.get("redirectUris") or ()) == saved:
            return
        if attempt < 2:
            keycloak.update_client(keycloak_id, {"clientId": client_id, "redirectUris": saved})
    raise SyncFailed(SYNC_FAILED)


def in_turn(client_id: object, work):
    """Run work(store) while no other request changes the Keycloak client of this application.

    Adding an address, saving settings, sync and closing all use this. So none of them can
    overwrite the other one's answer at Keycloak. The turn locks no record. It ends after the
    commit or the rollback of this request.

    The work checks the exact right. The check here only keeps strangers out of the queue.
    """
    store = FrappeSyncStore()
    if not isinstance(client_id, str) or not CLIENT_ID.fullmatch(client_id):
        return work(store)  # The work refuses the request with its own message.
    try:
        return _in_turn(store, client_id, work)
    except Exception as error:
        if not store.is_driver_error(error):
            raise
        _LOG.warning("database error: %s %s", client_id, type(error).__name__)
        raise SyncFailed(SYNC_FAILED) from None


def _in_turn(store, client_id: str, work):
    if not store.belongs_to(FrappeSessionUser().current_user(), client_id):
        raise PermissionDenied("Bu uygulama için yetkiniz yok")
    if not store.enter_turn(client_id):
        raise SyncFailed(SYNC_FAILED)
    try:
        # Ends the read snapshot of the sign-in check. The work must see the newest records.
        store.commit()
        result = work(store)
        store.commit()
        return result
    except BaseException:
        store.release()
        raise
    finally:
        store.leave_turn(client_id)


def save_with_client(client_id: object, save):
    """Run save() so that its record and the Keycloak client of the application agree.

    save() checks the person's right, locks the application and writes. It runs once as a trial to
    learn the new addresses, and the trial is rolled back. Keycloak then gets these addresses.
    After that save() runs again, with every check. It is committed only if the record has exactly
    the addresses Keycloak was given. If the record changed in between, the next round starts.

    A failure therefore saves nothing, and the person can repeat the same request.
    """
    until = time.monotonic() + SAVE_BUDGET
    return in_turn(client_id, lambda store: _save_and_push(store, client_id, save, until))


def _save_and_push(store, client_id: str, save, until: float):
    result = save()
    pushed = keycloak = keycloak_id = None
    try:
        for _ in range(MAX_SAVE_ROUNDS):
            record = store.read_locked(client_id)
            name, redirects = _clean_record(record, client_id, _registered_redirect)
            environment = record["environment"]
            wanted = (environment, sorted(redirects))
            if not redirects:
                # Without an address nobody can sign in, so there is nothing to tell Keycloak.
                return result
            if pushed == wanted:
                if record["keycloak_id"] not in (None, "", keycloak_id):
                    raise SyncFailed(SYNC_FAILED)
                store.mark_synced(client_id, keycloak_id)
                store.commit()  # Here, so that a failed commit takes the addresses back as well.
                return result
            store.release_in_turn()

            keycloak = KeycloakClientAdmin.from_frappe(environment, timeout=SAVE_TIMEOUT, until=until)
            keycloak_id = record["keycloak_id"]
            if not keycloak_id:
                # First without an address and linked to the record. If a later step fails, the
                # client is of no use to anybody, and the application can still be closed.
                keycloak_id = _apply(keycloak, desired_client(client_id, name.strip(), []), None)[1]
                store.link(client_id, environment, keycloak_id)
            _push_redirects(keycloak, client_id, wanted[1], keycloak_id)
            pushed = wanted
            result = save()
        raise SyncFailed(SYNC_FAILED)
    except Exception as error:
        store.release()
        # Without the connection the turn is lost, and another request may be at work now.
        if store.turn_lost and not store.enter_turn_again(client_id):
            if keycloak_id:
                _LOG.error("Keycloak client may differ from the record: %s", client_id)
            keycloak_id = None
        if keycloak_id:
            # The person's time is used up. Taking the addresses back is worth a few more seconds.
            again = KeycloakClientAdmin.from_frappe(environment, timeout=SAVE_TIMEOUT)
            _undo_push(store, again, client_id, environment, keycloak_id)
        known = (SyncFailed, *BACKEND_ERRORS, ConfigError, http.client.HTTPException)
        if isinstance(error, known) or store.is_driver_error(error):
            # Our own texts are fixed. Another error's text could hold an address.
            reason = str(error) if isinstance(error, SyncFailed) else type(error).__name__
            _LOG.warning("return addresses not saved: %s %s", client_id, reason)
            raise SyncFailed(SYNC_FAILED) from None
        raise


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


def sync_application(body: object, *, session, access, store, keycloak, check_redirect, release=None) -> dict:
    """Create or update the one Keycloak client of an application.

    session.current_user() -> str
    access.can_manage_application(user, client_id) -> bool
    store.lock_application(client_id) -> bool          False when it does not exist
    store.get_application(client_id) -> {client_id, application_name, public_client, redirect_uris}
    store.mark_synced(client_id, keycloak_id) -> None
    release() -> None                                  lets go of the record locks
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
        if release is not None:
            # Keycloak can be slow. The caller's turn keeps other changes of this application away.
            release()
        if keycloak is None:
            keycloak = KeycloakClientAdmin.from_frappe(record["environment"])
        status, keycloak_id = _apply(
            keycloak,
            desired,
            record.get("keycloak_id"),
            # The Frappe store can remember a new client before it gets its addresses.
            (lambda keycloak_id: store.link(client_id, record["environment"], keycloak_id))
            if hasattr(store, "link")
            else None,
        )
    except SyncFailed:
        raise
    except (*BACKEND_ERRORS, ConfigError, http.client.HTTPException):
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
                 *, timeout: float = 10.0, until: float | None = None, opener=None):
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
        self._until = until  # No call starts after this time.monotonic() value.
        self._open = (opener or urllib.request.build_opener(_NoRedirect)).open
        self._access_token = None  # One object serves one short request, so the token stays valid.

    def _send(self, request):
        timeout = self._timeout
        if self._until is not None:
            timeout = min(timeout, self._until - time.monotonic())
            if timeout <= 0:
                raise TimeoutError("no time left for Keycloak")
        with self._open(request, timeout=timeout) as response:
            raw = response.read()
            return response.status, (json.loads(raw) if raw else None)

    def _token(self) -> str:
        if self._access_token is None:
            self._access_token = self._new_token()
        return self._access_token

    def _new_token(self) -> str:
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
    def from_frappe(cls, environment, frappe_module=None, *, timeout: float = 10.0, until: float | None = None):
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
            timeout=timeout,
            until=until,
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
    turn_lost = False  # The database drops the turn together with the connection.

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

    def link(self, client_id: str, environment: str, keycloak_id: str) -> None:
        """Remember a new client at once. An application that moves to live is linked when it is saved."""
        record = self.read_locked(client_id)
        if record["environment"] == environment and not record["keycloak_id"]:
            self.mark_synced(client_id, keycloak_id)
            self.commit()
        else:
            self.release_in_turn()

    def commit(self) -> None:
        self._frappe.db.commit()

    def release(self) -> bool:
        """Undo everything since the last commit and let go of the record locks.

        Returns False when the connection was lost. The database has then undone everything
        itself and the turn is gone. Never raises: the caller is often handling another error.
        """
        db = self._frappe.db
        try:
            db.rollback()
            return True
        except Exception as error:  # noqa: BLE001 - the clean-up after this must still run
            self.turn_lost = True
            _LOG.warning("database connection lost: %s", type(error).__name__)
        try:
            db.close()
        except Exception:  # noqa: BLE001 - it is already gone
            db._conn = None
        try:
            db.connect()
        except Exception as error:  # noqa: BLE001 - the next query tries to connect again
            _LOG.warning("database is away: %s", type(error).__name__)
        return False

    def release_in_turn(self) -> None:
        """Let go of the record locks and go on. Without the turn the request must stop."""
        if not self.release():
            raise SyncFailed(SYNC_FAILED)

    def enter_turn_again(self, client_id: str) -> bool:
        try:
            return self.enter_turn(client_id)
        except Exception:  # noqa: BLE001 - the database is still away
            return False

    def is_driver_error(self, error: Exception) -> bool:
        """Frappe passes a lost connection on as the driver's own error."""
        kinds = (getattr(self._frappe.db, name, None) for name in ("OperationalError", "InterfaceError"))
        return isinstance(error, tuple(kind for kind in kinds if isinstance(kind, type)))

    def belongs_to(self, user: str, client_id: str) -> bool:
        """Is this person a member of the organization or an invited developer of the application?"""
        f = self._frappe
        try:
            organization = f.db.get_value(APPLICATION_DOCTYPE, {"client_id": client_id}, "organization")
            if not organization:
                return False
            if f.db.exists("Idpass Organization Member", {"organization": organization, "user": user}):
                return True
            return FrappeApplicationAccess(f).can_manage_application(user, client_id)
        except BACKEND_ERRORS:
            return False

    def enter_turn(self, client_id: str) -> bool:
        # MariaDB drops a named lock by itself when the connection ends. Frappe ends it per request.
        answer = self._frappe.db.sql("select get_lock(%s, %s)", (client_id, TURN_WAIT))
        entered = bool(answer) and answer[0][0] == 1
        if entered:
            self.turn_lost = False
        return entered

    def leave_turn(self, client_id: str) -> None:
        try:
            self._frappe.db.sql("select release_lock(%s)", (client_id,))
        except Exception as error:  # noqa: BLE001 - must not hide the result or the first error
            _LOG.warning("turn not released: %s", type(error).__name__)

    def read_locked(self, client_id: str) -> dict:
        """The application record, locked, with its addresses."""
        f = self._frappe
        fields = ["name", "client_id", "application_name", "public_client", "environment", "keycloak_id", "disabled"]
        try:
            row = f.db.get_value(
                APPLICATION_DOCTYPE, {"client_id": client_id}, fields, as_dict=True, for_update=True
            )
            if not row:
                raise LookupError("application")
            # Not a locking read: without an index it would lock the rows of other applications.
            # The turn and the application lock already keep other writers of this list away.
            redirects = f.get_all(REDIRECT_DOCTYPE, filters={"application": row["name"]}, pluck="redirect_uri")
        except BACKEND_ERRORS:
            raise SyncFailed(SYNC_FAILED) from None
        return {**row, "redirect_uris": list(redirects)}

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
        return in_turn(
            body.get("client_id"),
            lambda store: sync_application(
                body,
                session=FrappeSessionUser(),
                access=FrappeApplicationAccess(),
                store=store,
                keycloak=None,
                check_redirect=_registered_redirect,
                release=store.release_in_turn,
            ),
        )
    except (NotSignedIn, PermissionDenied) as error:
        _require_frappe(None).throw(str(error), _frappe.PermissionError)
    except SyncError as error:
        # Raising rolls the request transaction back, so nothing is marked as synced.
        _require_frappe(None).throw(str(error), _frappe.ValidationError)
