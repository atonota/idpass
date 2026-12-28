"""ID-143: Register an application under an organization.

Only a signed-in user who has Frappe write permission on the organization and is an
administrator member of it may register an application there. Both checks must pass.
The caller names the organization and the application. Everything else, including the
public client id, is made on the server. A public client has no secret, so no secret is
ever created or returned.

One organization cannot hold two applications with the same name in one environment. The
same name may exist once in "test" and once in "live" (ID-P225). Different organizations
may use the same name. Their client ids still differ because the id is random.

Standalone use: register_application() takes injected session, access, store and token.
Production use: the register() endpoint wires the real Frappe objects.
"""

from __future__ import annotations

import http.client
import logging
import re
import secrets
import unicodedata
from collections.abc import Mapping

from .environments import ConfigError
from .outage import error_type, temporary_failure

_LOG = logging.getLogger("idpass_cloud")

try:  # Frappe is only present on a real site. The core logic runs without it.
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None
    BACKEND_ERRORS = (LookupError, OSError, RuntimeError, TypeError, ValueError)
else:
    from .records import BACKEND_ERRORS

ORGANIZATION_DOCTYPE = "Idpass Organization"
MEMBER_DOCTYPE = "Idpass Organization Member"
APPLICATION_DOCTYPE = "Idpass Application"
REDIRECT_DOCTYPE = "Idpass Redirect URI"
ADMIN_ROLE = "Admin"
ENVIRONMENTS = ("test", "live")
ALLOWED_FIELDS = frozenset({"organization", "application_name", "environment"})
READ_FIELDS = frozenset({"client_id"})
SWITCH_FIELDS = frozenset({"client_id", "environment", "redirect_uri"})
DISABLE_FIELDS = frozenset({"client_id"})
MAX_NAME_LENGTH = 140
MAX_REDIRECTS = 50
ORGANIZATION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,139}$")
CLIENT_ID = re.compile(r"^idpass-[0-9a-f]{32}$")
CLIENT_ID_ATTEMPTS = 5


class ApplicationError(Exception):
    """Base error. The message is safe to show to the user."""


class InvalidRequest(ApplicationError):
    pass


class InvalidAddress(InvalidRequest):
    """The typed return address is wrong. A page marks its address field."""


class NotSignedIn(ApplicationError):
    pass


class PermissionDenied(ApplicationError):
    pass


class Conflict(ApplicationError):
    pass


class SaveFailed(ApplicationError):
    temporary = True


class PartlyClosed(SaveFailed):
    """The application is closed, but its test client is not."""


class ReadFailed(ApplicationError):
    temporary = True


def _default_token() -> str:
    return "idpass-" + secrets.token_hex(16)


def _clean_name(value: object) -> str:
    if not isinstance(value, str):
        raise InvalidRequest("Uygulama adı geçersiz")
    name = unicodedata.normalize("NFC", value).strip()
    if not name or len(name) > MAX_NAME_LENGTH:
        raise InvalidRequest("Uygulama adı geçersiz")
    if any(unicodedata.category(ch).startswith("C") for ch in name):
        raise InvalidRequest("Uygulama adı geçersiz")
    return name


def name_key(name: str) -> str:
    """The comparison key that keeps "Portal" and "portal" from both existing."""
    return unicodedata.normalize("NFC", name.casefold())


def _clean_organization(value: object) -> str:
    if (
        not isinstance(value, str)
        or not ORGANIZATION_ID.fullmatch(value)
        or value != value.strip()
    ):
        raise InvalidRequest("Kurum numarası geçersiz")
    return value


def _clean_client_id(value: object) -> str:
    if not isinstance(value, str) or not CLIENT_ID.fullmatch(value):
        raise InvalidRequest("Uygulama numarası geçersiz")
    return value


def _session_user(session) -> str:
    try:
        user = session.current_user()
    except NotSignedIn:
        raise
    except BACKEND_ERRORS:
        raise NotSignedIn("Oturum doğrulanamadı") from None
    if not isinstance(user, str) or user.strip() in ("", "Guest"):
        raise NotSignedIn("Oturum doğrulanamadı")
    return user


def _checked_redirect(value: object) -> str:
    from .callbacks import InvalidRedirect, validate_redirect_uri

    try:
        return validate_redirect_uri(value)
    except InvalidRedirect as error:
        raise InvalidRequest(str(error)) from None


def register_application(
    body: object, *, session, access, store, token=_default_token
) -> dict:
    """Create one public client under the named organization.

    session.current_user() -> str
    access.has_write_permission(user, organization) -> bool
    access.is_admin_member(user, organization) -> bool
    store.lock_organization(organization) -> bool       False when it does not exist
    store.has_application(organization, key, environment) -> bool
    store.client_id_taken(client_id) -> bool
    store.insert(organization=, application_name=, name_key=, client_id=) -> dict
    """
    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    if set(body) - ALLOWED_FIELDS:
        raise InvalidRequest("İstekte izin verilmeyen alan var")
    environment = body.get("environment", "test")
    if environment not in ("test", "live"):
        raise InvalidRequest("Uygulama ortamı geçersiz")
    organization = _clean_organization(body.get("organization"))
    application_name = _clean_name(body.get("application_name"))
    key = name_key(application_name)

    try:
        user = session.current_user()
    except NotSignedIn:
        raise
    except BACKEND_ERRORS:
        raise NotSignedIn("Oturum doğrulanamadı") from None
    if not isinstance(user, str) or user.strip() in ("", "Guest"):
        raise NotSignedIn("Oturum doğrulanamadı")

    denied = PermissionDenied("Bu kurum için yetkiniz yok")
    try:
        # The lock keeps two parallel requests from both passing the name check.
        exists = store.lock_organization(organization) is True
        allowed = (
            exists
            and access.has_write_permission(user, organization) is True
            and access.is_admin_member(user, organization) is True
        )
    except BACKEND_ERRORS:
        raise denied from None
    # A missing organization and a foreign one get the same answer.
    if not allowed:
        raise denied

    try:
        duplicate = store.has_application(organization, key, environment)
    except BACKEND_ERRORS:
        raise SaveFailed("Uygulama kaydedilemedi") from None
    if duplicate is not False:
        raise Conflict("Bu kurumda aynı adla bir uygulama var")

    client_id = None
    for _ in range(CLIENT_ID_ATTEMPTS):
        candidate = token()
        if not isinstance(candidate, str) or not CLIENT_ID.fullmatch(candidate):
            raise SaveFailed("Uygulama kaydedilemedi")
        try:
            taken = store.client_id_taken(candidate)
        except BACKEND_ERRORS:
            raise SaveFailed("Uygulama kaydedilemedi") from None
        if taken is False:
            client_id = candidate
            break
    if client_id is None:
        raise SaveFailed("Uygulama kaydedilemedi")

    try:
        record = store.insert(
            organization=organization,
            application_name=application_name,
            name_key=key,
            client_id=client_id,
            environment=environment,
        )
    except BACKEND_ERRORS:
        raise SaveFailed("Uygulama kaydedilemedi") from None
    if (
        not isinstance(record, Mapping)
        or record.get("organization") != organization
        or record.get("application_name") != application_name
        or record.get("client_id") != client_id
    ):
        raise SaveFailed("Uygulama kaydedilemedi")

    return {
        "organization": organization,
        "application_name": application_name,
        "client_id": client_id,
        "public_client": True,
        "environment": environment,
    }


def get_application(body: object, *, session, access, store) -> dict:
    """Read one application's saved environment and return addresses for its owner/admin."""
    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    if set(body) - READ_FIELDS:
        raise InvalidRequest("İstekte izin verilmeyen alan var")
    client_id = _clean_client_id(body.get("client_id"))
    user = _session_user(session)

    denied = PermissionDenied("Bu uygulama için yetkiniz yok")
    try:
        record = store.get_application(client_id)
    except BACKEND_ERRORS:
        raise denied from None
    if not isinstance(record, Mapping):
        raise denied
    organization = record.get("organization")
    if not isinstance(organization, str) or not ORGANIZATION_ID.fullmatch(organization):
        raise denied
    try:
        read_check = getattr(access, "has_read_permission", access.has_write_permission)
        allowed = (
            read_check(user, organization) is True
            and access.is_admin_member(user, organization) is True
        )
    except BACKEND_ERRORS:
        raise denied from None
    if not allowed:
        raise denied

    failed = ReadFailed("Uygulama okunamadı")
    if (
        record.get("client_id") != client_id
        or record.get("public_client") not in (True, 1)
        or record.get("environment") not in ENVIRONMENTS
    ):
        raise failed
    try:
        application_name = _clean_name(record.get("application_name"))
    except InvalidRequest:
        raise failed from None

    try:
        raw_redirects = store.list_redirects(client_id)
    except BACKEND_ERRORS:
        raise failed from None
    if not isinstance(raw_redirects, (list, tuple)) or len(raw_redirects) > MAX_REDIRECTS:
        raise failed
    try:
        redirects = [_checked_redirect(uri) for uri in raw_redirects]
    except InvalidRequest:
        raise failed from None

    return {
        "organization": organization,
        "application_name": application_name,
        "client_id": client_id,
        "public_client": True,
        "environment": record["environment"],
        "redirect_uris": redirects,
    }


def set_application_environment(body: object, *, session, access, store) -> dict:
    """Switch an application to live settings and preserve its HTTPS return addresses.

    Only an administrator member with write permission on the application's organization
    may switch its environment. System Manager is neither required nor sufficient.
    Live applications are never moved back to the test environment (ID-146).
    """
    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    if set(body) - SWITCH_FIELDS:
        raise InvalidRequest("İstekte izin verilmeyen alan var")
    client_id = _clean_client_id(body.get("client_id"))
    target_env = body.get("environment")
    if target_env not in ENVIRONMENTS:
        raise InvalidRequest("Uygulama ortamı geçersiz")
    redirect_uri = body.get("redirect_uri")
    if redirect_uri is not None:
        try:
            redirect_uri = _checked_redirect(redirect_uri)
        except InvalidRequest as error:
            raise InvalidAddress(f"Ayarlar kaydedilmedi. {error}") from None

    user = _session_user(session)

    denied = PermissionDenied("Bu uygulama için yetkiniz yok")
    try:
        initial = store.get_application(client_id)
    except BACKEND_ERRORS:
        raise denied from None
    if not isinstance(initial, Mapping):
        raise denied
    organization = initial.get("organization")
    if not isinstance(organization, str) or not ORGANIZATION_ID.fullmatch(organization):
        raise denied

    try:
        exists = store.lock_organization(organization) is True
        lock_app = getattr(store, "lock_application", None)
        if lock_app is not None:
            exists = exists and (lock_app(client_id) is True)
        allowed = (
            exists
            and access.has_write_permission(user, organization) is True
            and access.is_admin_member(user, organization) is True
        )
    except BACKEND_ERRORS:
        raise denied from None
    if not allowed:
        raise denied

    failed = SaveFailed("Ayarlar kaydedilemedi. Sayfayı yenileyin ve yeniden deneyin.")
    try:
        record = store.get_application(client_id)
    except BACKEND_ERRORS:
        raise failed from None
    if (
        not isinstance(record, Mapping)
        or record.get("client_id") != client_id
        or record.get("organization") != organization
        or record.get("public_client") not in (True, 1)
        or record.get("environment") not in ENVIRONMENTS
    ):
        raise failed
    if record.get("disabled") not in (0, None):
        raise InvalidRequest("Ayarlar kaydedilmedi. Bu uygulama kapalı ve ayarları değiştirilemez.")
    try:
        application_name = _clean_name(record.get("application_name"))
    except InvalidRequest:
        raise failed from None
    current_env = record["environment"]
    if current_env == "live" and target_env == "test":
        raise InvalidRequest(
            "Ayarlar kaydedilmedi. Bu uygulama canlı ortamda ve deneme ortamına geri alınamaz. Sayfayı yenileyin."
        )

    try:
        raw_before = store.list_redirects(client_id)
    except BACKEND_ERRORS:
        raise failed from None
    if not isinstance(raw_before, (list, tuple)) or len(raw_before) > MAX_REDIRECTS:
        raise failed
    try:
        before_redirects = [_checked_redirect(uri) for uri in raw_before]
    except InvalidRequest:
        raise failed from None

    need_add_uri = redirect_uri is not None and redirect_uri not in before_redirects
    if need_add_uri and len(before_redirects) >= MAX_REDIRECTS:
        raise InvalidRequest(
            "Ayarlar kaydedilmedi. Bu uygulamada zaten 50 dönüş adresi var ve yenisi eklenemez. "
            "Adres alanını boş bırakın ve yeniden kaydedin."
        )
    if target_env == "live" and not before_redirects and redirect_uri is None:
        raise InvalidRequest("Ayarlar kaydedilmedi. Canlı ortam için dönüş adresi gerekir. Adresi yazın ve yeniden kaydedin.")

    key = name_key(application_name)
    if current_env != target_env:
        try:
            duplicate = store.has_application(organization, key, target_env)
        except BACKEND_ERRORS:
            raise failed from None
        if duplicate is not False:
            raise Conflict(
                "Ayarlar kaydedilmedi. Kurumunuzun canlı ortamında aynı adla bir uygulama var. "
                "Önce o uygulamaya bakın."
            )

    try:
        if need_add_uri:
            store.add_redirect(client_id, redirect_uri)
        if current_env != target_env:
            store.set_environment(client_id, target_env)
        after_record = store.get_application(client_id)
        after_raw_redirects = store.list_redirects(client_id)
    except BACKEND_ERRORS:
        raise failed from None

    if (
        not isinstance(after_record, Mapping)
        or after_record.get("client_id") != client_id
        or after_record.get("organization") != organization
        or after_record.get("application_name") != application_name
        or after_record.get("public_client") not in (True, 1)
        or after_record.get("environment") != target_env
    ):
        raise failed
    if current_env != target_env and after_record.get("keycloak_id") not in (None, ""):
        raise failed
    if not isinstance(after_raw_redirects, (list, tuple)):
        raise failed
    try:
        after_redirects = [_checked_redirect(uri) for uri in after_raw_redirects]
    except InvalidRequest:
        raise failed from None
    if any(item not in after_redirects for item in before_redirects):
        raise failed
    if redirect_uri is not None and after_redirects.count(redirect_uri) != 1:
        raise failed

    return {
        "organization": organization,
        "application_name": application_name,
        "client_id": client_id,
        "public_client": True,
        "environment": target_env,
        "redirect_uris": after_redirects,
    }


def disable_application(
    body: object, *, session, access, store, keycloak=None, other_realm=None, release=None, commit=None
) -> dict:
    """ID-P280: close one application so its client gets no new session.

    Only an administrator member with write permission on the application's organization may
    close it. The Keycloak client is switched off first (enabled=false), then read back. Keycloak
    must report the linked client as disabled before the Frappe record is marked disabled.
    Resources verifying access tokens offline need their own revocation check.

    store.mark_disabled(client_id) -> None
    keycloak.find_clients(client_id) -> list[dict]
    keycloak.update_client(keycloak_id, representation) -> None
    other_realm(environment) -> keycloak of the environment the application is not in
    release() -> None                                 lets go of the record locks
    commit() -> None                                  keeps the closed record

    An application that moved to live still has its test client. The live client is closed and saved
    first, so a broken test realm never keeps a live application open. If the test client then
    cannot be closed, PartlyClosed says so and the same request can be repeated. That client is
    found by its random client id, because the record keeps only the Keycloak id of the current
    environment.

    The right is checked once, at the start. Losing it while Keycloak answers does not stop the
    closing halfway.
    """
    from .client_sync import KeycloakClientAdmin, SyncFailed, _find_one

    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    if set(body) - DISABLE_FIELDS:
        raise InvalidRequest("İstekte izin verilmeyen alan var")
    client_id = _clean_client_id(body.get("client_id"))
    user = _session_user(session)

    denied = PermissionDenied("Bu uygulama için yetkiniz yok")
    try:
        initial = store.get_application(client_id)
    except BACKEND_ERRORS:
        raise denied from None
    if not isinstance(initial, Mapping):
        raise denied
    organization = initial.get("organization")
    if not isinstance(organization, str) or not ORGANIZATION_ID.fullmatch(organization):
        raise denied
    try:
        allowed = (
            store.lock_organization(organization) is True
            and store.lock_application(client_id) is True
            and access.has_write_permission(user, organization) is True
            and access.is_admin_member(user, organization) is True
        )
    except BACKEND_ERRORS:
        raise denied from None
    if not allowed:
        raise denied

    failed = SaveFailed("Uygulama kapatılamadı. Yeniden deneyebilirsiniz.")
    try:
        record = store.get_application(client_id)
    except BACKEND_ERRORS:
        raise failed from None
    if (
        not isinstance(record, Mapping)
        or record.get("client_id") != client_id
        or record.get("organization") != organization
        or record.get("environment") not in ENVIRONMENTS
    ):
        raise failed
    expected_id = record.get("keycloak_id") or None

    sent = done = False
    try:
        if release is not None:
            # Keycloak can be slow. The caller's turn keeps other changes of this application away.
            release()
        if keycloak is None:
            keycloak = KeycloakClientAdmin.from_frappe(record["environment"])
        found = _find_one(keycloak, client_id)
        if found is not None and expected_id is None and found.get("redirectUris") == []:
            # Left over from an interrupted first save, before it was linked. Close it as well.
            expected_id = found["id"]
        # An identical client name alone does not prove ownership in this realm.
        if (found["id"] if found is not None else None) != expected_id:
            raise failed
        if found is not None:
            if found.get("enabled") is not False:
                sent = True
                keycloak.update_client(found["id"], {**found, "enabled": False})
            after = _find_one(keycloak, client_id)
            if after is None or after["id"] != found["id"] or after.get("enabled") is not False:
                raise failed
        store.mark_disabled(client_id)
        final = store.get_application(client_id)
        if not isinstance(final, Mapping) or final.get("disabled") not in (True, 1):
            raise failed
        if commit is not None:
            commit()
        done = True
    except SaveFailed:
        raise
    except (SyncFailed, *BACKEND_ERRORS, ConfigError, http.client.HTTPException):
        # Timeouts and every other Keycloak or store error mean "not closed".
        raise failed from None
    finally:
        if sent and not done:
            _LOG.error("Keycloak client may be closed while the record is open: %s", client_id)

    if other_realm is not None:
        live = record["environment"] == "live"
        try:
            other = other_realm("test" if live else "live")
            left = _find_one(other, client_id)
            if left is not None and left.get("enabled") is not False:
                other.update_client(left["id"], {"clientId": client_id, "enabled": False})
                left = _find_one(other, client_id)
                if left is None or left.get("enabled") is not False:
                    raise SyncFailed("client still open")
        except (SyncFailed, *BACKEND_ERRORS, ConfigError, http.client.HTTPException) as error:
            _LOG.error("client of the other environment not closed: %s %s", client_id, type(error).__name__)
            if live:
                raise PartlyClosed(
                    "Uygulama canlı ortamda kapandı. Deneme ortamındaki bağlantısı kapatılamadı. "
                    "Sayfayı yenilemeden yeniden kapatın. Sorun sürerse idpass desteğine haber verin."
                ) from None
            # A test application normally has no live client, so its closing does not wait for live.

    return {
        "organization": organization,
        "client_id": client_id,
        "environment": record["environment"],
        "disabled": True,
    }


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


class FrappeOrganizationAccess:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def has_read_permission(self, user: str, organization: str) -> bool:
        return bool(
            self._frappe.has_permission(
                ORGANIZATION_DOCTYPE, ptype="read", doc=organization, user=user
            )
        )

    def has_write_permission(self, user: str, organization: str) -> bool:
        return bool(
            self._frappe.has_permission(
                ORGANIZATION_DOCTYPE, ptype="write", doc=organization, user=user
            )
        )

    def is_admin_member(self, user: str, organization: str) -> bool:
        return bool(
            self._frappe.db.exists(
                MEMBER_DOCTYPE,
                {"organization": organization, "user": user, "role": ADMIN_ROLE},
            )
        )


class FrappeApplicationStore:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def _application_name(self, client_id: str, for_update: bool = False):
        return self._frappe.db.get_value(
            APPLICATION_DOCTYPE, {"client_id": client_id}, "name", for_update=for_update
        )

    def lock_organization(self, organization: str) -> bool:
        # SELECT ... FOR UPDATE inside the request transaction.
        found = self._frappe.db.get_value(
            ORGANIZATION_DOCTYPE, organization, "name", for_update=True
        )
        return found == organization

    def lock_application(self, client_id: str) -> bool:
        return bool(self._application_name(client_id, for_update=True))

    def has_application(self, organization: str, key: str, environment: str) -> bool:
        return bool(
            self._frappe.db.exists(
                APPLICATION_DOCTYPE,
                {"organization": organization, "name_key": key, "environment": environment},
            )
        )

    def client_id_taken(self, client_id: str) -> bool:
        return bool(
            self._frappe.db.exists(APPLICATION_DOCTYPE, {"client_id": client_id})
        )

    def get_application(self, client_id: str) -> dict | None:
        row = self._frappe.db.get_value(
            APPLICATION_DOCTYPE,
            {"client_id": client_id},
            [
                "organization",
                "application_name",
                "name_key",
                "client_id",
                "public_client",
                "environment",
                "keycloak_id",
                "disabled",
            ],
            as_dict=True,
        )
        return dict(row) if row else None

    def list_redirects(self, client_id: str) -> list:
        name = self._application_name(client_id)
        if not name:
            raise LookupError("application")
        return list(
            self._frappe.get_all(
                REDIRECT_DOCTYPE,
                filters={"application": name},
                pluck="redirect_uri",
                order_by="creation asc",
            )
        )

    def add_redirect(self, client_id: str, uri: str) -> None:
        name = self._application_name(client_id)
        if not name:
            raise LookupError("application")
        doc = self._frappe.get_doc(
            {
                "doctype": REDIRECT_DOCTYPE,
                "application": name,
                "redirect_uri": uri,
            }
        )
        from .records import insert_record

        insert_record(doc)

    def set_environment(self, client_id: str, environment: str) -> None:
        name = self._application_name(client_id, for_update=True)
        if not name:
            raise LookupError("application")
        doc = self._frappe.get_doc(APPLICATION_DOCTYPE, name)
        doc.set("environment", environment)
        from .records import save_record

        save_record(doc)
        # keycloak_id is read_only and belongs to one realm; reset it for the live realm sync.
        self._frappe.db.set_value(APPLICATION_DOCTYPE, name, "keycloak_id", None)

    def mark_disabled(self, client_id: str) -> None:
        name = self._application_name(client_id, for_update=True)
        if not name:
            raise LookupError("application")
        self._frappe.db.set_value(APPLICATION_DOCTYPE, name, "disabled", 1)

    def insert(
        self, *, organization: str, application_name: str, name_key: str, client_id: str, environment: str
    ) -> dict:
        doc = self._frappe.get_doc(
            {
                "doctype": APPLICATION_DOCTYPE,
                "organization": organization,
                "application_name": application_name,
                "name_key": name_key,
                "client_id": client_id,
                "public_client": 1,
                "environment": environment,
            }
        )
        from .records import insert_record

        insert_record(doc)
        return {
            "organization": doc.get("organization"),
            "application_name": doc.get("application_name"),
            "client_id": doc.get("client_id"),
        }


def _get_endpoint(fn):
    if _frappe is None:
        return fn
    return _frappe.whitelist(methods=["GET"])(fn)


def _post_endpoint(fn):
    if _frappe is None:
        return fn
    return _frappe.whitelist(methods=["POST"])(fn)


@_post_endpoint
def register(**body):
    """Frappe endpoint: idpass_cloud.applications.register"""
    body.pop("cmd", None)
    f = _require_frappe(None)
    try:
        return register_application(
            body,
            session=FrappeSessionUser(),
            access=FrappeOrganizationAccess(),
            store=FrappeApplicationStore(),
        )
    except (NotSignedIn, PermissionDenied) as error:
        f.throw(str(error), f.PermissionError)
    except Conflict as error:
        f.throw(str(error), f.DuplicateEntryError)
    except ApplicationError as error:
        f.throw(str(error), error_type(f, error))


@_get_endpoint
def application(**body):
    """Frappe endpoint: idpass_cloud.applications.application"""
    body.pop("cmd", None)
    f = _require_frappe(None)
    try:
        return get_application(
            body,
            session=FrappeSessionUser(),
            access=FrappeOrganizationAccess(),
            store=FrappeApplicationStore(),
        )
    except (NotSignedIn, PermissionDenied) as error:
        f.throw(str(error), f.PermissionError)
    except ApplicationError as error:
        f.throw(str(error), error_type(f, error))


@_post_endpoint
def set_environment(**body):
    """Frappe endpoint: idpass_cloud.applications.set_environment"""
    from .client_sync import NotSignedIn as NoSession, PermissionDenied as NoRight, SyncError, save_with_client

    body.pop("cmd", None)
    f = _require_frappe(None)
    try:
        return save_with_client(
            body.get("client_id"),
            lambda: set_application_environment(
                body,
                session=FrappeSessionUser(),
                access=FrappeOrganizationAccess(),
                store=FrappeApplicationStore(),
            ),
        )
    except (NoSession, NoRight) as error:
        f.throw(str(error), f.PermissionError)
    except SyncError:
        temporary_failure(f, "Ayarlar kaydedilemedi. Biraz bekleyin ve yeniden deneyin. Sorun sürerse idpass desteğine haber verin.")
    except (NotSignedIn, PermissionDenied) as error:
        f.throw(str(error), f.PermissionError)
    except Conflict as error:
        f.throw(str(error), f.DuplicateEntryError)
    except InvalidAddress as error:
        # Still a 417. The name tells a page that the address is wrong.
        f.throw(str(error), type("InvalidAddress", (f.ValidationError,), {}))
    except ApplicationError as error:
        f.throw(str(error), error_type(f, error))


@_post_endpoint
def disable(**body):
    """Frappe endpoint: idpass_cloud.applications.disable"""
    from .client_sync import KeycloakClientAdmin, NotSignedIn as NoSession, PermissionDenied as NoRight, SyncError, in_turn

    body.pop("cmd", None)
    f = _require_frappe(None)
    try:
        return in_turn(
            body.get("client_id"),
            lambda turn: disable_application(
                body,
                session=FrappeSessionUser(),
                access=FrappeOrganizationAccess(),
                store=FrappeApplicationStore(),
                other_realm=KeycloakClientAdmin.from_frappe,
                release=turn.release_in_turn,
                commit=turn.commit,
            ),
        )
    except (NoSession, NoRight) as error:
        f.throw(str(error), f.PermissionError)
    except SyncError:
        temporary_failure(f, "Uygulama kapatılamadı. Yeniden deneyebilirsiniz.")
    except (NotSignedIn, PermissionDenied) as error:
        f.throw(str(error), f.PermissionError)
    except ApplicationError as error:
        # Raising rolls the request transaction back, so the record stays open. PartlyClosed is the
        # exception: the closing is already committed.
        f.throw(str(error), error_type(f, error))
