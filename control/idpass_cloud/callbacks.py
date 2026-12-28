"""ID-144: Save the exact return address of a web application.

Only one full HTTPS address is accepted. Wildcards and address patterns are rejected, because
a pattern such as https://*.example/geri could authorize another site. The address is checked
completely before anything is written. A rejected address therefore leaves the saved list as it was.

Only a signed-in user with Frappe write permission on the application may add an address.
The address goes only to the allow list of that one client. The endpoint also gives it to the
sign-in service. It saves the address only if that worked, so a listed address works at sign-in.

Standalone use: add_redirect_uri() takes injected session, access and store.
Production use: the add() endpoint wires the real Frappe objects.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from urllib.parse import urlsplit, urlunsplit

from .outage import error_type, temporary_failure

try:  # Frappe is only present on a real site. The core logic runs without it.
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None
    BACKEND_ERRORS = (LookupError, OSError, RuntimeError, TypeError, ValueError)
else:
    from .records import BACKEND_ERRORS

APPLICATION_DOCTYPE = "Idpass Application"
REDIRECT_DOCTYPE = "Idpass Redirect URI"
ALLOWED_FIELDS = frozenset({"client_id", "redirect_uri"})
MAX_URI_LENGTH = 2048
CLIENT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")
LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
# Visible ASCII only. Spaces, control and non-ASCII characters are refused.
VISIBLE_ASCII = re.compile(r"^[\x21-\x7e]+$")


class CallbackError(Exception):
    """Base error. The message is safe to show to the user."""


class InvalidRequest(CallbackError):
    pass


class InvalidRedirect(CallbackError):
    pass


class AddressLimit(InvalidRedirect):
    pass


class NotSignedIn(CallbackError):
    pass


class PermissionDenied(CallbackError):
    pass


class SaveFailed(CallbackError):
    temporary = True


class ApplicationClosed(CallbackError):
    pass


def _bad(reason: str = "Dönüş adresi tam bir HTTPS adresi olmalı.") -> InvalidRedirect:
    """The message tells the person what to change in the address."""
    return InvalidRedirect(reason)


def _valid_host(host: str) -> bool:
    if len(host) > 253:
        return False
    labels = host.split(".")
    if len(labels) < 2 or not all(LABEL.fullmatch(label) for label in labels):
        return False
    # A numeric last label means an IP address, not a site name.
    return not labels[-1].isdigit()


def validate_redirect_uri(value: object) -> str:
    """Return the address unchanged if it is one exact HTTPS address, otherwise raise."""
    if not isinstance(value, str) or not value:
        raise _bad("Dönüş adresini yazın.")
    if len(value) > MAX_URI_LENGTH:
        raise _bad(f"Adres çok uzun. Adres en çok {MAX_URI_LENGTH} karakter olabilir.")
    if not VISIBLE_ASCII.fullmatch(value) or "\\" in value:
        raise _bad("Adreste boşluk, Türkçe harf ya da ters eğik çizgi olamaz.")
    lowered = value.lower()
    # No wildcard in any form, also not percent-encoded.
    if "*" in value or "%2a" in lowered:
        raise _bad("Adreste * işareti olamaz. Adresin tamamını yazın.")
    if not value.startswith("https://"):
        raise _bad("Adres https:// ile başlamalı.")
    if "#" in value:
        raise _bad("Adreste # işareti olamaz.")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        raise _bad() from None
    if parts.scheme != "https":
        raise _bad()
    if "@" in parts.netloc:
        raise _bad("Site adında @ işareti olamaz.")
    if parts.netloc != parts.netloc.lower():
        raise _bad("Site adını küçük harfle yazın.")
    host = parts.hostname or ""
    expected_netloc = host if port is None else f"{host}:{port}"
    # The host must be written in lower case and the port without extras such as ":0443".
    if parts.netloc != expected_netloc or not _valid_host(host):
        raise _bad()
    if port == 443:
        raise _bad("Site adından sonra :443 yazmayın.")
    if port is not None and not 1 <= port <= 65535:
        raise _bad()
    if not parts.path.startswith("/"):
        raise _bad("Site adından sonra / yazın.")
    for segment in parts.path.split("/"):
        if segment in (".", "..") or "%2e" in segment.lower():
            raise _bad()
    # Parsing and joining again must give the same text. Otherwise the stored text is ambiguous.
    if urlunsplit(parts) != value:
        raise _bad()
    return value


def add_redirect_uri(body: object, *, session, access, store) -> dict:
    """Add one exact return address to one client's allow list.

    session.current_user() -> str
    access.can_manage_application(user, client_id) -> bool
    store.lock_application(client_id) -> bool           False when it does not exist
    store.is_disabled(client_id) -> bool                True when the application is closed
    store.list_redirects(client_id) -> list[str]
    store.add_redirect(client_id, uri) -> None
    """
    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    if set(body) - ALLOWED_FIELDS:
        raise InvalidRequest("İstekte izin verilmeyen alan var")
    client_id = body.get("client_id")
    if not isinstance(client_id, str) or not CLIENT_ID.fullmatch(client_id):
        raise InvalidRequest("Uygulama numarası geçersiz")
    # Checked before any read or write, so a rejected address changes nothing.
    uri = validate_redirect_uri(body.get("redirect_uri"))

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
        closed = store.is_disabled(client_id)
        before = store.list_redirects(client_id)
    except BACKEND_ERRORS:
        raise SaveFailed("Dönüş adresi kaydedilemedi") from None
    if closed is not False:
        raise ApplicationClosed("Bu uygulama kapalı. Dönüş adresi ekleyemezsiniz.")
    if not isinstance(before, (list, tuple)) or not all(
        isinstance(item, str) for item in before
    ):
        raise SaveFailed("Dönüş adresi kaydedilemedi")
    if uri in before:
        return {"client_id": client_id, "redirect_uri": uri, "status": "exists"}

    if len(before) >= 50:
        raise AddressLimit(
            "Adres eklenmedi. Bu uygulamada zaten 50 dönüş adresi var ve yenisi eklenemez. "
            "Kayıtlı adreslerden birini kullanın."
        )

    try:
        store.add_redirect(client_id, uri)
        after = store.list_redirects(client_id)
    except BACKEND_ERRORS:
        raise SaveFailed("Dönüş adresi kaydedilemedi") from None
    # The new address must be there once and no earlier address may be lost.
    if (
        not isinstance(after, (list, tuple))
        or list(after).count(uri) != 1
        or any(item not in after for item in before)
    ):
        raise SaveFailed("Dönüş adresi kaydedilemedi")
    return {"client_id": client_id, "redirect_uri": uri, "status": "added"}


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
    return frappe_module.db.get_value(
        APPLICATION_DOCTYPE, {"client_id": client_id}, "name", for_update=for_update
    )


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


class FrappeRedirectStore:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def _name(self, client_id: str) -> str:
        name = _application_name(self._frappe, client_id)
        if not name:
            raise LookupError("application")
        return name

    def lock_application(self, client_id: str) -> bool:
        # SELECT ... FOR UPDATE inside the request transaction.
        return bool(_application_name(self._frappe, client_id, for_update=True))

    def is_disabled(self, client_id: str) -> bool:
        # A locking read returns the latest committed value. A plain read may return the value
        # from before a closing that this request waited for.
        return bool(
            self._frappe.db.get_value(
                APPLICATION_DOCTYPE, self._name(client_id), "disabled", for_update=True
            )
        )

    def list_redirects(self, client_id: str) -> list:
        return list(
            self._frappe.get_all(
                REDIRECT_DOCTYPE,
                filters={"application": self._name(client_id)},
                pluck="redirect_uri",
            )
        )

    def add_redirect(self, client_id: str, uri: str) -> None:
        from .records import insert_record

        doc = self._frappe.get_doc(
            {
                "doctype": REDIRECT_DOCTYPE,
                "application": self._name(client_id),
                "redirect_uri": uri,
            }
        )
        insert_record(doc)


def _post_endpoint(fn):
    if _frappe is None:
        return fn
    return _frappe.whitelist(methods=["POST"])(fn)


@_post_endpoint
def add(**body):
    """Frappe endpoint: idpass_cloud.callbacks.add"""
    from .client_sync import NotSignedIn as NoSession, PermissionDenied as NoRight, SyncError, save_with_client

    body.pop("cmd", None)
    try:
        return save_with_client(
            body.get("client_id"),
            lambda: add_redirect_uri(
                body,
                session=FrappeSessionUser(),
                access=FrappeApplicationAccess(),
                store=FrappeRedirectStore(),
            ),
        )
    except (NoSession, NoRight) as error:
        _require_frappe(None).throw(str(error), _frappe.PermissionError)
    except SyncError:
        temporary_failure(_require_frappe(None), "Dönüş adresi eklenemedi")
    except (NotSignedIn, PermissionDenied) as error:
        _require_frappe(None).throw(str(error), _frappe.PermissionError)
    except (ApplicationClosed, AddressLimit) as error:
        # Still a 417. The name tells a page that the address itself is not wrong.
        kind = type(type(error).__name__, (_frappe.ValidationError,), {})
        _require_frappe(None).throw(str(error), kind)
    except CallbackError as error:
        _require_frappe(None).throw(str(error), error_type(_frappe, error))
