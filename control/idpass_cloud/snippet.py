"""ID-164: Show the developer a ready setup example for one application.

The example is built only from public fields of the server record: the client id, the chosen
environment's Keycloak address and realm, and a registered return address. A public client has
no secret, so the example never holds a secret. Any extra field in the record, such as a secret
or a user's data, is never read into the example.

Only a signed-in user with Frappe read permission on the application gets the example. A user
without permission gets the same refusal as for a missing application, and the record is not read.

The environment in the request only selects. It must equal the environment saved in the record.
The Keycloak address comes from site_config, never from the request.

Standalone use: setup_snippet() takes injected session, access, applications and realms.
Production use: the example() endpoint wires the real Frappe objects.
"""

from __future__ import annotations

import json
import re
import urllib.parse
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
ENVIRONMENTS = ("test", "live")
LANGUAGES = ("javascript", "frappe")
FRAPPE_CALLBACK = "/api/method/idpass_cloud.login.callback"
ALLOWED_FIELDS = frozenset({"client_id", "environment", "language", "redirect_uri"})
CLIENT_ID = re.compile(r"^idpass-[0-9a-f]{32}$")
REALM_NAME = re.compile(r"^[A-Za-z0-9._-]{1,255}$")
LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
# Visible ASCII without quotes, angle brackets, backslash or backtick.
SAFE_URI_TEXT = re.compile(r"^[!#-&(-;=?-\[\]-_a-z|~]+$")
MAX_URI_LENGTH = 2048


class SnippetError(Exception):
    """Base error. The message is safe to show to the user."""


class InvalidRequest(SnippetError):
    pass


class NotSignedIn(SnippetError):
    pass


class PermissionDenied(SnippetError):
    pass


class ReadFailed(SnippetError):
    pass


def _https_url(value: object, *, allow_path: bool) -> str | None:
    """Return the value if it is one exact HTTPS address, otherwise None."""
    if not isinstance(value, str) or not 0 < len(value) <= MAX_URI_LENGTH:
        return None
    if not SAFE_URI_TEXT.fullmatch(value) or "*" in value or "%2a" in value.lower():
        return None
    try:
        parts = urllib.parse.urlsplit(value)
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname or ""
    labels = host.split(".")
    if (
        parts.scheme != "https"
        or "@" in parts.netloc
        or parts.fragment
        or parts.netloc != (host if port is None else f"{host}:{port}")
        or len(labels) < 2
        or not all(LABEL.fullmatch(label) for label in labels)
        or labels[-1].isdigit()
    ):
        return None
    if allow_path:
        if not parts.path.startswith("/"):
            return None
    elif parts.query or (parts.path and not parts.path.startswith("/")):
        return None
    return value


def _js(value: str) -> str:
    """A JavaScript string literal that is also safe inside an HTML page."""
    text = json.dumps(value, ensure_ascii=True)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def _javascript(url: str, realm: str, client_id: str, redirect_uri: str) -> str:
    return "\n".join([
        'import Keycloak from "keycloak-js";',
        "",
        "const keycloak = new Keycloak({",
        f"  url: {_js(url)},",
        f"  realm: {_js(realm)},",
        f"  clientId: {_js(client_id)},",
        "});",
        "",
        "await keycloak.init({",
        '  onLoad: "login-required",',
        '  pkceMethod: "S256",',
        f"  redirectUri: {_js(redirect_uri)},",
        "});",
        "",
    ])


def _frappe_settings(url: str, realm: str, client_id: str, redirect_uri: str) -> str:
    """Generate site_config.json fields for sdk/frappe/login.py. Bind users only on the server."""
    callback = urllib.parse.urlsplit(redirect_uri)
    if redirect_uri != f"https://{callback.netloc}{FRAPPE_CALLBACK}":
        raise InvalidRequest("Frappe için kayıtlı giriş dönüş adresini seçin")
    if "?" in url or "#" in url or realm in (".", "..") or not url.startswith("https://"):
        raise ReadFailed("Bağlantı ayarları okunamadı")
    return json.dumps({"idpass": {
        "issuer": f"{url}/realms/{realm}",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "users": {},
    }}, indent=2)


def _clean_realm(item: object) -> tuple[str, str]:
    if not isinstance(item, Mapping):
        raise ReadFailed("Bağlantı ayarları okunamadı")
    url = _https_url(item.get("url"), allow_path=False)
    realm = item.get("realm")
    if url is None or not isinstance(realm, str) or not REALM_NAME.fullmatch(realm):
        raise ReadFailed("Bağlantı ayarları okunamadı")
    return url.rstrip("/"), realm


def setup_snippet(body: object, *, session, access, applications, realms) -> dict:
    """Return a copyable setup example for one application in one environment.

    session.current_user() -> str
    access.can_view_application(user, client_id) -> bool
    applications.public_fields(client_id) -> {client_id, environment, public_client, redirect_uris}
    realms -> {"test": {"url", "realm"}, "live": {"url", "realm"}}   public values only
    """
    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    if set(body) - ALLOWED_FIELDS:
        raise InvalidRequest("İstekte izin verilmeyen alan var")
    client_id = body.get("client_id")
    if not isinstance(client_id, str) or not CLIENT_ID.fullmatch(client_id):
        raise InvalidRequest("Uygulama numarası geçersiz")
    environment = body.get("environment")
    if environment not in ENVIRONMENTS:
        raise InvalidRequest("Ortamı seçin")
    language = body.get("language")
    if language not in LANGUAGES:
        raise InvalidRequest("Bu dil için örnek yok")
    chosen_uri = body.get("redirect_uri")
    if chosen_uri is not None and _https_url(chosen_uri, allow_path=True) is None:
        raise InvalidRequest("Dönüş adresi geçersiz")

    try:
        user = session.current_user()
    except NotSignedIn:
        raise
    except BACKEND_ERRORS:
        raise NotSignedIn("Oturum doğrulanamadı") from None
    if not isinstance(user, str) or user.strip() in ("", "Guest"):
        raise NotSignedIn("Oturum doğrulanamadı")

    # Checked before the record is read. A missing and a foreign application look the same.
    denied = PermissionDenied("Bu uygulamanın örneğini göremezsiniz")
    try:
        allowed = access.can_view_application(user, client_id) is True
    except BACKEND_ERRORS:
        allowed = False
    if not allowed:
        raise denied

    try:
        record = applications.public_fields(client_id)
    except BACKEND_ERRORS:
        raise ReadFailed("Uygulama bilgisi okunamadı") from None
    if not isinstance(record, Mapping) or record.get("client_id") != client_id:
        raise denied
    if record.get("public_client") not in (1, True):
        # A confidential client needs a secret. That never goes into an example.
        raise ReadFailed("Bu uygulama için örnek gösterilemez")
    if record.get("environment") not in ENVIRONMENTS:
        raise ReadFailed("Uygulamanın ortamı belirsiz")
    if record["environment"] != environment:
        raise InvalidRequest("Bu uygulama seçilen ortamda değil")

    saved = record.get("redirect_uris")
    if not isinstance(saved, (list, tuple)):
        raise ReadFailed("Uygulama bilgisi okunamadı")
    registered = [uri for uri in saved if _https_url(uri, allow_path=True) is not None]
    if chosen_uri is not None:
        if chosen_uri not in registered:
            raise InvalidRequest("Bu dönüş adresi kayıtlı değil")
        redirect_uri = chosen_uri
    elif len(registered) == 1:
        redirect_uri = registered[0]
    elif not registered:
        raise InvalidRequest("Önce bir dönüş adresi kaydedin")
    else:
        raise InvalidRequest("Dönüş adresini seçin")

    if not isinstance(realms, Mapping):
        raise ReadFailed("Bağlantı ayarları okunamadı")
    url, realm = _clean_realm(realms.get(environment))
    render = _frappe_settings if language == "frappe" else _javascript

    return {
        "client_id": client_id,
        "environment": environment,
        "language": language,
        "url": url,
        "realm": realm,
        "redirect_uri": redirect_uri,
        "code": render(url, realm, client_id, redirect_uri),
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


def _application_name(frappe_module, client_id: str):
    return frappe_module.db.get_value(APPLICATION_DOCTYPE, {"client_id": client_id}, "name")


class FrappeSnippetAccess:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def can_view_application(self, user: str, client_id: str) -> bool:
        name = _application_name(self._frappe, client_id)
        if not name:
            return False
        f = self._frappe
        organization = f.db.get_value(APPLICATION_DOCTYPE, name, "organization")
        if not organization:
            return False
        if f.has_permission(APPLICATION_DOCTYPE, ptype="read", doc=name, user=user) and f.db.exists(
            "Idpass Organization Member",
            {"organization": organization, "user": user, "role": "Admin"},
        ):
            return True
        try:
            from .team import is_accepted_developer
        except ImportError:
            return False
        return is_accepted_developer(f, user, client_id, organization)


class FrappeApplicationFields:
    """Reads only the public fields. Secret fields are never selected."""

    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def public_fields(self, client_id: str) -> dict | None:
        f = self._frappe
        row = f.db.get_value(
            APPLICATION_DOCTYPE, {"client_id": client_id},
            ["name", "client_id", "environment", "public_client"], as_dict=True,
        )
        if not row:
            return None
        uris = f.get_all(REDIRECT_DOCTYPE, filters={"application": row["name"]}, pluck="redirect_uri",
                         order_by="creation asc")
        return {
            "client_id": row.get("client_id"),
            "environment": row.get("environment"),
            "public_client": row.get("public_client"),
            "redirect_uris": list(uris),
        }


def public_realms_from_frappe(frappe_module=None) -> dict:
    """Copy only url and realm from site_config idpass_environments. Admin secrets stay behind."""
    config = _require_frappe(frappe_module).conf.get("idpass_environments")
    if not isinstance(config, Mapping):
        return {}
    realms = {}
    for environment in ENVIRONMENTS:
        item = config.get(environment)
        if isinstance(item, Mapping):
            realms[environment] = {"url": item.get("url"), "realm": item.get("realm")}
    return realms


def _get_endpoint(fn):
    if _frappe is None:
        return fn
    return _frappe.whitelist(methods=["GET"])(fn)


@_get_endpoint
def example(**body):
    """Frappe endpoint: idpass_cloud.snippet.example"""
    body.pop("cmd", None)
    f = _require_frappe(None)
    try:
        return setup_snippet(
            body, session=FrappeSessionUser(), access=FrappeSnippetAccess(),
            applications=FrappeApplicationFields(), realms=public_realms_from_frappe(),
        )
    except (NotSignedIn, PermissionDenied) as error:
        f.throw(str(error), f.PermissionError)
    except SnippetError as error:
        f.throw(str(error), f.ValidationError)
