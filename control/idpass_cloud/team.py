"""ID-207: Give a developer limited rights on one application only.

The organization owner invites a developer to one application. The invitation is saved in Frappe
and bound to that one client id. The organization is read from the application record, never
from the request. Only an owner of that organization may invite.

The developer accepts the invitation in their own signed-in session. Only then does the right
start. The right has one scope: managing the connection of that one application. It never
spreads to other applications or to the organization. Subscription and plan changes stay with
the organization owner. Developer rights are never even consulted for them.

Nothing here changes a plan or starts a payment. require_subscription_manager() only says
whether a caller may go on to the billing step.

Standalone use: the functions take injected session, access and store.
Production use: the invite(), mine(), accept() and the two check endpoints wire the Frappe objects.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

from .locks import lock_and_refresh
from .outage import error_type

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
DEVELOPER_DOCTYPE = "Idpass Application Developer"
ADMIN_ROLE = "Admin"
CONNECTION_SCOPE = "connection"
INVITED = "Invited"
ACCEPTED = "Accepted"
ENVIRONMENTS = ("test", "live")
# The page where an invited person accepts. The folder in www has the same name.
INVITATIONS_ROUTE = "/invitations"
ORGANIZATION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,139}$")
CLIENT_ID = re.compile(r"^idpass-[0-9a-f]{32}$")
EMAIL = re.compile(
    r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
MAX_EMAIL_LENGTH = 254


class TeamError(Exception):
    """Base error. The message is safe to show to the user.

    `reason` is a fixed word for a caller that shows its own text, such as the panel.
    """

    def __init__(self, message: str, reason: str | None = None):
        super().__init__(message)
        self.reason = reason


class InvalidRequest(TeamError):
    pass


class NotSignedIn(TeamError):
    pass


class PermissionDenied(TeamError):
    pass


class TooManyInvitations(TeamError):
    pass


class SaveFailed(TeamError):
    temporary = True


class ReadFailed(TeamError):
    temporary = True


def _fields(body: object, allowed: frozenset) -> Mapping:
    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    if set(body) != allowed:
        raise InvalidRequest("İstekte izin verilmeyen ya da eksik alan var")
    return body


def _client_id(value: object) -> str:
    if not isinstance(value, str) or not CLIENT_ID.fullmatch(value):
        raise InvalidRequest("Uygulama numarası geçersiz")
    return value


def _email(value: object) -> str:
    if not isinstance(value, str):
        raise InvalidRequest("E-posta adresi geçersiz")
    email = value.strip().lower()
    if len(email) > MAX_EMAIL_LENGTH or not EMAIL.fullmatch(email) or ".." in email:
        raise InvalidRequest("E-posta adresi geçersiz")
    return email


def _user(session) -> str:
    try:
        user = session.current_user()
    except NotSignedIn:
        raise
    except BACKEND_ERRORS:
        raise NotSignedIn("Oturum doğrulanamadı") from None
    if not isinstance(user, str) or user.strip() in ("", "Guest"):
        raise NotSignedIn("Oturum doğrulanamadı")
    return user


def _organization_of(store, client_id: str, denied: Exception) -> str:
    try:
        organization = store.application_organization(client_id)
    except BACKEND_ERRORS:
        raise denied from None
    if not isinstance(organization, str) or not ORGANIZATION_ID.fullmatch(organization):
        # A missing application and a foreign one get the same answer.
        raise denied
    return organization


def _is_owner(access, user: str, organization: str) -> bool:
    try:
        return access.is_owner(user, organization) is True
    except BACKEND_ERRORS:
        return False


def invite_developer(body: object, *, session, access, store, mail) -> dict:
    """The organization owner invites a developer to manage one application's connection.

    session.current_user() -> str
    access.is_owner(user, organization) -> bool
    store.application_organization(client_id) -> str | None
    store.save_invitation(client_id=, organization=, email=, scope=) -> {client_id, email, scope, status}
    mail.send(client_id=, organization=, email=) -> bool    False if one was queued or sent just before

    It puts the message in the queue. If it cannot, the
    whole request fails, so that no new invitation stays that nobody hears about. An earlier one stays.
    """
    body = _fields(body, frozenset({"client_id", "email"}))
    client_id = _client_id(body["client_id"])
    email = _email(body["email"])
    user = _user(session)

    denied = PermissionDenied("Bu uygulamaya geliştirici davet edemezsiniz")
    organization = _organization_of(store, client_id, denied)
    if not _is_owner(access, user, organization):
        raise denied

    try:
        record = store.save_invitation(
            client_id=client_id,
            organization=organization,
            email=email,
            scope=CONNECTION_SCOPE,
        )
    except BACKEND_ERRORS:
        raise SaveFailed("Davet kaydedilemedi") from None
    if (
        not isinstance(record, Mapping)
        or record.get("client_id") != client_id
        or record.get("email") != email
        or record.get("scope") != CONNECTION_SCOPE
        or record.get("status") not in (INVITED, ACCEPTED)
    ):
        raise SaveFailed("Davet kaydedilemedi")
    queued = False
    if record["status"] == INVITED:
        try:
            queued = mail.send(client_id=client_id, organization=organization, email=email)
        except BACKEND_ERRORS:
            raise SaveFailed(
                "Davet e-postası gönderilemedi. Biraz sonra yeniden deneyin", "invitation_mail_failed"
            ) from None
    return {
        "client_id": client_id,
        "email": email,
        "scope": CONNECTION_SCOPE,
        "status": record["status"],
        "email_queued": queued,
    }


def list_invitations(body: object, *, session, access, store) -> dict:
    """The organization owner sees who is invited to one application.

    store.invitations_of(client_id, organization) -> list[{client_id, organization, user, status, email_failed}]
    """
    body = _fields(body, frozenset({"client_id"}))
    client_id = _client_id(body["client_id"])
    user = _user(session)
    denied = PermissionDenied("Bu uygulamanın davetlerini göremezsiniz")
    organization = _organization_of(store, client_id, denied)
    if not _is_owner(access, user, organization):
        raise denied

    failed = ReadFailed("Davetler okunamadı")
    try:
        rows = store.invitations_of(client_id, organization)
    except BACKEND_ERRORS:
        raise failed from None
    invitations = []
    for row in rows:
        # One foreign row means the read is not trusted at all.
        if (
            not isinstance(row, Mapping)
            or row.get("client_id") != client_id
            or row.get("organization") != organization
            or not isinstance(row.get("user"), str)
            or row.get("status") not in (INVITED, ACCEPTED)
        ):
            raise failed
        invitations.append(
            {
                "email": row["user"],
                "status": row["status"],
                "email_failed": row["status"] == INVITED and row.get("email_failed") is True,
            }
        )
    return {"client_id": client_id, "invitations": sorted(invitations, key=lambda i: i["email"])}


def accept_invitation(body: object, *, session, store) -> dict:
    """The invited person accepts in their own session. The user comes from the session only.

    store.accept_invitation(client_id, user) -> bool    True only if an invitation for user existed

    Accepting again with the same account is a success: the first answer may have been lost.
    """
    body = _fields(body, frozenset({"client_id"}))
    client_id = _client_id(body["client_id"])
    user = _user(session)
    try:
        email = _email(user)
    except InvalidRequest:
        raise PermissionDenied("Bu davet size ait değil") from None
    try:
        accepted = store.accept_invitation(client_id, email)
    except BACKEND_ERRORS:
        raise SaveFailed("Davet kabul edilemedi") from None
    if accepted is not True:
        raise PermissionDenied("Bu davet size ait değil")
    return {"client_id": client_id, "scope": CONNECTION_SCOPE, "status": ACCEPTED}


def my_invitations(body: object, *, session, store) -> dict:
    """The signed-in person sees only their own invitations. The user comes from the session only.

    An accepted one also carries the return addresses, because this person may add to them.

    store.invitations_for(user) -> list[{client_id, application_name, organization_name, environment,
                                         user, status, disabled, redirect_uris}]
    """
    _fields(body, frozenset())
    user = _user(session)
    try:
        email = _email(user)
    except InvalidRequest:
        # An account without an e-mail address cannot be invited.
        return {"waiting": [], "accepted": []}

    failed = ReadFailed("Davetler okunamadı")
    try:
        rows = store.invitations_for(email)
    except BACKEND_ERRORS:
        raise failed from None
    waiting, accepted = [], []
    for row in rows:
        # One foreign or broken row means the read is not trusted at all.
        if (
            not isinstance(row, Mapping)
            or row.get("user") != email
            or row.get("status") not in (INVITED, ACCEPTED)
            or row.get("environment") not in ENVIRONMENTS
            or not isinstance(row.get("client_id"), str)
            or not CLIENT_ID.fullmatch(row["client_id"])
            or not all(
                isinstance(row.get(key), str) and row[key]
                for key in ("application_name", "organization_name")
            )
        ):
            raise failed
        item = {
            key: row[key]
            for key in ("client_id", "application_name", "organization_name", "environment")
        }
        item["disabled"] = bool(row.get("disabled"))
        if row["status"] == ACCEPTED:
            uris = row.get("redirect_uris")
            if not isinstance(uris, list) or not all(isinstance(uri, str) for uri in uris):
                raise failed
            accepted.append({**item, "redirect_uris": sorted(uris)})
        else:
            waiting.append(item)

    def order(item):
        return item["organization_name"], item["application_name"], item["client_id"]

    return {"waiting": sorted(waiting, key=order), "accepted": sorted(accepted, key=order)}


def can_manage_connection(user: str, client_id: str, *, access, store) -> bool:
    """True for the owner of the application's organization or an accepted developer of it."""
    if (
        not isinstance(user, str)
        or user.strip() in ("", "Guest")
        or not isinstance(client_id, str)
        or not CLIENT_ID.fullmatch(client_id)
    ):
        return False
    try:
        organization = store.application_organization(client_id)
    except BACKEND_ERRORS:
        return False
    if not isinstance(organization, str) or not ORGANIZATION_ID.fullmatch(organization):
        return False
    if _is_owner(access, user, organization):
        return True
    try:
        grant = store.developer_grant(client_id, user.strip().lower())
    except BACKEND_ERRORS:
        return False
    return _matches_grant(grant, client_id, organization)


def _matches_grant(grant, client_id: str, organization: str) -> bool:
    return (
        isinstance(grant, Mapping)
        and grant.get("client_id") == client_id
        and grant.get("organization") == organization
        and grant.get("scope") == CONNECTION_SCOPE
        and grant.get("status") == ACCEPTED
    )


def require_connection_manager(body: object, *, session, access, store) -> dict:
    """Gate for connection settings of one application (return addresses, client sync)."""
    body = _fields(body, frozenset({"client_id"}))
    client_id = _client_id(body["client_id"])
    user = _user(session)
    if not can_manage_connection(user, client_id, access=access, store=store):
        raise PermissionDenied("Bu uygulamanın bağlantısını yönetemezsiniz")
    return {"client_id": client_id, "scope": CONNECTION_SCOPE}


def require_subscription_manager(body: object, *, session, access) -> dict:
    """Gate for any subscription or plan change. Only the organization owner passes.

    Application developer rights are not consulted here at all.
    """
    if not isinstance(body, Mapping) or "organization" not in body:
        raise InvalidRequest("İstek geçersiz")
    organization = body.get("organization")
    if not isinstance(organization, str) or not ORGANIZATION_ID.fullmatch(organization):
        raise InvalidRequest("Kurum numarası geçersiz")
    user = _user(session)
    if not _is_owner(access, user, organization):
        raise PermissionDenied("Aboneliği yalnız kurum sahibi değiştirebilir")
    return {"organization": organization}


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


class FrappeTeamAccess:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def is_owner(self, user: str, organization: str) -> bool:
        f = self._frappe
        return bool(
            user == f.session.user
            and f.has_permission(
                ORGANIZATION_DOCTYPE, ptype="write", doc=organization, user=user
            )
            and f.db.get_value(ORGANIZATION_DOCTYPE, organization, "owner_user") == user
            and f.db.exists(
                MEMBER_DOCTYPE,
                {"organization": organization, "user": user, "role": ADMIN_ROLE},
            )
        )


class FrappeTeamStore:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def _application(self, client_id: str, for_update: bool = False):
        return self._frappe.db.get_value(
            APPLICATION_DOCTYPE,
            {"client_id": client_id},
            ["name", "organization", "disabled"],
            as_dict=True,
            for_update=for_update,
        )

    def application_organization(self, client_id: str):
        row = self._application(client_id)
        return row.get("organization") if row else None

    def save_invitation(
        self, *, client_id: str, organization: str, email: str, scope: str
    ) -> dict:
        f = self._frappe
        # One invitation at a time, for every application: invitation_mail counts the messages of the
        # sender and of the person after this, and those can belong to different organizations.
        lock_and_refresh(f, "DocType", DEVELOPER_DOCTYPE)
        # No second lock_and_refresh() here: its commit would let go of the lock above.
        row = self._application(client_id, for_update=True)
        if not row or row.get("organization") != organization:
            raise LookupError("application")
        if row.get("disabled"):
            # accept_invitation() refuses it too, so the message would lead nowhere.
            raise InvalidRequest("Bu uygulama kapalı. Davet gönderemezsiniz", "application_disabled")
        existing = f.db.get_value(
            DEVELOPER_DOCTYPE,
            {"application": row["name"], "user": email},
            ["client_id", "user", "scope", "status"],
            as_dict=True,
        )
        if existing:
            return {
                "client_id": existing.get("client_id"),
                "email": existing.get("user"),
                "scope": existing.get("scope"),
                "status": existing.get("status"),
            }
        doc = f.get_doc(
            {
                "doctype": DEVELOPER_DOCTYPE,
                "application": row["name"],
                "client_id": client_id,
                "organization": organization,
                "user": email,
                "scope": scope,
                "status": INVITED,
            }
        )
        from .records import insert_record

        insert_record(doc)
        return {
            "client_id": doc.get("client_id"),
            "email": doc.get("user"),
            "scope": doc.get("scope"),
            "status": doc.get("status"),
        }

    def invitations_of(self, client_id: str, organization: str) -> list:
        from .invitation_mail import failed_mails

        rows = self._frappe.get_all(
            DEVELOPER_DOCTYPE,
            filters={"client_id": client_id, "organization": organization},
            fields=["name", "client_id", "organization", "user", "status"],
        )
        failed = failed_mails(self._frappe, [row["name"] for row in rows])
        return [{**row, "email_failed": row["name"] in failed} for row in rows]

    def invitations_for(self, user: str) -> list:
        f = self._frappe
        account = f.session.user
        if not account or account == "Guest" or account.lower() != user:
            raise LookupError("session")
        grants = f.get_all(
            DEVELOPER_DOCTYPE,
            filters={"user": user, "scope": CONNECTION_SCOPE},
            fields=["application", "organization", "client_id", "user", "status", "accepted_by"],
        )
        rows = []
        for grant in grants:
            # A right belongs to the account that accepted it, as in developer_grant().
            if grant["status"] == ACCEPTED and grant["accepted_by"] != account:
                continue
            app = f.db.get_value(
                APPLICATION_DOCTYPE,
                {
                    "name": grant["application"],
                    "organization": grant["organization"],
                    "client_id": grant["client_id"],
                },
                ["application_name", "environment", "disabled"],
                as_dict=True,
            )
            # The application is gone or moved. accept_invitation() refuses this one too.
            if not app:
                continue
            row = {
                "client_id": grant["client_id"],
                "user": grant["user"],
                "status": grant["status"],
                "application_name": app["application_name"],
                "environment": app["environment"],
                "disabled": app["disabled"],
                "organization_name": f.db.get_value(
                    ORGANIZATION_DOCTYPE, grant["organization"], "organization_name"
                ),
            }
            if grant["status"] == ACCEPTED:
                row["redirect_uris"] = list(
                    f.get_all(
                        REDIRECT_DOCTYPE,
                        filters={"application": grant["application"]},
                        pluck="redirect_uri",
                    )
                )
            rows.append(row)
        return rows

    def accept_invitation(self, client_id: str, user: str) -> bool:
        f = self._frappe
        account = f.session.user
        if not account or account == "Guest" or account.lower() != user:
            return False
        app = self._application(client_id, for_update=True)
        if not app:
            return False
        row = f.db.get_value(
            DEVELOPER_DOCTYPE,
            {
                "application": app["name"],
                "organization": app["organization"],
                "client_id": client_id,
                "user": user,
                "scope": CONNECTION_SCOPE,
            },
            ["name", "status", "accepted_by"],
            as_dict=True,
            for_update=True,
        )
        if not row:
            return False
        if row["status"] == ACCEPTED:
            return row["accepted_by"] == account
        if row["status"] != INVITED:
            return False
        if app.get("disabled"):
            raise InvalidRequest("Bu uygulama kapalı. Daveti kabul edemezsiniz.")
        name = row["name"]
        # The invited account can accept only its own pending invitation. It has
        # no general write access to records belonging to the application owner.
        f.db.set_value(
            DEVELOPER_DOCTYPE, name, {"status": ACCEPTED, "accepted_by": account}
        )
        return f.db.get_value(DEVELOPER_DOCTYPE, name, "status") == ACCEPTED

    def developer_grant(self, client_id: str, user: str):
        f = self._frappe
        account = f.session.user
        if not account or account == "Guest" or account.lower() != user:
            return None
        app = self._application(client_id)
        if not app:
            return None
        return f.db.get_value(
            DEVELOPER_DOCTYPE,
            {
                "application": app["name"],
                "organization": app["organization"],
                "client_id": client_id,
                "user": user,
                "accepted_by": account,
            },
            ["client_id", "organization", "scope", "status"],
            as_dict=True,
        )


def is_accepted_developer(
    frappe_module, user: str, client_id: str, organization: str
) -> bool:
    """Allow only an accepted grant for this session, application and organization."""
    if (
        not organization
        or not user
        or user == "Guest"
        or user != frappe_module.session.user
    ):
        return False
    grant = FrappeTeamStore(frappe_module).developer_grant(client_id, user.lower())
    return _matches_grant(grant, client_id, organization)


def _endpoint(methods):
    def wrap(fn):
        if _frappe is None:
            return fn
        return _frappe.whitelist(methods=methods)(fn)

    return wrap


def _call(fn, body, **deps):
    body.pop("cmd", None)
    f = _require_frappe(None)
    try:
        return fn(body, **deps)
    except (NotSignedIn, PermissionDenied) as error:
        f.throw(str(error), f.PermissionError)
    except TeamError as error:
        if error.reason:
            f.local.response["idpass_error"] = error.reason
        if isinstance(error, TooManyInvitations):
            f.throw(str(error), f.RateLimitExceededError)
        f.throw(str(error), error_type(f, error))


@_endpoint(["POST"])
def invite(**body):
    """Frappe endpoint: idpass_cloud.team.invite"""
    from .invitation_mail import FrappeInvitationMail

    return _call(
        invite_developer,
        body,
        session=FrappeSessionUser(),
        access=FrappeTeamAccess(),
        store=FrappeTeamStore(),
        mail=FrappeInvitationMail(),
    )


@_endpoint(["GET"])
def invitations(**body):
    """Frappe endpoint: idpass_cloud.team.invitations"""
    return _call(
        list_invitations,
        body,
        session=FrappeSessionUser(),
        access=FrappeTeamAccess(),
        store=FrappeTeamStore(),
    )


@_endpoint(["GET"])
def mine(**body):
    """Frappe endpoint: idpass_cloud.team.mine"""
    return _call(
        my_invitations, body, session=FrappeSessionUser(), store=FrappeTeamStore()
    )


@_endpoint(["POST"])
def accept(**body):
    """Frappe endpoint: idpass_cloud.team.accept"""
    return _call(
        accept_invitation, body, session=FrappeSessionUser(), store=FrappeTeamStore()
    )


@_endpoint(["GET"])
def connection_access(**body):
    """Frappe endpoint: idpass_cloud.team.connection_access"""
    return _call(
        require_connection_manager,
        body,
        session=FrappeSessionUser(),
        access=FrappeTeamAccess(),
        store=FrappeTeamStore(),
    )


@_endpoint(["GET"])
def subscription_access(**body):
    """Frappe endpoint: idpass_cloud.team.subscription_access"""
    return _call(
        require_subscription_manager,
        body,
        session=FrappeSessionUser(),
        access=FrappeTeamAccess(),
    )
