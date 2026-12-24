"""ID-P284: Keep the organization owner's explicit paid usage approval in Frappe.

The approval names the price version the page showed: the quote_id and total of the signed server
quote. The quote is read again on the server and checked by plan.py: signature, total, owner
organization and validity window. An older quote, another total or an expired quote is refused.

Only the organization owner can approve. The person and the moment come from the Frappe session
and the server clock, never from the request. One approval row is kept per organization and quote.
The first approval is kept: a second click never moves its moment.

This module only records the approval. It never charges, never makes an invoice and never starts
a payment. The overage period rules stay in cloud/consent.mjs and cloud/grace.mjs.

Standalone use: record_overage_consent() takes injected session, access, quotes, verifier, store
and clock. Production use: the accept() endpoint wires the real Frappe objects.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from datetime import UTC, datetime

try:  # Frappe is only present on a real site. The core logic runs without it.
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None

from . import plan as _plan

if _frappe is None:
    BACKEND_ERRORS = (LookupError, OSError, RuntimeError, TypeError, ValueError)
else:
    from .records import BACKEND_ERRORS

ORGANIZATION_DOCTYPE = "Idpass Organization"
MEMBER_DOCTYPE = "Idpass Organization Member"
CONSENT_DOCTYPE = "Idpass Overage Consent"
ADMIN_ROLE = "Admin"
ALLOWED_FIELDS = frozenset({"organization", "quote_id", "total"})
REQUIRED_FIELDS = frozenset({"quote_id", "total"})
ORGANIZATION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,139}$")
TOTAL = re.compile(r"^\d{1,9}\.\d{2}$")
ROW_FIELDS = ("organization", "quote_id", "currency", "total_cents", "accepted_by", "accepted_at")


class ConsentError(Exception):
    """Base error. The message is safe to show to the user."""


class InvalidRequest(ConsentError):
    pass


class NotSignedIn(ConsentError):
    pass


class PermissionDenied(ConsentError):
    pass


class StalePrice(ConsentError):
    pass


class SaveFailed(ConsentError):
    pass


def _moment_text(now: datetime) -> str:
    return now.astimezone(UTC).replace(microsecond=0).isoformat()


def _saved(value: object, expected: Mapping) -> dict:
    bad = SaveFailed("Onay kaydı doğrulanamadı")
    if not isinstance(value, Mapping) or any(key not in value for key in ROW_FIELDS):
        raise bad
    row = {key: value[key] for key in ROW_FIELDS}
    if any(row[key] != expected[key] for key in ("organization", "quote_id", "currency", "total_cents")):
        raise bad
    total = row["total_cents"]
    if isinstance(total, bool) or not isinstance(total, int) or not 0 <= total <= _plan.MAX_CENTS:
        raise bad
    if not isinstance(row["accepted_by"], str) or not row["accepted_by"]:
        raise bad
    try:
        moment = datetime.fromisoformat(row["accepted_at"])
    except (TypeError, ValueError):
        raise bad from None
    if moment.tzinfo is None:
        raise bad
    return row


def record_overage_consent(body: object, *, session, access, quotes, verifier, store,
                           clock=lambda: datetime.now(UTC)) -> dict:
    """Keep the owner's approval of the current signed quote.

    session.current_user() -> str
    access.member_organizations(user) -> list[str]
    access.is_owner(user, organization) -> bool
    quotes.latest_quote(organization) -> record | None
    verifier.verify(payload: bytes, signature: str) -> bool
    store.save_once(row) -> {"created": bool, "consent": row}
    """
    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    if set(body) - ALLOWED_FIELDS:
        raise InvalidRequest("İstekte izin verilmeyen alan var")
    if REQUIRED_FIELDS - set(body):
        raise InvalidRequest("Onaylanan teklif eksik")
    requested = body.get("organization")
    if requested is not None and (not isinstance(requested, str) or not ORGANIZATION_ID.fullmatch(requested)):
        raise InvalidRequest("Kurum numarası geçersiz")
    quote_id, shown_total = body["quote_id"], body["total"]
    if not isinstance(quote_id, str) or not _plan.QUOTE_ID.fullmatch(quote_id):
        raise InvalidRequest("Teklif numarası geçersiz")
    if not isinstance(shown_total, str) or not TOTAL.fullmatch(shown_total):
        raise InvalidRequest("Onaylanan tutar geçersiz")

    try:
        user = session.current_user()
    except NotSignedIn:
        raise
    except BACKEND_ERRORS:
        raise NotSignedIn("Oturum doğrulanamadı") from None
    if not isinstance(user, str) or user.strip() in ("", "Guest"):
        raise NotSignedIn("Oturum doğrulanamadı")

    denied = PermissionDenied("Yalnız kurum sahibi ücretli kullanımı onaylayabilir")
    try:
        memberships = access.member_organizations(user)
    except BACKEND_ERRORS:
        raise denied from None
    if not isinstance(memberships, (list, tuple)) or not all(isinstance(m, str) for m in memberships):
        raise denied
    memberships = sorted(set(memberships))
    if requested is None:
        if len(memberships) != 1:
            raise InvalidRequest("Kurumu seçin")
        organization = memberships[0]
    else:
        organization = requested
    # Checked before any quote is read. A foreign quote is never loaded.
    if organization not in memberships:
        raise denied
    try:
        owner = access.is_owner(user, organization) is True
    except BACKEND_ERRORS:
        owner = False
    if not owner:
        raise denied

    now = clock()
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise SaveFailed("Onay kaydedilemedi")

    stale = StalePrice("Onaylanan fiyat güncel değil. Güncel teklifi açın.")
    try:
        record = quotes.latest_quote(organization)
    except BACKEND_ERRORS:
        raise _plan.QuoteUnavailable("Teklif okunamadı") from None
    if record is None:
        raise stale
    quote = _plan._verified(record, organization, verifier)
    if not quote["issued_at"] <= now < quote["expires_at"]:
        raise stale
    if quote["quote_id"] != quote_id or _plan.money(quote["total"]) != shown_total:
        raise stale

    row = {
        "organization": organization,
        "quote_id": quote["quote_id"],
        "currency": _plan.CURRENCY,
        "total_cents": quote["total"],
        "accepted_by": user,
        "accepted_at": _moment_text(now),
    }
    try:
        result = store.save_once(dict(row))
    except BACKEND_ERRORS:
        raise SaveFailed("Onay kaydedilemedi") from None
    if not isinstance(result, Mapping) or not isinstance(result.get("created"), bool):
        raise SaveFailed("Onay kaydı doğrulanamadı")
    saved = _saved(result.get("consent"), row)
    if result["created"] and saved != row:
        raise SaveFailed("Onay kaydı doğrulanamadı")

    return {
        "status": "recorded" if result["created"] else "already-recorded",
        "organization": organization,
        "quote_id": saved["quote_id"],
        "currency": saved["currency"],
        "total": _plan.money(saved["total_cents"]),
        "accepted_at": saved["accepted_at"],
    }


def _require_frappe(module):
    module = module if module is not None else _frappe
    if module is None:
        raise RuntimeError("Frappe bulunamadı")
    return module


class FrappeOwnerAccess:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def member_organizations(self, user: str) -> list:
        return list(self._frappe.get_all(MEMBER_DOCTYPE, filters={"user": user}, pluck="organization"))

    def is_owner(self, user: str, organization: str) -> bool:
        f = self._frappe
        return bool(
            user == f.session.user
            and f.has_permission(ORGANIZATION_DOCTYPE, ptype="read", doc=organization, user=user)
            and f.db.get_value(ORGANIZATION_DOCTYPE, organization, "owner_user") == user
            and f.db.exists(MEMBER_DOCTYPE, {"organization": organization, "user": user, "role": ADMIN_ROLE})
        )


def consent_name(organization: str, quote_id: str) -> str:
    # Both parts may be 140 characters. A fixed digest keeps the name short and unique.
    return hashlib.sha256(f"{organization}\n{quote_id}".encode()).hexdigest()


class FrappeConsentStore:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def _read(self, name: str):
        row = self._frappe.db.get_value(CONSENT_DOCTYPE, name, list(ROW_FIELDS), as_dict=True)
        if not row:
            raise LookupError("consent")
        row = dict(row)
        if isinstance(row.get("total_cents"), str) and row["total_cents"].isdigit():
            row["total_cents"] = int(row["total_cents"])
        return row

    def save_once(self, row: dict) -> dict:
        f = self._frappe
        name = consent_name(row["organization"], row["quote_id"])
        doc = f.get_doc({"doctype": CONSENT_DOCTYPE, **row})
        doc.name = name
        from .records import insert_record

        try:
            insert_record(doc)
        except f.DuplicateEntryError:
            return {"created": False, "consent": self._read(name)}
        return {"created": True, "consent": self._read(name)}


def _post_endpoint(fn):
    if _frappe is None:
        return fn
    return _frappe.whitelist(methods=["POST"])(fn)


@_post_endpoint
def accept(**body):
    """Frappe endpoint: idpass_cloud.overage_consent.accept"""
    body.pop("cmd", None)
    f = _require_frappe(None)
    try:
        return record_overage_consent(
            body, session=_plan.FrappeSessionUser(), access=FrappeOwnerAccess(),
            quotes=_plan.FrappeQuoteStore(), verifier=_plan.verifier_from_frappe(),
            store=FrappeConsentStore(),
        )
    except (NotSignedIn, PermissionDenied, _plan.NotSignedIn) as error:
        f.throw(str(error), f.PermissionError)
    except (ConsentError, _plan.PlanError) as error:
        f.throw(str(error), f.ValidationError)
    except ValueError:
        f.throw("Teklif doğrulanamadı", f.ValidationError)
