"""ID-208: Show the verified monthly price quote before payment.

The quote is made and signed by the pricing service on the server. This module never computes a
price. It reads the latest saved quote, checks its HMAC-SHA256 signature, and checks that the
total equals usage + branding + connections. All amounts are whole cents, never floats.

The organization comes from the signed-in Frappe session. Only a member with billing permission
sees the quote. A request may name an organization only to choose among the user's own ones.

An expired quote shows no amounts, because an old quote may carry an old price. Confirmation is
closed and a new quote is asked for. Nothing here starts a payment.

Signed text: compact JSON with sorted keys of quote_id, organization, currency, usage_cents,
branding_cents, connection_cents, total_cents, issued_at and expires_at (ISO 8601 with offset).

Standalone use: monthly_quote() takes injected session, access, store, verifier and clock.
Production use: the quote() endpoint wires Frappe and the key from site_config.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime

try:  # Frappe is only present on a real site. The core logic runs without it.
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None

if _frappe is None:
    BACKEND_ERRORS = (LookupError, OSError, RuntimeError, TypeError, ValueError)
else:
    from .records import BACKEND_ERRORS

ORGANIZATION_DOCTYPE = "Idpass Organization"
MEMBER_DOCTYPE = "Idpass Organization Member"
QUOTE_DOCTYPE = "Idpass Price Quote"
BILLING_ROLES = ("Owner", "Admin")
SIGNING_KEY_SETTING = "idpass_quote_signing_key"
CURRENCY = "USD"
ALLOWED_FIELDS = frozenset({"organization"})
ORGANIZATION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,139}$")
QUOTE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,139}$")
SIGNATURE = re.compile(r"^[0-9a-f]{64}$")
LINES = (("usage", "usage_cents"), ("branding", "branding_cents"), ("connections", "connection_cents"))
SIGNED_FIELDS = ("quote_id", "organization", "currency", "usage_cents", "branding_cents", "connection_cents",
                 "total_cents", "issued_at", "expires_at")
MAX_CENTS = 10**11
MIN_KEY_BYTES = 32


class PlanError(Exception):
    """Base error. The message is safe to show to the user."""


class InvalidRequest(PlanError):
    pass


class NotSignedIn(PlanError):
    pass


class PermissionDenied(PlanError):
    pass


class QuoteUnavailable(PlanError):
    pass


def canonical_quote(record: Mapping) -> bytes:
    return json.dumps({k: record[k] for k in SIGNED_FIELDS}, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


class HmacQuoteVerifier:
    def __init__(self, key: bytes):
        if not isinstance(key, bytes) or len(key) < MIN_KEY_BYTES:
            raise ValueError("Teklif doğrulama anahtarı eksik")
        self._key = key

    def verify(self, payload: bytes, signature: str) -> bool:
        expected = hmac.new(self._key, payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature)


def _cents(value: object) -> int:
    # bool is an int in Python. Floats are never money.
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_CENTS:
        raise QuoteUnavailable("Teklif doğrulanamadı")
    return value


def _moment(value: object) -> datetime:
    if not isinstance(value, str):
        raise QuoteUnavailable("Teklif doğrulanamadı")
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        raise QuoteUnavailable("Teklif doğrulanamadı") from None
    if moment.tzinfo is None:
        raise QuoteUnavailable("Teklif doğrulanamadı")
    return moment


def money(cents: int) -> str:
    return f"{cents // 100}.{cents % 100:02d}"


def _verified(record: object, organization: str, verifier) -> dict:
    bad = QuoteUnavailable("Teklif doğrulanamadı")
    if not isinstance(record, Mapping) or any(k not in record for k in SIGNED_FIELDS):
        raise bad
    if record["organization"] != organization or record["currency"] != CURRENCY:
        raise bad
    if not isinstance(record["quote_id"], str) or not QUOTE_ID.fullmatch(record["quote_id"]):
        raise bad
    signature = record.get("signature")
    if not isinstance(signature, str) or not SIGNATURE.fullmatch(signature):
        raise bad
    lines = {kind: _cents(record[field]) for kind, field in LINES}
    total = _cents(record["total_cents"])
    if total != sum(lines.values()):
        raise bad
    issued, expires = _moment(record["issued_at"]), _moment(record["expires_at"])
    if not issued < expires:
        raise bad
    try:
        ok = verifier.verify(canonical_quote(record), signature) is True
    except BACKEND_ERRORS:
        ok = False
    if not ok:
        raise bad
    return {"quote_id": record["quote_id"], "lines": lines, "total": total, "issued_at": issued, "expires_at": expires}


def monthly_quote(body: object, *, session, access, store, verifier,
                  clock=lambda: datetime.now(UTC)) -> dict:
    """Return the verified quote for one of the session user's organizations.

    session.current_user() -> str
    access.member_organizations(user) -> list[str]
    access.can_view_billing(user, organization) -> bool
    store.latest_quote(organization) -> record | None
    verifier.verify(payload: bytes, signature: str) -> bool
    """
    if body is None:
        body = {}
    if not isinstance(body, Mapping):
        raise InvalidRequest("İstek geçersiz")
    if set(body) - ALLOWED_FIELDS:
        raise InvalidRequest("İstekte izin verilmeyen alan var")
    requested = body.get("organization")
    if requested is not None and (not isinstance(requested, str) or not ORGANIZATION_ID.fullmatch(requested)):
        raise InvalidRequest("Kurum numarası geçersiz")

    try:
        user = session.current_user()
    except NotSignedIn:
        raise
    except BACKEND_ERRORS:
        raise NotSignedIn("Oturum doğrulanamadı") from None
    if not isinstance(user, str) or user.strip() in ("", "Guest"):
        raise NotSignedIn("Oturum doğrulanamadı")

    denied = PermissionDenied("Bu kurumun teklifini göremezsiniz")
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
    if organization not in memberships:
        raise denied
    try:
        allowed = access.can_view_billing(user, organization) is True
    except BACKEND_ERRORS:
        allowed = False
    if not allowed:
        raise denied

    now = clock()
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise QuoteUnavailable("Teklif doğrulanamadı")

    try:
        record = store.latest_quote(organization)
    except BACKEND_ERRORS:
        raise QuoteUnavailable("Teklif okunamadı") from None
    if record is None:
        return {"organization": organization, "status": "missing", "can_confirm": False,
                "message": "Güncel teklif isteyin."}

    quote = _verified(record, organization, verifier)
    if now < quote["issued_at"]:
        return {"organization": organization, "status": "pending", "can_confirm": False,
                "message": "Teklif henüz geçerli değil."}
    if now >= quote["expires_at"]:
        # No amounts: an old quote may show an old price.
        return {"organization": organization, "status": "expired", "can_confirm": False,
                "quote_id": quote["quote_id"], "message": "Teklifin süresi doldu. Güncel teklif isteyin."}

    return {
        "organization": organization,
        "status": "valid",
        "can_confirm": True,
        "quote_id": quote["quote_id"],
        "currency": CURRENCY,
        "lines": [{"kind": kind, "amount": money(quote["lines"][kind])} for kind, _ in LINES],
        "total": money(quote["total"]),
        "expires_at": quote["expires_at"].astimezone(UTC).isoformat(),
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


class FrappeBillingAccess:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def member_organizations(self, user: str) -> list:
        return list(self._frappe.get_all(MEMBER_DOCTYPE, filters={"user": user}, pluck="organization"))

    def can_view_billing(self, user: str, organization: str) -> bool:
        f = self._frappe
        return bool(
            f.has_permission(ORGANIZATION_DOCTYPE, ptype="read", doc=organization, user=user)
            and f.db.exists(MEMBER_DOCTYPE, {"organization": organization, "user": user,
                                             "role": ["in", list(BILLING_ROLES)]})
        )


class FrappeQuoteStore:
    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)

    def latest_quote(self, organization: str):
        rows = self._frappe.get_all(
            QUOTE_DOCTYPE, filters={"organization": organization},
            fields=["name as quote_id", "organization", "currency", "usage_cents", "branding_cents",
                    "connection_cents", "total_cents", "issued_at", "expires_at", "signature"],
            order_by="creation desc", limit_page_length=0,
        )
        if not rows:
            return None
        # The original offset belongs to the signature. Compare instants without altering the signed text.
        row = dict(max(rows, key=lambda item: _moment(item["issued_at"]).astimezone(UTC)))
        for field in ("usage_cents", "branding_cents", "connection_cents", "total_cents"):
            # Frappe Int fields come back as int. Anything else is left for the check to refuse.
            if isinstance(row.get(field), str) and row[field].isdigit():
                row[field] = int(row[field])
        return row


def verifier_from_frappe(frappe_module=None) -> HmacQuoteVerifier:
    key = _require_frappe(frappe_module).conf.get(SIGNING_KEY_SETTING)
    if not isinstance(key, str) or not key:
        raise QuoteUnavailable("Teklif doğrulanamadı")
    return HmacQuoteVerifier(key.encode("utf-8"))


def _get_endpoint(fn):
    if _frappe is None:
        return fn
    return _frappe.whitelist(methods=["GET"])(fn)


@_get_endpoint
def quote(**body):
    """Frappe endpoint: idpass_cloud.plan.quote"""
    body.pop("cmd", None)
    f = _require_frappe(None)
    try:
        return monthly_quote(
            body, session=FrappeSessionUser(), access=FrappeBillingAccess(), store=FrappeQuoteStore(),
            verifier=verifier_from_frappe(),
        )
    except (NotSignedIn, PermissionDenied) as error:
        f.throw(str(error), f.PermissionError)
    except PlanError as error:
        f.throw(str(error), f.ValidationError)
    except ValueError:
        f.throw("Teklif doğrulanamadı", f.ValidationError)
