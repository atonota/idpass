"""IP-B42 / ID-P254: Synchronize monthly unique active user counts into Idpass Monthly Usage.

SqlMonthlyUsers keeps each customer's monthly unique returning accounts in PostgreSQL
(idpass_monthly_users), whereas FrappeUsageStore reads Frappe's Idpass Monthly Usage DocType.
This module connects the two strictly inside the server:

- No @frappe.whitelist endpoint is defined here. Calls during an external HTTP/web request,
  Guest sessions, or non-System-Manager customer accounts are refused with PermissionDenied.
- The target organization is mapped to its PostgreSQL customer key only through a validated
  one-to-one server mapping (CustomerMap / idpass_usage_customers), never from caller input.
- Each (organization, month) pair is locked and updated idempotently without creating duplicate
  records or touching any other organization's usage.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

try:  # Frappe is only present on a real site. The core logic runs without it.
    import frappe as _frappe
except ImportError:  # pragma: no cover - depends on the environment
    _frappe = None

if _frappe is None:
    BACKEND_ERRORS = (LookupError, OSError, RuntimeError, TypeError, ValueError)
else:
    from .records import BACKEND_ERRORS

ORGANIZATION_DOCTYPE = "Idpass Organization"
USAGE_DOCTYPE = "Idpass Monthly Usage"
SYSTEM_MANAGER_ROLE = "System Manager"
CUSTOMER_MAP_SETTING = "idpass_usage_customers"

ORGANIZATION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,139}$")
CUSTOMER_ID = re.compile(r"^[A-Za-z0-9._~-]{1,255}$")
MONTH = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
MAX_COUNT = 10**12

TOTAL_SQL = (
    "SELECT COUNT(*) AS total FROM idpass_monthly_users WHERE customer = %s AND month = %s"
)


class UsageSyncError(Exception):
    """Base error for server-side monthly usage synchronization."""


class InvalidRequest(UsageSyncError):
    pass


class PermissionDenied(UsageSyncError):
    pass


class SyncFailed(UsageSyncError):
    pass


class DuplicateUsageRecord(Exception):
    """Raised when a concurrent transaction created the same (organization, month) row first."""


def _clean_organization(value: object) -> str:
    if (
        not isinstance(value, str)
        or not ORGANIZATION_ID.fullmatch(value)
        or value != value.strip()
    ):
        raise InvalidRequest("Kurum numarası geçersiz")
    return value


def _clean_customer(value: object) -> str:
    if (
        not isinstance(value, str)
        or not CUSTOMER_ID.fullmatch(value)
        or value in (".", "..")
    ):
        raise SyncFailed("Kurum eşlemesi geçersiz")
    return value


def _clean_month(value: object) -> str:
    if not isinstance(value, str) or not MONTH.fullmatch(value):
        raise InvalidRequest("Ay için YYYY-AA biçimini kullanın")
    return value


def _count(value: object) -> int:
    # bool is a subclass of int in Python and is never a valid user count.
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 0 <= value <= MAX_COUNT
    ):
        raise SyncFailed("Aylık kullanım sayısı doğrulanamadı")
    return value


def _require_frappe(module):
    module = module if module is not None else _frappe
    if module is None:
        raise RuntimeError("Frappe bulunamadı")
    return module


def _frappe_error_types(frappe_module) -> tuple[type[BaseException], ...]:
    names = (
        "AuthenticationError",
        "ValidationError",
        "PermissionError",
        "DuplicateEntryError",
        "DoesNotExistError",
        "QueryDeadlockError",
        "QueryTimeoutError",
    )
    found = []
    for name in names:
        exc = getattr(frappe_module, name, None)
        if isinstance(exc, type) and issubclass(exc, BaseException):
            found.append(exc)
    return tuple(found)


class CustomerMap:
    """Validated one-to-one server mapping between Frappe organization and meter customer."""

    def __init__(self, pairs: Mapping[str, str]):
        by_org: dict[str, str] = {}
        by_customer: dict[str, str] = {}
        for raw_org, raw_customer in pairs.items():
            if (
                not isinstance(raw_org, str)
                or not ORGANIZATION_ID.fullmatch(raw_org)
                or raw_org != raw_org.strip()
            ):
                raise SyncFailed("Kurum eşlemesi geçersiz")
            customer = _clean_customer(raw_customer)
            if customer in by_customer:
                raise SyncFailed("Aynı sayaç müşterisi birden çok kuruma bağlanamaz")
            by_org[raw_org] = customer
            by_customer[customer] = raw_org
        self._by_org = by_org
        self._by_customer = by_customer

    def customer_for(self, organization: str) -> str | None:
        return self._by_org.get(organization)

    def organization_for(self, customer: str) -> str | None:
        return self._by_customer.get(customer)


def load_customer_map(config: object) -> CustomerMap:
    if isinstance(config, CustomerMap):
        return config
    if not isinstance(config, Mapping):
        raise SyncFailed("Kurum eşlemesi eksik")
    return CustomerMap(config)


def customer_map_from_frappe(frappe_module=None) -> CustomerMap:
    conf = getattr(_require_frappe(frappe_module), "conf", None)
    raw = conf.get(CUSTOMER_MAP_SETTING) if isinstance(conf, Mapping) else None
    return load_customer_map(raw)


class PostgresMonthlyUsers:
    """Reads monthly unique active user totals from PostgreSQL table idpass_monthly_users."""

    def __init__(self, connection=None, *, query=None):
        if (connection is None) == (query is None):
            raise ValueError("Veritabanı bağlantısı geçersiz")
        if query is not None and not callable(query):
            raise TypeError("Veritabanı sorgu yöntemi geçersiz")
        if connection is not None and not callable(getattr(connection, "cursor", None)):
            raise TypeError("Veritabanı bağlantısı geçersiz")
        self._connection = connection
        self._query = query

    def _run_query(self, customer: str, month: str):
        if self._query is not None:
            return self._query(TOTAL_SQL, (customer, month))
        cursor = self._connection.cursor()
        if hasattr(cursor, "__enter__") and hasattr(cursor, "__exit__"):
            with cursor as active:
                active.execute(TOTAL_SQL, (customer, month))
                return active.fetchall()
        try:
            cursor.execute(TOTAL_SQL, (customer, month))
            return cursor.fetchall()
        finally:
            close = getattr(cursor, "close", None)
            if callable(close):
                close()

    def monthly_total(self, customer: str, month: str) -> int:
        clean_customer = _clean_customer(customer)
        if not isinstance(month, str) or not MONTH.fullmatch(month):
            raise SyncFailed("Sayaç ayı geçersiz")
        try:
            rows = self._run_query(clean_customer, month)
        except UsageSyncError:
            raise
        except BACKEND_ERRORS:
            raise SyncFailed("Kullanım deposu yanıt vermedi") from None

        if isinstance(rows, Mapping) and "rows" in rows:
            rows = rows["rows"]
        elif hasattr(rows, "rows"):
            rows = rows.rows

        if not isinstance(rows, (list, tuple)) or len(rows) != 1:
            raise SyncFailed("Aylık kullanım sayısı doğrulanamadı")

        row = rows[0]
        if isinstance(row, Mapping):
            if "customer" in row and row["customer"] != clean_customer:
                raise SyncFailed("Aylık kullanım sayısı doğrulanamadı")
            if "month" in row and row["month"] != month:
                raise SyncFailed("Aylık kullanım sayısı doğrulanamadı")
            if "total" not in row:
                raise SyncFailed("Aylık kullanım sayısı doğrulanamadı")
            raw_total = row["total"]
        elif isinstance(row, (tuple, list)) and len(row) == 1:
            raw_total = row[0]
        else:
            raise SyncFailed("Aylık kullanım sayısı doğrulanamadı")

        return _count(raw_total)


def _unwrap_proxy(value: object) -> object:
    unwrap = getattr(value, "_get_current_object", None)
    if not callable(unwrap):
        return value
    try:
        return unwrap()
    except RuntimeError:
        return None


def _has_active_web_request(frappe_module) -> bool:
    local = _unwrap_proxy(getattr(frappe_module, "local", None))
    for holder in (local, frappe_module):
        if holder is None:
            continue
        if _unwrap_proxy(getattr(holder, "request", None)) is not None:
            return True
    form_dict = _unwrap_proxy(getattr(frappe_module, "form_dict", None))
    if isinstance(form_dict, Mapping) and form_dict.get("cmd") is not None:
        return True
    flags = _unwrap_proxy(getattr(frappe_module, "flags", None))
    return bool(getattr(flags, "in_web_request", False))


class FrappeServerCaller:
    """Authorizes only internal server jobs, never HTTP requests or customer sessions."""

    def __init__(self, frappe_module=None, *, allowed_organizations=None):
        self._frappe = _require_frappe(frappe_module)
        if allowed_organizations is not None:
            if not isinstance(
                allowed_organizations, (set, frozenset, list, tuple)
            ) or not all(
                isinstance(org, str)
                and ORGANIZATION_ID.fullmatch(org)
                and org == org.strip()
                for org in allowed_organizations
            ):
                raise ValueError("İzinli kurum listesi geçersiz")
            self._allowed = frozenset(allowed_organizations)
        else:
            self._allowed = None

    def authorize(self, organization: str | None = None) -> bool:
        f = self._frappe
        denied = PermissionDenied("Kullanım eşitlemesi yalnız yetkili sunucu işleminden çalıştırılabilir")
        if _has_active_web_request(f):
            raise denied

        user = getattr(getattr(f, "session", None), "user", None)
        if not isinstance(user, str) or user.strip() in ("", "Guest"):
            raise denied

        get_roles = getattr(f, "get_roles", None)
        if not callable(get_roles):
            raise denied
        site_errors = BACKEND_ERRORS + _frappe_error_types(f)
        try:
            roles = get_roles()
            can_write = bool(
                f.has_permission(USAGE_DOCTYPE, ptype="write", user=user)
            )
            can_create = bool(
                f.has_permission(USAGE_DOCTYPE, ptype="create", user=user)
            )
        except site_errors:
            raise denied from None

        if (
            not isinstance(roles, (list, tuple, set, frozenset))
            or SYSTEM_MANAGER_ROLE not in roles
            or not can_write
            or not can_create
        ):
            raise denied

        if (
            organization is not None
            and self._allowed is not None
            and organization not in self._allowed
        ):
            raise PermissionDenied("Başka kurumun kullanım kaydı değiştirilemez")
        return True


class FrappeUsageSyncStore:
    """Writes Idpass Monthly Usage through Frappe locks, permissions and validation."""

    def __init__(self, frappe_module=None):
        self._frappe = _require_frappe(frappe_module)
        self._errors = BACKEND_ERRORS + _frappe_error_types(self._frappe)

    def _canonical_name(self, organization: str, month: str) -> str:
        return f"{organization}-{month}"

    def lock_organization(self, organization: str) -> bool:
        try:
            found = self._frappe.db.get_value(
                ORGANIZATION_DOCTYPE, organization, "name", for_update=True
            )
        except self._errors:
            raise SyncFailed("Kurum kilitlenemedi") from None
        return found == organization

    def get_monthly_usage(
        self, organization: str, month: str, *, for_update: bool = False
    ) -> dict | None:
        f = self._frappe
        canonical = self._canonical_name(organization, month)
        try:
            by_name = f.db.get_value(
                USAGE_DOCTYPE,
                canonical,
                ["name", "organization", "month", "active_users"],
                as_dict=True,
                for_update=for_update,
            )
            rows = f.get_all(
                USAGE_DOCTYPE,
                filters={"organization": organization, "month": month},
                fields=["name", "organization", "month", "active_users"],
                limit_page_length=2,
            )
        except self._errors:
            raise SyncFailed("Kullanım kaydı okunamadı") from None

        if by_name is not None:
            if (
                not isinstance(by_name, Mapping)
                or by_name.get("organization") != organization
                or by_name.get("month") != month
            ):
                raise PermissionDenied("Başka kurumun kullanım kaydı değiştirilemez")

        if not isinstance(rows, (list, tuple)):
            raise SyncFailed("Kullanım kaydı okunamadı")
        for row in rows:
            if (
                not isinstance(row, Mapping)
                or row.get("organization") != organization
                or row.get("month") != month
            ):
                raise PermissionDenied("Başka kurumun kullanım kaydı değiştirilemez")

        if len(rows) > 1:
            raise SyncFailed("Aynı kurum ve ay için birden çok kayıt var")
        if not rows:
            if by_name is not None:
                raise SyncFailed("Kullanım kaydı doğrulanamadı")
            return None

        row = rows[0]
        name = row.get("name")
        if not isinstance(name, str) or not name:
            raise SyncFailed("Kullanım kaydı doğrulanamadı")
        if by_name is not None and by_name.get("name") != name:
            raise SyncFailed("Aynı kurum ve ay için birden çok kayıt var")

        locked = by_name
        if locked is None:
            try:
                locked = (
                    f.db.get_value(
                        USAGE_DOCTYPE,
                        name,
                        ["name", "organization", "month", "active_users"],
                        as_dict=True,
                        for_update=True,
                    )
                    if for_update
                    else row
                )
            except self._errors:
                raise SyncFailed("Kullanım kaydı okunamadı") from None

        if (
            not isinstance(locked, Mapping)
            or locked.get("organization") != organization
            or locked.get("month") != month
        ):
            raise PermissionDenied("Başka kurumun kullanım kaydı değiştirilemez")

        return {
            "name": name,
            "organization": organization,
            "month": month,
            "active_users": _count(locked.get("active_users")),
        }

    def create_monthly_usage(
        self, organization: str, month: str, active_users: int
    ) -> None:
        f = self._frappe
        dup_cls = getattr(f, "DuplicateEntryError", None)
        perm_cls = getattr(f, "PermissionError", None)
        try:
            doc = f.get_doc(
                {
                    "doctype": USAGE_DOCTYPE,
                    "organization": organization,
                    "month": month,
                    "active_users": _count(active_users),
                }
            )
            doc.insert()
        except Exception as exc:
            if isinstance(dup_cls, type) and isinstance(exc, dup_cls):
                raise DuplicateUsageRecord() from None
            if isinstance(perm_cls, type) and isinstance(exc, perm_cls):
                raise PermissionDenied("Kullanım kaydı yazma yetkiniz yok") from None
            if isinstance(exc, UsageSyncError):
                raise
            if isinstance(exc, self._errors):
                raise SyncFailed("Kullanım kaydı oluşturulamadı") from None
            raise

    def update_monthly_usage(
        self, organization: str, month: str, name: str, active_users: int
    ) -> None:
        f = self._frappe
        perm_cls = getattr(f, "PermissionError", None)
        try:
            doc = f.get_doc(USAGE_DOCTYPE, name)
            if doc.get("organization") != organization or doc.get("month") != month:
                raise PermissionDenied("Başka kurumun kullanım kaydı değiştirilemez")
            doc.set("active_users", _count(active_users))
            doc.save()
        except Exception as exc:
            if isinstance(perm_cls, type) and isinstance(exc, perm_cls):
                raise PermissionDenied("Kullanım kaydı yazma yetkiniz yok") from None
            if isinstance(exc, UsageSyncError):
                raise
            if isinstance(exc, self._errors):
                raise SyncFailed("Kullanım kaydı güncellenemedi") from None
            raise


def _verified_row(record: object, organization: str, month: str) -> dict:
    if not isinstance(record, Mapping):
        raise SyncFailed("Kullanım kaydı doğrulanamadı")
    if record.get("organization") != organization or record.get("month") != month:
        raise PermissionDenied("Başka kurumun kullanım kaydı değiştirilemez")
    name = record.get("name")
    if not isinstance(name, str) or not name:
        raise SyncFailed("Kullanım kaydı doğrulanamadı")
    return {
        "name": name,
        "organization": organization,
        "month": month,
        "active_users": _count(record.get("active_users")),
    }


def sync_monthly_usage(
    organization: object,
    month: object,
    *,
    meter,
    customers=None,
    caller=None,
    store=None,
    frappe_module=None,
) -> dict:
    """Server-only synchronization of one organization's monthly active users into Frappe."""
    if caller is None:
        try:
            caller = FrappeServerCaller(frappe_module)
        except RuntimeError:
            raise PermissionDenied(
                "Kullanım eşitlemesi yalnız yetkili sunucu işleminden çalıştırılabilir"
            ) from None

    authorize = getattr(caller, "authorize", None)
    if not callable(authorize):
        raise PermissionDenied(
            "Kullanım eşitlemesi yalnız yetkili sunucu işleminden çalıştırılabilir"
        )
    try:
        allowed = authorize()
    except PermissionDenied:
        raise
    except BACKEND_ERRORS:
        raise PermissionDenied(
            "Kullanım eşitlemesi yalnız yetkili sunucu işleminden çalıştırılabilir"
        ) from None
    if allowed is not True:
        raise PermissionDenied(
            "Kullanım eşitlemesi yalnız yetkili sunucu işleminden çalıştırılabilir"
        )

    org = _clean_organization(organization)
    clean_month = _clean_month(month)
    try:
        org_allowed = authorize(org)
    except PermissionDenied:
        raise
    except BACKEND_ERRORS:
        raise PermissionDenied("Başka kurumun kullanım kaydı değiştirilemez") from None
    if org_allowed is not True:
        raise PermissionDenied("Başka kurumun kullanım kaydı değiştirilemez")

    if customers is None:
        try:
            customer_map = customer_map_from_frappe(frappe_module)
        except RuntimeError:
            raise SyncFailed("Kurum eşlemesi eksik") from None
    else:
        customer_map = load_customer_map(customers)

    customer = customer_map.customer_for(org)
    if customer is None or customer_map.organization_for(customer) != org:
        raise SyncFailed("Kurum için güvenilir sayaç eşlemesi bulunamadı")

    read_total = getattr(meter, "monthly_total", None)
    if not callable(read_total):
        raise SyncFailed("Kullanım sayacı geçersiz")

    if store is None:
        try:
            store = FrappeUsageSyncStore(frappe_module)
        except RuntimeError:
            raise SyncFailed("Kullanım deposu bulunamadı") from None

    try:
        locked = store.lock_organization(org)
    except UsageSyncError:
        raise
    except BACKEND_ERRORS:
        raise SyncFailed("Kurum kilitlenemedi") from None
    if locked is not True:
        raise SyncFailed("Kurum bulunamadı")

    try:
        total = _count(read_total(customer, clean_month))
    except UsageSyncError:
        raise
    except BACKEND_ERRORS:
        raise SyncFailed("Aylık kullanım sayısı alınamadı") from None

    try:
        current = store.get_monthly_usage(org, clean_month, for_update=True)
    except UsageSyncError:
        raise
    except BACKEND_ERRORS:
        raise SyncFailed("Kullanım kaydı okunamadı") from None

    status = None
    if current is None:
        try:
            store.create_monthly_usage(org, clean_month, total)
            status = "created"
        except DuplicateUsageRecord:
            try:
                current = store.get_monthly_usage(org, clean_month, for_update=True)
            except UsageSyncError:
                raise
            except BACKEND_ERRORS:
                raise SyncFailed("Kullanım kaydı okunamadı") from None
            if current is None:
                raise SyncFailed("Kullanım kaydı doğrulanamadı")
        except UsageSyncError:
            raise
        except BACKEND_ERRORS:
            raise SyncFailed("Kullanım kaydı oluşturulamadı") from None

    if status is None:
        existing = _verified_row(current, org, clean_month)
        if existing["active_users"] == total:
            status = "unchanged"
        else:
            try:
                store.update_monthly_usage(org, clean_month, existing["name"], total)
            except UsageSyncError:
                raise
            except BACKEND_ERRORS:
                raise SyncFailed("Kullanım kaydı güncellenemedi") from None
            status = "updated"

    try:
        saved = _verified_row(
            store.get_monthly_usage(org, clean_month, for_update=False), org, clean_month
        )
    except UsageSyncError:
        raise
    except BACKEND_ERRORS:
        raise SyncFailed("Kullanım kaydı doğrulanamadı") from None

    if saved["active_users"] != total:
        raise SyncFailed("Kullanım kaydı doğrulanamadı")

    return {
        "organization": org,
        "month": clean_month,
        "active_users": total,
        "status": status,
    }
