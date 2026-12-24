"""IP-B42 / ID-P254: Verify server-only synchronization from SqlMonthlyUsers to FrappeUsageStore.

Only isolated synthetic test data (.example) and in-memory PostgreSQL/Frappe stand-ins are used.
Live Keycloak, live PostgreSQL, live Frappe site and real customer acceptance are not executed here.
"""

from __future__ import annotations

import datetime as _dt
import importlib
import inspect
import json
import pathlib
import re
import shutil
import subprocess
import sys
import types
import unittest

if not hasattr(_dt, "UTC"):  # pragma: no cover - Python < 3.11 local compatibility
    _dt.UTC = _dt.timezone.utc

from datetime import datetime, timezone

ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from control.idpass_cloud import usage, usage_sync
from control.idpass_cloud.usage import (
    FrappeSessionUser,
    FrappeUsageAccess,
    FrappeUsageStore,
    monthly_usage,
)
from control.idpass_cloud.usage_sync import (
    DuplicateUsageRecord,
    FrappeServerCaller,
    FrappeUsageSyncStore,
    InvalidRequest,
    PermissionDenied,
    PostgresMonthlyUsers,
    SyncFailed,
    load_customer_map,
    sync_monthly_usage,
)

UTC = timezone.utc
DOCTYPE_ROOT = ROOT / "control" / "idpass_cloud" / "idpass_cloud" / "doctype"

SYSTEM_ADMIN = "sistem@idpass.example"
OWNER_ADA = "sahip@ada.example"
OWNER_BORA = "sahip@bora.example"
ORDINARY_USER = "siradan@ada.example"

ADA = "ORG-ADA"
BORA = "ORG-BORA"
AYSE = "11111111-2541-4111-8111-000000000001"
DENIZ = "22222222-2541-4222-8222-000000000002"

NOVEMBER_CLOCK = lambda: datetime(2026, 11, 30, 23, 30, tzinfo=UTC)
DECEMBER_CLOCK = lambda: datetime(2026, 12, 23, 10, 0, tzinfo=UTC)


def _load_doctype_permissions() -> dict[str, list[dict]]:
    table = {}
    for meta_file in DOCTYPE_ROOT.glob("*/*.json"):
        meta = json.loads(meta_file.read_text(encoding="utf-8"))
        table[meta["name"]] = meta.get("permissions", [])
    return table


DOCTYPE_PERMISSIONS = _load_doctype_permissions()


class _FrappeError(Exception):
    pass


class _AuthenticationError(_FrappeError):
    pass


class _PermissionError(_FrappeError):
    pass


class _ValidationError(_FrappeError):
    pass


class _DuplicateEntryError(_FrappeError):
    pass


class _QueryDeadlockError(_FrappeError):
    pass


class _QueryTimeoutError(_FrappeError):
    pass


class IsolatedPostgres:
    """In-memory DB-API 2.0 stand-in for PostgreSQL table idpass_monthly_users."""

    def __init__(self, rows: set[tuple[str, str, str]] | None = None):
        self.rows: set[tuple[str, str, str]] = set(rows or ())
        self.queries: list[tuple[str, tuple]] = []

    def insert_once(self, customer: str, month: str, subject: str) -> bool:
        key = (customer, month, subject)
        added = key not in self.rows
        self.rows.add(key)
        return added

    def cursor(self):
        pg = self

        class Cursor:
            def __init__(self):
                self._result = []
                self.closed = False

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                self.close()
                return False

            def execute(self, sql: str, params: tuple):
                pg.queries.append((sql, tuple(params)))
                if (
                    "FROM idpass_monthly_users" not in sql
                    or "customer = %s" not in sql
                    or "month = %s" not in sql
                    or len(params) != 2
                ):
                    raise RuntimeError(f"Unexpected SQL: {sql}")
                customer, month = params
                count = sum(
                    1 for c, m, _ in pg.rows if c == customer and m == month
                )
                self._result = [(count,)]

            def fetchone(self):
                return self._result[0] if self._result else None

            def fetchall(self):
                return list(self._result)

            def close(self):
                self.closed = True

        return Cursor()


class IsolatedFrappeSite:
    """In-memory Frappe 16 stand-in enforcing real DocType permissions and IdpassMonthlyUsage rules."""

    AuthenticationError = _AuthenticationError
    PermissionError = _PermissionError
    ValidationError = _ValidationError
    DuplicateEntryError = _DuplicateEntryError
    QueryDeadlockError = _QueryDeadlockError
    QueryTimeoutError = _QueryTimeoutError

    def __init__(self, customer_map: dict[str, str] | None = None):
        self.session = types.SimpleNamespace(user="Guest")
        self.request = None
        self.form_dict: dict[str, object] = {}
        self.flags = types.SimpleNamespace(in_web_request=False)
        self.conf = {
            "idpass_usage_customers": dict(
                customer_map
                if customer_map is not None
                else {ADA: "acme", BORA: "beta"}
            )
        }
        self.roles_by_user: dict[str, set[str]] = {
            SYSTEM_ADMIN: {"All", "System Manager"},
            OWNER_ADA: {"All"},
            OWNER_BORA: {"All"},
            ORDINARY_USER: {"All"},
        }
        self.tables: dict[str, list[dict]] = {
            "Idpass Organization": [
                {
                    "name": ADA,
                    "owner": OWNER_ADA,
                    "owner_user": OWNER_ADA,
                    "organization_name": "Ada Deneme",
                    "free_monthly_users": 10000,
                },
                {
                    "name": BORA,
                    "owner": OWNER_BORA,
                    "owner_user": OWNER_BORA,
                    "organization_name": "Bora Deneme",
                    "free_monthly_users": 10000,
                },
            ],
            "Idpass Organization Member": [
                {"name": "m-ada", "organization": ADA, "user": OWNER_ADA, "role": "Admin"},
                {"name": "m-bora", "organization": BORA, "user": OWNER_BORA, "role": "Admin"},
            ],
            "Idpass Monthly Usage": [],
        }
        self.writes: list[tuple[str, str, int]] = []
        self.locks: list[tuple[str, object]] = []
        self.db = types.SimpleNamespace(
            get_value=self._get_value,
            exists=self._exists,
            set_value=self._set_value,
        )

    def sign_in(self, user: str, *, web_request: object = None, cmd: str | None = None) -> None:
        self.session = types.SimpleNamespace(user=user)
        self.request = web_request
        self.form_dict = {"cmd": cmd} if cmd is not None else {}

    def get_roles(self, user: str | None = None) -> list[str]:
        who = self.session.user if user is None else user
        if not who or who == "Guest":
            return ["Guest"]
        return sorted(self.roles_by_user.get(who, {"All"}))

    def has_permission(
        self, doctype: str, ptype: str = "read", doc=None, user: str | None = None
    ) -> bool:
        who = self.session.user if user is None else user
        if not who or who == "Guest":
            return False
        roles = set(self.get_roles(who))
        rules = DOCTYPE_PERMISSIONS.get(doctype, [])
        target_row = None
        if doc is not None:
            doc_name = doc.name if hasattr(doc, "name") else doc
            found = self._find(doctype, {"name": doc_name})
            if not found:
                return False
            target_row = found[0]
        for rule in rules:
            if rule.get("role") not in roles:
                continue
            if not rule.get(ptype):
                continue
            if rule.get("if_owner"):
                if target_row is not None and target_row.get("owner") != who:
                    continue
            return True
        return False

    def _find(self, doctype: str, filters) -> list[dict]:
        if filters is None:
            return list(self.tables[doctype])
        if isinstance(filters, str):
            filters = {"name": filters}
        return [
            row
            for row in self.tables[doctype]
            if all(row.get(k) == v for k, v in filters.items())
        ]

    def _get_value(
        self, doctype: str, filters, fields="name", as_dict: bool = False, for_update: bool = False
    ):
        if for_update:
            self.locks.append((doctype, filters))
        rows = self._find(doctype, filters)
        if not rows:
            return None
        row = rows[0]
        if isinstance(fields, str):
            return row.get(fields)
        picked = {field: row.get(field) for field in fields}
        return picked if as_dict else tuple(picked.values())

    def _exists(self, doctype: str, filters) -> bool:
        return bool(self._find(doctype, filters))

    def _set_value(self, doctype: str, name, field, value=None) -> None:
        updates = field if isinstance(field, dict) else {field: value}
        for row in self._find(doctype, name):
            row.update(updates)

    def get_all(
        self, doctype: str, filters=None, fields=None, pluck: str | None = None, **_kwargs
    ) -> list:
        rows = self._find(doctype, filters or {})
        if pluck is not None:
            return [row.get(pluck) for row in rows]
        if fields is not None:
            return [{field: row.get(field) for field in fields} for row in rows]
        return [dict(row) for row in rows]

    def get_doc(self, arg1, arg2=None):
        site = self

        class FakeMonthlyUsageDoc:
            def __init__(self, data: dict, existing_row: dict | None = None):
                self._data = dict(data)
                self._existing = existing_row
                self._before = dict(existing_row) if existing_row is not None else None
                self.doctype = self._data["doctype"]
                self.name = self._data.get("name")
                self.organization = self._data.get("organization")
                self.month = self._data.get("month")
                self.active_users = self._data.get("active_users", 0)

            def get(self, key: str, default=None):
                return self._data.get(key, default)

            def set(self, key: str, value) -> None:
                self._data[key] = value
                setattr(self, key, value)

            def validate(self) -> None:
                if self.doctype != "Idpass Monthly Usage":
                    raise site.ValidationError("Beklenmeyen kayıt türü")
                if not re.fullmatch(r"[0-9]{4}-(0[1-9]|1[0-2])", self._data.get("month") or ""):
                    raise site.ValidationError("Ay için YYYY-AA biçimini kullanın.")
                if self._before is not None and (
                    self._data.get("organization"),
                    self._data.get("month"),
                ) != (self._before.get("organization"), self._before.get("month")):
                    raise site.ValidationError("Kurum veya ay değiştirilemez.")
                val = self._data.get("active_users")
                if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                    raise site.ValidationError("Kullanıcı sayısı negatif olamaz.")

            def insert(self) -> None:
                if not site.has_permission(self.doctype, ptype="create", user=site.session.user):
                    raise site.PermissionError("Oluşturma yetkiniz yok")
                self.validate()
                org = self._data["organization"]
                month = self._data["month"]
                if not site._exists("Idpass Organization", org):
                    raise site.ValidationError("Kurum bulunamadı")
                doc_name = f"{org}-{month}"
                if site._exists(self.doctype, doc_name):
                    raise site.DuplicateEntryError(doc_name)
                self.name = doc_name
                self._data["name"] = doc_name
                self._data["owner"] = site.session.user
                row = dict(self._data)
                site.tables[self.doctype].append(row)
                self._existing = row
                self._before = dict(row)
                site.writes.append(("insert", doc_name, row["active_users"]))

            def save(self) -> None:
                if self._existing is None:
                    raise site.ValidationError("Kayıt bulunamadı")
                if not site.has_permission(
                    self.doctype, ptype="write", doc=self.name, user=site.session.user
                ):
                    raise site.PermissionError("Yazma yetkiniz yok")
                self.validate()
                self._existing["active_users"] = self._data["active_users"]
                self._before = dict(self._existing)
                site.writes.append(("update", self.name, self._data["active_users"]))

        if isinstance(arg1, dict) and arg2 is None:
            return FakeMonthlyUsageDoc(arg1)
        if isinstance(arg1, str) and isinstance(arg2, str):
            rows = site._find(arg1, arg2)
            if not rows:
                raise LookupError(arg2)
            return FakeMonthlyUsageDoc(rows[0], existing_row=rows[0])
        raise TypeError("Invalid get_doc arguments")


class UsageSyncTest(unittest.TestCase):
    def _read_customer_panel(self, site: IsolatedFrappeSite, user: str, clock, body=None) -> dict:
        site.sign_in(user)
        return monthly_usage(
            {} if body is None else body,
            session=FrappeSessionUser(site),
            access=FrappeUsageAccess(site),
            store=FrappeUsageStore(site),
            clock=clock,
        )

    def test_positive_sync_bridges_postgres_count_to_frappe_usage_store_idempotently(self):
        pg = IsolatedPostgres({("acme", "2026-12", AYSE)})
        meter = PostgresMonthlyUsers(pg)
        site = IsolatedFrappeSite()

        # Internal server job runs as System Manager without an HTTP request.
        site.sign_in(SYSTEM_ADMIN)
        nov = sync_monthly_usage(ADA, "2026-11", meter=meter, frappe_module=site)
        dec_first = sync_monthly_usage(ADA, "2026-12", meter=meter, frappe_module=site)
        dec_repeat = sync_monthly_usage(ADA, "2026-12", meter=meter, frappe_module=site)

        self.assertEqual(
            nov,
            {"organization": ADA, "month": "2026-11", "active_users": 0, "status": "created"},
        )
        self.assertEqual(
            dec_first,
            {"organization": ADA, "month": "2026-12", "active_users": 1, "status": "created"},
        )
        self.assertEqual(
            dec_repeat,
            {"organization": ADA, "month": "2026-12", "active_users": 1, "status": "unchanged"},
        )
        # Repeating the same month with the same count neither adds a duplicate row nor writes again.
        dec_rows = site.get_all(
            "Idpass Monthly Usage", filters={"organization": ADA, "month": "2026-12"}
        )
        self.assertEqual(len(dec_rows), 1)
        self.assertEqual(
            site.writes,
            [("insert", "ORG-ADA-2026-11", 0), ("insert", "ORG-ADA-2026-12", 1)],
        )

        # Customer owner reads usage through the real FrappeUsageStore and monthly_usage path.
        store = FrappeUsageStore(site)
        self.assertEqual(store.monthly_active_users(ADA, "2026-11"), 0)
        self.assertEqual(store.monthly_active_users(ADA, "2026-12"), 1)
        self.assertEqual(store.monthly_active_users(BORA, "2026-12"), 0)

        self.assertEqual(
            self._read_customer_panel(site, OWNER_ADA, NOVEMBER_CLOCK),
            {
                "organization": ADA,
                "month": "2026-11",
                "active_users": 0,
                "free_limit": 10000,
                "free_remaining": 10000,
            },
        )
        self.assertEqual(
            self._read_customer_panel(site, OWNER_ADA, DECEMBER_CLOCK),
            {
                "organization": ADA,
                "month": "2026-12",
                "active_users": 1,
                "free_limit": 10000,
                "free_remaining": 9999,
            },
        )
        # ORG-BORA's usage remains 0 and untouched.
        self.assertEqual(
            self._read_customer_panel(site, OWNER_BORA, DECEMBER_CLOCK),
            {
                "organization": BORA,
                "month": "2026-12",
                "active_users": 0,
                "free_limit": 10000,
                "free_remaining": 10000,
            },
        )

        # Later in December a second unique returning person is counted in PostgreSQL.
        pg.insert_once("acme", "2026-12", DENIZ)
        site.sign_in(SYSTEM_ADMIN)
        dec_updated = sync_monthly_usage(ADA, "2026-12", meter=meter, frappe_module=site)
        self.assertEqual(
            dec_updated,
            {"organization": ADA, "month": "2026-12", "active_users": 2, "status": "updated"},
        )
        self.assertEqual(
            len(
                site.get_all(
                    "Idpass Monthly Usage",
                    filters={"organization": ADA, "month": "2026-12"},
                )
            ),
            1,
        )
        self.assertEqual(
            self._read_customer_panel(site, OWNER_ADA, DECEMBER_CLOCK)["free_remaining"],
            9998,
        )

    @unittest.skipUnless(shutil.which("node"), "node runtime is required for JS-to-Python meter bridge")
    def test_end_to_end_ip_b42_sql_monthly_users_to_frappe_customer_panel(self):
        script = """
import {UsageExclusions} from './cloud/exclusions.mjs'
import {KeycloakRegistrations, RetainedReturns} from './cloud/retained.mjs'
import {MonthlyUniqueUsers, SqlMonthlyUsers} from './cloud/unique.mjs'

const REALM_ID = 'realm-idpass'
const AYSE = '11111111-2541-4111-8111-000000000001'
const HOUR = 3_600_000
const REGISTERED = Date.parse('2026-11-30T22:30:00.000Z')
const CLIENTS = new Map([['acme-web', 'acme'], ['acme-mobile', 'acme'], ['beta-web', 'beta']])

const keys = new Set()
const query = async (text, values) => {
  if (text.startsWith('INSERT')) {
    const k = values.join('\\t')
    if (keys.has(k)) return {rowCount: 0, rows: []}
    keys.add(k)
    return {rowCount: 1, rows: []}
  }
  const [customer, month] = values
  const total = [...keys].filter(k => k.startsWith(`${customer}\\t${month}\\t`)).length
  return {rowCount: 1, rows: [{total: String(total)}]}
}

let now = REGISTERED
const registrations = new KeycloakRegistrations({
  url: 'http://localhost:8080',
  realm: 'idpass',
  token: async () => 'service-token',
  fetch: async () => Response.json({id: AYSE, createdTimestamp: REGISTERED}),
})
const retention = new RetainedReturns({
  realmId: REALM_ID,
  readRegisteredAt: registrations.registeredAt.bind(registrations),
  now: () => now,
})
const monthly = new MonthlyUniqueUsers({
  customerOf: id => CLIENTS.get(id) ?? null,
  store: new SqlMonthlyUsers({query}),
  now: () => now,
})
const live = new UsageExclusions({environment: 'production', realmId: REALM_ID})
const trial = new UsageExclusions({environment: 'test', realmId: REALM_ID})

const send = async (filter, time, more = {}) => {
  now = time
  const event = {id: `ev-${time}-${Math.random()}`, time, type: 'LOGIN', realmId: REALM_ID, clientId: 'acme-web', userId: AYSE, ...more}
  return (await filter.measure(event, {retention, monthly})).status
}

const steps = [
  await send(live, REGISTERED),
  await send(live, REGISTERED + 23 * HOUR),
  await send(live, REGISTERED + 24 * HOUR),
  await send(live, REGISTERED + 25 * HOUR, {clientId: 'acme-mobile'}),
  await send(live, REGISTERED + 26 * HOUR, {type: 'LOGIN_ERROR', error: 'invalid_user_credentials'}),
  await send(live, REGISTERED + 26 * HOUR, {type: 'REFRESH_TOKEN'}),
  await send(trial, REGISTERED + 26 * HOUR),
]
console.log(JSON.stringify({steps, rows: [...keys].map(k => k.split('\\t'))}))
"""
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", script],
            cwd=str(ROOT),
            check=True,
            capture_output=True,
            text=True,
        )
        payload = json.loads(proc.stdout)
        self.assertEqual(
            payload["steps"],
            ["free", "free", "counted", "already-counted", "excluded", "excluded", "excluded"],
        )

        pg = IsolatedPostgres({tuple(row) for row in payload["rows"]})
        site = IsolatedFrappeSite()
        site.sign_in(SYSTEM_ADMIN)
        sync_monthly_usage(ADA, "2026-11", meter=PostgresMonthlyUsers(pg), frappe_module=site)
        sync_monthly_usage(ADA, "2026-12", meter=PostgresMonthlyUsers(pg), frappe_module=site)

        self.assertEqual(
            self._read_customer_panel(site, OWNER_ADA, NOVEMBER_CLOCK)["active_users"],
            0,
        )
        december_summary = self._read_customer_panel(site, OWNER_ADA, DECEMBER_CLOCK)
        self.assertEqual(
            december_summary,
            {
                "organization": ADA,
                "month": "2026-12",
                "active_users": 1,
                "free_limit": 10000,
                "free_remaining": 9999,
            },
        )

    def test_negative_no_public_endpoint_and_unauthorized_calls_are_refused(self):
        # 1. Verify no function in usage_sync registers a Frappe whitelisted HTTP endpoint.
        whitelisted = []

        class ProbeFrappe:
            def whitelist(self, *args, **kwargs):
                def wrap(fn):
                    whitelisted.append(fn.__name__)
                    return fn

                return wrap

        saved_frappe = sys.modules.get("frappe")
        saved_records = sys.modules.get("control.idpass_cloud.records")
        fake_records = types.ModuleType("control.idpass_cloud.records")
        fake_records.BACKEND_ERRORS = (LookupError, OSError, RuntimeError, TypeError, ValueError)
        try:
            sys.modules["frappe"] = ProbeFrappe()
            sys.modules["control.idpass_cloud.records"] = fake_records
            importlib.reload(usage_sync)
        finally:
            if saved_frappe is None:
                sys.modules.pop("frappe", None)
            else:
                sys.modules["frappe"] = saved_frappe
            if saved_records is None:
                sys.modules.pop("control.idpass_cloud.records", None)
            else:
                sys.modules["control.idpass_cloud.records"] = saved_records
            importlib.reload(usage_sync)

        self.assertEqual(whitelisted, [])
        for _, member in inspect.getmembers(usage_sync):
            self.assertFalse(getattr(member, "_whitelisted", False))

        # 2. Guest, empty user, customer owners/admins and ordinary users cannot invoke sync.
        pg = IsolatedPostgres({("acme", "2026-12", AYSE), ("beta", "2026-12", DENIZ)})
        meter = PostgresMonthlyUsers(pg)
        site = IsolatedFrappeSite()

        for actor in ("Guest", "", OWNER_ADA, OWNER_BORA, ORDINARY_USER):
            site.sign_in(actor)
            with self.assertRaises(usage_sync.PermissionDenied):
                usage_sync.sync_monthly_usage(ADA, "2026-12", meter=meter, frappe_module=site)
            with self.assertRaises(usage_sync.PermissionDenied):
                usage_sync.sync_monthly_usage(BORA, "2026-12", meter=meter, frappe_module=site)

        # 3. Even System Manager is refused when invoked inside an HTTP web request or RPC command.
        site.sign_in(SYSTEM_ADMIN, web_request=object())
        with self.assertRaises(usage_sync.PermissionDenied):
            usage_sync.sync_monthly_usage(ADA, "2026-12", meter=meter, frappe_module=site)

        site.sign_in(SYSTEM_ADMIN, cmd="idpass_cloud.usage_sync.sync_monthly_usage")
        with self.assertRaises(usage_sync.PermissionDenied):
            usage_sync.sync_monthly_usage(ADA, "2026-12", meter=meter, frappe_module=site)

        site.sign_in(SYSTEM_ADMIN)
        site.flags.in_web_request = True
        with self.assertRaises(usage_sync.PermissionDenied):
            usage_sync.sync_monthly_usage(ADA, "2026-12", meter=meter, frappe_module=site)
        site.flags.in_web_request = False

        # Werkzeug LocalProxy: unbound outside HTTP request passes, bound to Request is refused.
        class UnboundProxy:
            def _get_current_object(self):
                raise RuntimeError("Working outside of request context")

        class BoundProxy:
            def _get_current_object(self):
                return {"method": "POST"}

        site.request = BoundProxy()
        with self.assertRaises(usage_sync.PermissionDenied):
            usage_sync.sync_monthly_usage(ADA, "2026-12", meter=meter, frappe_module=site)

        # Custom caller returning False also fails closed.
        site.request = None
        false_caller = types.SimpleNamespace(authorize=lambda org=None: False)
        with self.assertRaises(usage_sync.PermissionDenied):
            usage_sync.sync_monthly_usage(
                ADA, "2026-12", caller=false_caller, meter=meter, frappe_module=site
            )

        # Both authorization steps require an explicit positive decision.
        for decision in (None, 0, 1, ""):
            for first in (True, False):
                with self.subTest(decision=decision, first=first):
                    def authorize(org=None, *, decision=decision, first=first):
                        return decision if first or org is not None else True

                    with self.assertRaises(usage_sync.PermissionDenied):
                        usage_sync.sync_monthly_usage(
                            ADA, "2026-12", caller=types.SimpleNamespace(authorize=authorize),
                            meter=meter, frappe_module=site,
                        )

        # Nothing was queried from PostgreSQL and nothing was written to Frappe.
        self.assertEqual(pg.queries, [])
        self.assertEqual(site.tables["Idpass Monthly Usage"], [])

        # Unbound LocalProxy on Frappe background worker works cleanly.
        site.request = UnboundProxy()
        synced = usage_sync.sync_monthly_usage(ADA, "2026-12", meter=meter, frappe_module=site)
        self.assertEqual(synced["active_users"], 1)
        site.request = None

    def test_negative_cross_organization_writes_and_bad_mappings_are_blocked(self):
        pg = IsolatedPostgres({("acme", "2026-12", AYSE), ("beta", "2026-12", DENIZ)})
        meter = PostgresMonthlyUsers(pg)
        site = IsolatedFrappeSite()
        site.sign_in(SYSTEM_ADMIN)

        # 1. A server caller scoped to ORG-ADA cannot write ORG-BORA.
        ada_only_caller = FrappeServerCaller(site, allowed_organizations=[ADA])
        with self.assertRaises(PermissionDenied):
            sync_monthly_usage(
                BORA,
                "2026-12",
                caller=ada_only_caller,
                meter=meter,
                frappe_module=site,
            )
        self.assertEqual(pg.queries, [])
        self.assertEqual(site.tables["Idpass Monthly Usage"], [])

        # 2. A colliding server mapping (two organizations mapped to one meter customer) is refused.
        with self.assertRaises(SyncFailed):
            load_customer_map({ADA: "acme", BORA: "acme"})
        colliding_site = IsolatedFrappeSite(customer_map={ADA: "acme", BORA: "acme"})
        colliding_site.sign_in(SYSTEM_ADMIN)
        with self.assertRaises(SyncFailed):
            sync_monthly_usage(BORA, "2026-12", meter=meter, frappe_module=colliding_site)
        self.assertEqual(colliding_site.tables["Idpass Monthly Usage"], [])

        # 3. Unmapped or non-existent organizations are refused before querying PostgreSQL.
        unmapped_site = IsolatedFrappeSite(customer_map={ADA: "acme"})
        unmapped_site.sign_in(SYSTEM_ADMIN)
        with self.assertRaises(SyncFailed):
            sync_monthly_usage(BORA, "2026-12", meter=meter, frappe_module=unmapped_site)
        with self.assertRaises(SyncFailed):
            sync_monthly_usage(
                "ORG-YOK",
                "2026-12",
                customers={ADA: "acme", "ORG-YOK": "ghost"},
                meter=meter,
                frappe_module=site,
            )
        self.assertEqual(pg.queries, [])

        # 4. Caller cannot pass customer or active_users directly, and bad org/month inputs fail fast.
        with self.assertRaises(TypeError):
            sync_monthly_usage(
                ADA, "2026-12", customer="beta", meter=meter, frappe_module=site
            )
        with self.assertRaises(TypeError):
            sync_monthly_usage(
                ADA, "2026-12", active_users=999, meter=meter, frappe_module=site
            )
        for bad_org in ("", " ORG-ADA", "ORG-ADA ", "../ORG-BORA", None, 123):
            with self.assertRaises(InvalidRequest):
                sync_monthly_usage(bad_org, "2026-12", meter=meter, frappe_module=site)
        for bad_month in ("", "2026-00", "2026-13", "2026-1", "2026/12", None, 202612):
            with self.assertRaises(InvalidRequest):
                sync_monthly_usage(ADA, bad_month, meter=meter, frappe_module=site)
        self.assertEqual(pg.queries, [])

        # 5. Tampered row belonging to ORG-BORA under ORG-ADA's canonical name is never overwritten.
        tampered_site = IsolatedFrappeSite()
        tampered_site.tables["Idpass Monthly Usage"].append(
            {
                "name": f"{ADA}-2026-12",
                "organization": BORA,
                "month": "2026-12",
                "active_users": 77,
            }
        )
        tampered_site.sign_in(SYSTEM_ADMIN)
        with self.assertRaises(PermissionDenied):
            sync_monthly_usage(ADA, "2026-12", meter=meter, frappe_module=tampered_site)
        self.assertEqual(
            tampered_site.tables["Idpass Monthly Usage"][0],
            {
                "name": f"{ADA}-2026-12",
                "organization": BORA,
                "month": "2026-12",
                "active_users": 77,
            },
        )

    def test_duplicate_insert_race_and_invalid_meter_values_are_handled_safely(self):
        pg = IsolatedPostgres({("acme", "2026-12", AYSE), ("acme", "2026-12", DENIZ)})
        site = IsolatedFrappeSite()
        site.sign_in(SYSTEM_ADMIN)

        class RacingStore(FrappeUsageSyncStore):
            def __init__(self, frappe_module):
                super().__init__(frappe_module)
                self.raced = False

            def create_monthly_usage(self, organization: str, month: str, active_users: int) -> None:
                if not self.raced:
                    self.raced = True
                    # Simulate a concurrent worker inserting active_users=1 just before us.
                    super().create_monthly_usage(organization, month, 1)
                super().create_monthly_usage(organization, month, active_users)

        racing_store = RacingStore(site)
        result = sync_monthly_usage(
            ADA,
            "2026-12",
            meter=PostgresMonthlyUsers(pg),
            store=racing_store,
            frappe_module=site,
        )
        self.assertTrue(racing_store.raced)
        self.assertEqual(
            result,
            {"organization": ADA, "month": "2026-12", "active_users": 2, "status": "updated"},
        )
        self.assertEqual(
            len(
                site.get_all(
                    "Idpass Monthly Usage",
                    filters={"organization": ADA, "month": "2026-12"},
                )
            ),
            1,
        )
        self.assertEqual(FrappeUsageStore(site).monthly_active_users(ADA, "2026-12"), 2)

        # Invalid or failing meter outputs never overwrite the existing valid record.
        for bad_rows in (
            [(-1,)],
            [(True,)],
            [("2",)],
            [(None,)],
            [(1.5,)],
            [(10**12 + 1,)],
            [],
            [(1,), (2,)],
        ):
            bad_meter = PostgresMonthlyUsers(query=lambda _sql, _params, r=bad_rows: r)
            with self.assertRaises(SyncFailed):
                sync_monthly_usage(ADA, "2026-12", meter=bad_meter, frappe_module=site)
        failing_meter = PostgresMonthlyUsers(
            query=lambda _sql, _params: (_ for _ in ()).throw(OSError("pg down"))
        )
        with self.assertRaises(SyncFailed):
            sync_monthly_usage(ADA, "2026-12", meter=failing_meter, frappe_module=site)
        self.assertEqual(FrappeUsageStore(site).monthly_active_users(ADA, "2026-12"), 2)


if __name__ == "__main__":
    unittest.main()
