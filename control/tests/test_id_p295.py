"""ID-P295 (IP-U15): an approved corporate connection is billed once.

The site below is an in-memory stand-in for Frappe. It keeps the rows between calls,
so a repeated request sees what the first one wrote. No real account or money is used.
"""

from types import SimpleNamespace

from control.idpass_cloud.connections import (
    CONNECTION_CENTS,
    activate_for_admin,
    connection_charges,
)

APPROVED_AT = 1_795_000_000_000


class Db:
    def __init__(self, directories):
        self.rows = {
            "Idpass Organization": {"ada": {"owner_user": "ayse"}},
            "Idpass Organization Member": {
                "admin-row": {"organization": "ada", "user": "ayse", "role": "Admin"}
            },
            "Idpass Directory Connection": directories,
        }
        self.writes = []

    def _find(self, kind, name):
        table = self.rows[kind]
        if isinstance(name, dict):
            for key, row in table.items():
                if all(row.get(f) == v for f, v in name.items()):
                    return key, row
            return None, None
        return name, table.get(name)

    def get_value(self, kind, name, fields, as_dict=False, for_update=False):
        key, row = self._find(kind, name)
        if row is None:
            return None
        if fields == "name":
            return key
        if isinstance(fields, str):
            return row.get(fields)
        return {f: row.get(f) for f in fields}

    def set_value(self, kind, name, field, value=None):
        values = field if isinstance(field, dict) else {field: value}
        self.writes.append((kind, name, values))
        self.rows[kind][name].update(values)


def site(directories):
    db = Db(directories)

    def get_all(kind, filters, fields):
        return [
            {f: key if f == "name" else row.get(f) for f in fields}
            for key, row in sorted(db.rows[kind].items())
            if all(row.get(f) == v for f, v in filters.items())
        ]

    return SimpleNamespace(
        session=SimpleNamespace(user="ayse"),
        db=db,
        get_all=get_all,
        has_permission=lambda *a, **kw: True,
        PermissionError=PermissionError,
    )


def directory(verified=1):
    return {"organization": "ada", "verified": verified, "enabled": 0}


def test_approved_connection_is_billed_once_after_repeat():
    f = site({"ada-sso": directory()})
    first = activate_for_admin(f, "ada", "ada-sso", now=lambda: APPROVED_AT)
    second = activate_for_admin(f, "ada", "ada-sso", now=lambda: APPROVED_AT + 5_000)

    assert first == second == {"organization": "ada", "directory": "ada-sso", "enabled": True}
    row = f.db.rows["Idpass Directory Connection"]["ada-sso"]
    assert row["enabled"] == 1
    # The repeated request writes nothing, so the approval keeps its first moment.
    assert len(f.db.writes) == 1
    assert connection_charges(f, "ada") == [
        {
            "id": "ada-sso",
            "description": "Kurumsal bağlantı ada-sso",
            "amount": CONNECTION_CENTS,
            "approval": {"by": "admin-row", "at": APPROVED_AT},
        }
    ]


def test_connection_that_is_not_set_up_is_never_billed():
    import pytest

    f = site({"ada-sso": directory(verified=0), "ada-ldap": directory()})
    with pytest.raises(PermissionError):
        activate_for_admin(f, "ada", "ada-sso", now=lambda: APPROVED_AT)
    with pytest.raises(PermissionError):
        activate_for_admin(f, "ada", "ada-missing", now=lambda: APPROVED_AT)
    assert f.db.writes == []
    assert connection_charges(f, "ada") == []

    # A connection that stops working after approval leaves the invoice.
    activate_for_admin(f, "ada", "ada-ldap", now=lambda: APPROVED_AT)
    f.db.rows["Idpass Directory Connection"]["ada-ldap"]["verified"] = 0
    assert connection_charges(f, "ada") == []


def test_enabled_connection_without_approval_is_not_billed():
    # A row enabled before this change carries no approval, so it is not charged.
    f = site({"ada-sso": {"organization": "ada", "verified": 1, "enabled": 1}})
    assert connection_charges(f, "ada") == []
    assert connection_charges(f, "bad org!") == []
