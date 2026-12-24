from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from control.idpass_cloud.connections import activate_for_admin


def site():
    db = Mock()
    db.get_value.side_effect = lambda kind, name, *args, **kw: (
        "ayse"
        if kind == "Idpass Organization"
        else "admin-row"
        if kind == "Idpass Organization Member"
        else {
            "organization": "ada" if name == "ada-sso" else "bora",
            "verified": 1,
            "enabled": 0,
        }
    )
    return SimpleNamespace(
        session=SimpleNamespace(user="ayse"),
        db=db,
        has_permission=Mock(return_value=True),
        PermissionError=PermissionError,
    )


def test_only_own_verified_directory_is_activated():
    f = site()
    result = activate_for_admin(f, "ada", "ada-sso", now=lambda: 1)
    assert result == {"organization": "ada", "directory": "ada-sso", "enabled": True}
    f.db.set_value.assert_called_once_with(
        "Idpass Directory Connection",
        "ada-sso",
        {"enabled": 1, "charge_approved_by": "admin-row", "charge_approved_at": 1},
    )
    f.db.get_value.assert_any_call(
        "Idpass Organization Member",
        {"organization": "ada", "user": "ayse", "role": "Admin"},
        "name",
        for_update=True,
    )


@pytest.mark.parametrize(
    "case",
    ["other", "visitor", "member", "permission", "unverified", "owner", "missing"],
)
def test_no_write_outside_verified_scope(case):
    f = site()
    if case == "visitor":
        f.session.user = "Guest"
    if case == "member":
        f.db.get_value.side_effect = ["ayse", None]
    if case == "permission":
        f.has_permission.return_value = False
    if case == "owner":
        f.session.user = "other"
    if case in ("unverified", "missing"):
        f.db.get_value.side_effect = [
            "ayse",
            "admin-row",
            None
            if case == "missing"
            else {"organization": "ada", "verified": 0, "enabled": 0},
        ]
    with pytest.raises(PermissionError):
        activate_for_admin(f, "ada", "bora-sso" if case == "other" else "ada-sso")
    f.db.set_value.assert_not_called()


def test_duplicate_is_idempotent():
    f = site()
    f.db.get_value.side_effect = [
        "ayse",
        "admin-row",
        {"organization": "ada", "verified": 1, "enabled": 1},
    ]
    assert activate_for_admin(f, "ada", "ada-sso")["enabled"]
    f.db.set_value.assert_not_called()
