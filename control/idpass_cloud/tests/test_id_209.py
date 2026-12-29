"""Exercise the registration used by Frappe 16 without a database."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from .. import can_manage, hooks


def test_one_module_and_one_protected_app():
    package = Path(hooks.__file__).parent
    assert (package / "modules.txt").read_text().splitlines() == ["Idpass Cloud"]
    assert (package / "idpass_cloud" / "__init__.py").is_file()
    (entry,) = hooks.add_to_apps_screen
    assert entry["name"] == hooks.app_name == "idpass_cloud"
    assert entry["route"] == "/desk/installed-applications"
    assert entry["has_permission"] == "idpass_cloud.can_manage"
    assert hooks.after_install == "idpass_cloud.site_setup.ensure_time_zone"


def test_app_requires_an_authenticated_manager_with_desk_permission():
    for user, roles, allowed, expected in [
        ("Guest", ["System Manager"], True, False),
        ("", ["System Manager"], True, False),
        ("member", ["Desk User"], True, False),
        ("manager", ["System Manager"], False, False),
        ("manager", ["System Manager"], True, True),
    ]:
        frappe = SimpleNamespace(
            session=SimpleNamespace(user=user),
            get_roles=lambda roles=roles: roles,
            has_permission=lambda doc, ptype, allowed=allowed: (
                allowed and doc == "Installed Applications" and ptype == "read"
            ),
        )
        with patch.dict("sys.modules", frappe=frappe):
            assert can_manage() is expected


def test_storage_is_owner_scoped_and_requires_exact_links():
    from json import loads

    root = Path(hooks.__file__).parent / "idpass_cloud" / "doctype"
    expected = {
        "Idpass Organization": {"owner_user": "User"},
        "Idpass Organization Member": {
            "organization": "Idpass Organization",
            "user": "User",
        },
        "Idpass Application": {"organization": "Idpass Organization"},
        "Idpass Redirect URI": {"application": "Idpass Application"},
    }
    for name, links in expected.items():
        slug = name.lower().replace(" ", "_")
        meta = loads((root / slug / f"{slug}.json").read_text())
        assert meta["name"] == name
        assert meta["module"] == "Idpass Cloud"
        # ID-P220: only System Manager may read beyond ownership, and only read.
        assert all(
            (p.get("if_owner") and p["role"] != "Guest")
            or (p == {"role": "System Manager", "read": 1} and name in ("Idpass Organization", "Idpass Application"))
            for p in meta["permissions"]
        )
        fields = {field["fieldname"]: field for field in meta["fields"]}
        for key, target in links.items():
            assert fields[key]["fieldtype"] == "Link"
            assert fields[key]["options"] == target
            assert fields[key]["reqd"]
        if name == "Idpass Application":
            assert fields["client_id"]["unique"]


def test_server_managed_settings_have_safe_defaults():
    from json import loads

    root = Path(hooks.__file__).parent / "idpass_cloud" / "doctype"

    def fields(slug):
        meta = loads((root / slug / f"{slug}.json").read_text())
        return {field["fieldname"]: field for field in meta["fields"]}

    org = fields("idpass_organization")
    assert org["free_monthly_users"]["default"] == "10000"
    assert org["login_google"]["default"] == org["login_passkey"]["default"] == "1"
    app = fields("idpass_application")
    assert app["keycloak_id"]["read_only"]
    assert app["environment"]["default"] == "test"
    for slug in ("idpass_api_key", "idpass_monthly_usage"):
        meta = loads((root / slug / f"{slug}.json").read_text())
        assert [p["role"] for p in meta["permissions"]] == ["System Manager"]
        assert fields(slug)["organization"]["options"] == "Idpass Organization"
    assert fields("idpass_api_key")["key_hash"]["unique"]
    assert fields("idpass_monthly_usage")["active_users"]["non_negative"]
