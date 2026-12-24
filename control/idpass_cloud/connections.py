"""Enable a verified directory for its owner. Directory provisioning stays with the site operator."""

from __future__ import annotations

import re
from typing import Any

try:
    import frappe
except ImportError:
    frappe = None

DIRECTORY = "Idpass Directory Connection"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,139}")


def activate_for_admin(site: Any, organization: str, directory: str) -> dict:
    """Only the server supplies site. Locks last until Frappe ends the request transaction."""
    user = site.session.user
    denied = site.PermissionError("Bu bağlantıyı etkinleştiremezsiniz.")
    if (
        not user
        or user == "Guest"
        or not all(
            isinstance(value, str) and NAME.fullmatch(value)
            for value in (organization, directory)
        )
    ):
        raise denied
    if not site.has_permission(
        "Idpass Organization", ptype="write", doc=organization, user=user
    ):
        raise denied
    if (
        site.db.get_value(
            "Idpass Organization", organization, "owner_user", for_update=True
        )
        != user
    ):
        raise denied
    member = {"organization": organization, "user": user, "role": "Admin"}
    if not site.db.get_value(
        "Idpass Organization Member", member, "name", for_update=True
    ):
        raise denied
    row = site.db.get_value(
        DIRECTORY,
        directory,
        ["organization", "verified", "enabled"],
        as_dict=True,
        for_update=True,
    )
    if not row or row["organization"] != organization or row["verified"] != 1:
        raise denied
    # Tenant admins can only enable this locked row. They cannot edit its binding or proof.
    if not row["enabled"]:
        site.db.set_value(DIRECTORY, directory, "enabled", 1)
    return {"organization": organization, "directory": directory, "enabled": True}


if frappe is not None:

    @frappe.whitelist(methods=["POST"])
    def activate(organization: str, directory: str) -> dict:
        return activate_for_admin(frappe, organization, directory)
