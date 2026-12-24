"""Enable a verified directory for its owner. Directory provisioning stays with the site operator.

ID-P295: the owner admin's activation is the customer's approval of the connection fee.
The first activation stores who approved it and when. A repeated request writes nothing.
connection_charges() lists approved connections for the monthly invoice draft (cloud/invoices.mjs).
A connection that is not verified, not enabled or not approved is never charged.
"""

from __future__ import annotations

import re
import time
from typing import Any

try:
    import frappe
except ImportError:
    frappe = None

DIRECTORY = "Idpass Directory Connection"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,139}")
# Same monthly price per connection as cloud/quote.mjs, in whole cents.
CONNECTION_CENTS = 4900
CHARGE_FIELDS = ["name", "verified", "enabled", "charge_approved_by", "charge_approved_at"]


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


def activate_for_admin(
    site: Any, organization: str, directory: str, now=_now_ms
) -> dict:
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
    approver = site.db.get_value(
        "Idpass Organization Member", member, "name", for_update=True
    )
    if not approver:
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
    # One write enables the row and records the fee approval, so neither exists alone.
    # A row enabled before ID-P295 has no approval and stays unbilled.
    if not row["enabled"]:
        site.db.set_value(
            DIRECTORY,
            directory,
            {
                "enabled": 1,
                "charge_approved_by": approver,
                "charge_approved_at": now(),
            },
        )
    return {"organization": organization, "directory": directory, "enabled": True}


def connection_charges(site: Any, organization: str) -> list[dict]:
    """Extra service lines for the invoice draft: one per working, approved connection."""
    if not isinstance(organization, str) or not NAME.fullmatch(organization):
        return []
    rows = site.get_all(
        DIRECTORY, filters={"organization": organization}, fields=CHARGE_FIELDS
    )
    charges = []
    for row in rows:
        at = row.get("charge_approved_at")
        by = row.get("charge_approved_by")
        if row.get("verified") != 1 or row.get("enabled") != 1:
            continue
        if isinstance(at, bool) or not isinstance(at, int) or at <= 0 or not by:
            continue
        charges.append(
            {
                "id": row["name"],
                "description": f"Kurumsal bağlantı {row['name']}",
                "amount": CONNECTION_CENTS,
                "approval": {"by": by, "at": at},
            }
        )
    return charges


if frappe is not None:

    @frappe.whitelist(methods=["POST"])
    def activate(organization: str, directory: str) -> dict:
        return activate_for_admin(frappe, organization, directory)
