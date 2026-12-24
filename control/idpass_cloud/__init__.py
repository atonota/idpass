"""Server-side idpass management entry for Frappe."""

__version__ = "0.1.0"


def can_manage() -> bool:
    """Use the current Frappe session and the destination's own permission."""
    import frappe

    return bool(
        frappe.session.user
        and frappe.session.user != "Guest"
        and "System Manager" in frappe.get_roles()
        and frappe.has_permission("Installed Applications", ptype="read")
    )
