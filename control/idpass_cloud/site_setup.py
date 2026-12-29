"""Site settings the app needs before the first record is written."""

DEFAULT_TIME_ZONE = "Europe/Istanbul"


def ensure_time_zone() -> None:
    """Fill the site's time zone when it is empty. A saved value is never changed.

    Frappe reads an empty value as Asia/Kolkata. A site that skips the setup wizard would then
    write every time two and a half hours ahead. The fields are written one by one because saving
    the whole form also demands a language, and this app does not choose one.
    """
    import frappe
    from frappe.core.doctype.system_settings.system_settings import (
        clear_system_settings_cache,
    )

    if frappe.db.get_single_value("System Settings", "time_zone"):
        return
    frappe.db.set_single_value("System Settings", "time_zone", DEFAULT_TIME_ZONE)
    frappe.db.set_default("time_zone", DEFAULT_TIME_ZONE)
    clear_system_settings_cache()
