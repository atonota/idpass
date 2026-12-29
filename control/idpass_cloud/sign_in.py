"""Sends a guest of a customer page to the sign-in screen, and back to the same page afterwards."""

from __future__ import annotations

from urllib.parse import quote

KEYCLOAK_PROVIDER = "keycloak"


def _address(f, back: str) -> str:
    """The identity service itself. Its accounts have no password on this site, but /login asks for one.

    A site without the connection keeps the login page of Frappe.
    """
    key = f.db.get_value(
        "Social Login Key",
        {"name": KEYCLOAK_PROVIDER, "enable_social_login": 1},
        ["client_id", "base_url"],
        as_dict=True,
    )
    if key and key.get("client_id") and key.get("base_url"):
        return f.get_attr("frappe.utils.oauth.get_oauth2_authorize_url")(KEYCLOAK_PROVIDER, back)
    return "/login?redirect-to=" + quote(back, safe="")


def send_guest(f, back: str):
    """back is a path of this site that the page builds itself, never an address from the request."""
    f.local.flags.redirect_location = _address(f, back)
    # The address of the identity service works once, so the redirect is not a permanent one.
    raise f.Redirect(302)
