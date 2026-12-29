"""Sends a guest of a customer page to the sign-in screen, and back to the same page afterwards."""

from __future__ import annotations

from urllib.parse import quote

KEYCLOAK_PROVIDER = "keycloak"


def _address(f, back: str, lang: str | None, other_account: bool) -> str:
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
        address = f.get_attr("frappe.utils.oauth.get_oauth2_authorize_url")(KEYCLOAK_PROVIDER, back)
        # Without "prompt" a person who is signed in there comes straight back with the same account.
        wishes = {"ui_locales": lang, "prompt": "login" if other_account else None}
        return "&".join([address, *(f"{name}={value}" for name, value in wishes.items() if value)])
    return "/login?redirect-to=" + quote(back, safe="")


def send_guest(f, back: str, lang: str | None = None, other_account: bool = False):
    """back and lang come from the page itself, never from the request without a check."""
    f.local.flags.redirect_location = _address(f, back, lang, other_account)
    # The address of the identity service works once, so the redirect is not a permanent one.
    raise f.Redirect(302)
