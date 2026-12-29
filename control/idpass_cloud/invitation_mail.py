"""Tell an invited person by e-mail where to accept.

The message goes through Frappe's own outgoing mail queue, in the same transaction as the
invitation. If the message cannot be queued, the request fails and Frappe undoes a new invitation too.

Anybody can open an organization, so its names are not trusted. They are plain text in the message,
the subject line does not carry them, and a name with a web address in it is left out. The limits per
sender and per person keep the service from becoming a mass mailer.

The site needs a default outgoing mail account and "host_name" with an https address in its settings.
"""

from __future__ import annotations

import datetime
import logging
import pathlib
import re
import unicodedata

from . import team

_LOG = logging.getLogger("idpass_cloud")
QUEUE_DOCTYPE = "Email Queue"
TEMPLATE = "idpass_invitation"
FRAME = "templates/emails/idpass_frame.html"
FRAME_WITHOUT_LOGO = "templates/emails/idpass_frame_without_logo.html"
LOGO = pathlib.Path(__file__).parent / "templates/emails/idpass-logo.png"
# The language of the person is not known yet, so the message carries both.
SUBJECT = "Uygulama daveti (App invitation)"
TITLE = "Bir uygulama için davet edildiniz"
# A repeated invitation sends again, but not on every click.
REPEAT_AFTER = datetime.timedelta(minutes=10)
DAILY_LIMIT = 50
DAILY_LIMIT_PER_PERSON = 10
# A mail server can report an error and still deliver, so failed messages have a limit too.
DAILY_TRIES_PER_PERSON = 30
# Mail programs make a link of these even without a tag: "https://", "www.", "@" and "name.example".
WEB_ADDRESS = re.compile(r"://|www\.|@|[^\W_][.。][^\W\d_]{2,}", re.IGNORECASE)


# Short forms in Turkish company names, often written without a space: "Ltd.Şti.", "San.Tic."
COMPANY_SHORT_FORM = re.compile(
    r"\b(ltd|şti|sti|san|tic|[iıİ]nş|paz|müh|[iıİ]th|[iıİ]hr|dış|teks|nak|tur)\.(?=\w)", re.IGNORECASE
)


def _safe_name(name: str) -> str | None:
    spaced = COMPANY_SHORT_FORM.sub(r"\1. ", unicodedata.normalize("NFKC", name))
    return None if WEB_ADDRESS.search(spaced) else spaced


def _logo() -> list:
    """The picture that the frame names with "embed". It is part of the message, nothing loads from outside."""
    try:
        return [{"filename": LOGO.name, "filecontent": LOGO.read_bytes()}]
    except OSError:
        # Without the picture the person still reads the brand name and gets the address.
        _LOG.exception("invitation mail goes without its logo")
        return []


def failed_mails(f, invitations: list) -> set:
    """The invitations whose last message did not leave the queue."""
    if not invitations:
        return set()
    last = {
        row["reference_name"]: row["status"]
        for row in f.get_all(
            QUEUE_DOCTYPE,
            filters={"reference_doctype": team.DEVELOPER_DOCTYPE, "reference_name": ["in", invitations]},
            fields=["reference_name", "status"],
            order_by="creation asc",
        )
    }
    return {name for name, status in last.items() if status == "Error"}


class FrappeInvitationMail:
    def __init__(self, frappe_module=None):
        self._frappe = team._require_frappe(frappe_module)

    def send(self, *, client_id: str, organization: str, email: str) -> bool:
        """Queue the message of one waiting invitation. The caller has checked the owner.

        False means that a message was queued or sent just before, so no second one follows.
        """
        f = self._frappe
        app = f.db.get_value(
            team.APPLICATION_DOCTYPE,
            {"client_id": client_id, "organization": organization},
            ["name", "application_name"],
            as_dict=True,
        )
        invitation = app and f.db.get_value(
            team.DEVELOPER_DOCTYPE, {"application": app["name"], "user": email}, "name"
        )
        if not invitation:
            raise LookupError("invitation")

        now = f.utils.now_datetime()
        queued = {"reference_doctype": team.DEVELOPER_DOCTYPE}
        if f.db.exists(
            QUEUE_DOCTYPE,
            {
                **queued,
                "reference_name": invitation,
                "creation": [">", now - REPEAT_AFTER],
                "status": ["!=", "Error"],
            },
        ):
            return False
        sent = f.db.count(
            QUEUE_DOCTYPE,
            {**queued, "owner": f.session.user, "creation": [">", now - datetime.timedelta(days=1)]},
        )
        if sent >= DAILY_LIMIT:
            raise team.TooManyInvitations(
                f"24 saatte en çok {DAILY_LIMIT} davet e-postası gönderebilirsiniz. 24 saat sonra yeniden deneyin",
                "invitation_sender_limit",
            )

        of_person = f.get_all(team.DEVELOPER_DOCTYPE, filters={"user": email}, pluck="name")
        for_person = {
            **queued,
            "reference_name": ["in", of_person],
            "creation": [">", now - datetime.timedelta(days=1)],
        }
        # A message that did not leave most likely never reached the person.
        likely_received = f.db.count(QUEUE_DOCTYPE, {**for_person, "status": ["!=", "Error"]})
        if (
            likely_received >= DAILY_LIMIT_PER_PERSON
            or f.db.count(QUEUE_DOCTYPE, for_person) >= DAILY_TRIES_PER_PERSON
        ):
            raise team.TooManyInvitations(
                "Son 24 saatte bu kişi için çok sayıda davet e-postası hazırlandı. 24 saat sonra yeniden deneyin",
                "invitation_person_limit",
            )

        # The Host header of the request must not choose the address in somebody's mail.
        address = f.utils.get_url(team.INVITATIONS_ROUTE, allow_header_override=False)
        if not address.startswith("https://"):
            _LOG.warning('invitation mail not sent: set "host_name" to the https address of the site')
            raise RuntimeError("host_name")
        logo = _logo()
        try:
            message = f.sendmail(
                recipients=[email],
                subject=SUBJECT,
                template=TEMPLATE,
                args={
                    "title": TITLE,
                    "application_name": _safe_name(app["application_name"]),
                    "organization_name": _safe_name(
                        f.db.get_value(team.ORGANIZATION_DOCTYPE, organization, "organization_name")
                    ),
                    "email": email,
                    "address": address,
                },
                # Never raw_html: Frappe would run the finished message as a template once more, and
                # an application name with {{ }} in it would run on the server.
                wrapper=FRAME if logo else FRAME_WITHOUT_LOGO,
                add_css=False,
                inline_images=logo,
                add_unsubscribe_link=0,
                reference_doctype=team.DEVELOPER_DOCTYPE,
                reference_name=invitation,
            )
        except f.OutgoingEmailError:
            _LOG.warning("invitation mail not sent: the site has no outgoing mail account")
            raise RuntimeError("mail") from None
        finally:
            # Frappe's own hint is for the site administrator, not for the person who invites.
            f.clear_messages()
        if not message:
            # Frappe drops a person who once refused the mail of this site. Trying again changes nothing.
            raise team.InvalidRequest(
                "Bu adrese e-posta gönderemiyoruz. Kişinin başka bir e-posta adresini yazın",
                "invitation_mail_refused",
            )
        return True
