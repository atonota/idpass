"""Limit writes to validated server-side operations, even through Frappe REST."""

from contextlib import contextmanager
from contextvars import ContextVar

import frappe
from frappe.model.document import Document

BACKEND_ERRORS = (
    LookupError,
    OSError,
    RuntimeError,
    TypeError,
    ValueError,
    frappe.AuthenticationError,
    frappe.ValidationError,
    frappe.PermissionError,
    frappe.DuplicateEntryError,
    frappe.QueryDeadlockError,
    frappe.QueryTimeoutError,
)


_pending = ContextVar("idpass_pending_record", default=None)


@contextmanager
def _allow_record(doc: Document):
    """Grant one document a write context without bypassing Frappe permissions."""
    token = _pending.set(doc)
    try:
        yield
    finally:
        _pending.reset(token)


def insert_record(doc: Document) -> None:
    with _allow_record(doc):
        doc.insert()


def save_record(doc: Document) -> None:
    with _allow_record(doc):
        doc.save()


class ManagedRecord(Document):
    def validate(self) -> None:
        user = frappe.session.user
        if (
            not user
            or user == "Guest"
            or self.owner != user
            or _pending.get() is not self
        ):
            raise frappe.PermissionError
