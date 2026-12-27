"""Tell "try again later" (503) apart from "your value is wrong" (417)."""

import logging

_LOG = logging.getLogger("idpass_cloud")


def temporary_failure(f, message: str) -> None:
    """Answer 503: the request may be right, so the caller tries again and changes nothing."""
    f.throw(message, _error_type(f))


def error_type(f, error: Exception):
    """The Frappe error for one of our own errors. A failed read or write is not the person's fault."""
    return _error_type(f) if getattr(error, "temporary", False) else f.ValidationError


def _error_type(f):
    # Frappe writes the request fields of a 5xx error into the Error Log. A guest could fill it, and an
    # invitation carries an e-mail address. One line without personal data is enough to see the outage.
    _LOG.warning("temporary failure answered with 503")
    return type("ServiceUnavailable", (f.ValidationError,), {"http_status_code": 503, "skip_error_log": True})
