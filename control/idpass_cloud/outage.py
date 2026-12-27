"""Tell "try again later" (503) apart from "your value is wrong" (417)."""


def temporary_failure(f, message: str) -> None:
    """Answer 503: the request may be right, so the caller tries again and changes nothing."""
    f.throw(message, _error_type(f))


def error_type(f, error: Exception):
    """The Frappe error for one of our own errors. A failed read or write is not the person's fault."""
    return _error_type(f) if getattr(error, "temporary", False) else f.ValidationError


def _error_type(f):
    return type("ServiceUnavailable", (f.ValidationError,), {"http_status_code": 503})
