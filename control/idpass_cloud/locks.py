"""Lock a record before a check that must not miss what another request has just saved."""

from __future__ import annotations


def lock_and_refresh(module, doctype: str, name: str | dict):
    """Lock one record so that every read after it sees the newest saved data.

    The database keeps one picture of the data from the first read of a request, and the sign-in
    check has already read. Without the commit a request that waited for this lock would still look
    at the data from before the wait, and it would save the same thing a second time.

    Nothing may be written before this call: the commit would keep it.
    """
    module.db.get_value(doctype, name, "name")  # A cold DocType cache reads here, not after the commit.
    module.db.commit()
    return module.db.get_value(doctype, name, "name", for_update=True)
