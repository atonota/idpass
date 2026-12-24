"""Operators enter verified paid add-ons. Only the owner page schedules cancellation."""

import re
from datetime import UTC, datetime

import frappe
from frappe.model.document import Document


class IdpassAddonSubscription(Document):
    def before_insert(self):
        try:
            end = datetime.fromisoformat(self.period_end)
        except (ValueError, TypeError):
            frappe.throw("Dönem sonunu saat dilimiyle birlikte girin.")
        if end.tzinfo is None or not re.fullmatch(r"[A-Za-z0-9._~-]{1,128}", self.addon or ""):
            frappe.throw("Ek hizmet kimliğini ve dönem sonunu kontrol edin.")
        if self.addon in (".", "..", "__proto__") or self.cancel_at or self.cancelled_by:
            frappe.throw("Ek hizmet kaydı geçersiz.")
        self.period_end = end.astimezone(UTC).isoformat()
        if not frappe.db.get_value("Idpass Organization", self.organization, "name", for_update=True):
            frappe.throw("Kurum bulunamadı.")
        rows = frappe.get_all(self.doctype, filters={"organization": self.organization},
                              fields=["addon", "period_end"])
        now = datetime.now(UTC)
        if end <= now:
            frappe.throw("Dönem sonu geçmiş olamaz.")
        active = (row for row in rows if datetime.fromisoformat(row.period_end) > now)
        if any(row.addon == self.addon or row.period_end != self.period_end for row in active):
            frappe.throw("Bu ek hizmet zaten kayıtlı veya dönem sonu farklı.")
