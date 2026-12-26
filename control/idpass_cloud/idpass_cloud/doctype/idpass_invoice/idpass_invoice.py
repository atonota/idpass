import frappe
from frappe.model.document import Document


class IdpassInvoice(Document):
    def validate(self) -> None:
        # payments.py inserts the invoice once and later changes it with direct field updates.
        if not self.is_new():
            raise frappe.PermissionError
        if self.total_cents != self.usage_cents + self.branding_cents + self.connection_cents:
            frappe.throw("Fatura toplamı satırlarla aynı değil.")
