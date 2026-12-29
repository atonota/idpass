import frappe
from frappe.model.document import Document


class IdpassRefundFailure(Document):
    def validate(self) -> None:
        # payments.py inserts the failure once and later records the settlement with a direct field update.
        if not self.is_new():
            raise frappe.PermissionError
