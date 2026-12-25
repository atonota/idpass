import frappe
from frappe.model.document import Document


class IdpassRefund(Document):
    def validate(self) -> None:
        # payments.py inserts each refund once. A refund row never changes.
        if not self.is_new():
            raise frappe.PermissionError
