import re

import frappe
from frappe.model.document import Document


class IdpassMonthlyUsage(Document):
    def validate(self):
        if not re.fullmatch(r"[0-9]{4}-(0[1-9]|1[0-2])", self.month or ""):
            raise frappe.ValidationError("Ay için YYYY-AA biçimini kullanın.")
        previous = self.get_doc_before_save()
        if previous and (self.organization, self.month) != (
            previous.organization,
            previous.month,
        ):
            raise frappe.ValidationError("Kurum veya ay değiştirilemez.")
