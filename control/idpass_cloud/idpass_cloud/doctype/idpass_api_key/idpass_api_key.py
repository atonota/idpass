import re

import frappe
from frappe.model.document import Document


class IdpassAPIKey(Document):
    def validate(self):
        if not re.fullmatch(r"[0-9a-f]{64}", self.key_hash or ""):
            raise frappe.ValidationError("Geçerli bir anahtar özeti girin.")
