from frappe.model.document import Document


class IdpassDirectoryConnection(Document):
    def validate(self):
        if self.has_value_changed("organization") or self.has_value_changed(
            "directory_alias"
        ):
            self.enabled = 0
            if not self.is_new():
                self.verified = 0
        if not self.verified:
            self.enabled = 0
