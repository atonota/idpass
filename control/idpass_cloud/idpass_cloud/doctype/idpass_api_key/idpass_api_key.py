import re

import frappe

from idpass_cloud.records import ManagedRecord


class IdpassAPIKey(ManagedRecord):
    def before_validate(self) -> None:
        # Frappe calls this hook even when a caller skips ordinary validation.
        # Existing keys are only disabled by the key store's locked database update.
        if not self.is_new():
            raise frappe.PermissionError
        super().validate()

    def validate(self) -> None:
        if not re.fullmatch(r"[0-9a-f]{64}", self.key_hash or ""):
            raise frappe.ValidationError("Geçerli bir anahtar özeti girin.")
