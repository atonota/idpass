import frappe

from idpass_cloud.records import ManagedRecord


class IdpassOverageConsent(ManagedRecord):
    def validate(self) -> None:
        # An approval is written once by overage_consent.py and never changed.
        if not self.is_new():
            raise frappe.PermissionError
        super().validate()
