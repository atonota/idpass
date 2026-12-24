import frappe

from idpass_cloud.records import ManagedRecord, insert_record


class IdpassOrganization(ManagedRecord):
    def after_insert(self) -> None:
        # Grant membership in this transaction, before the creator registers an app.
        if self.owner_user != frappe.session.user:
            raise frappe.PermissionError
        insert_record(
            frappe.get_doc(
                {
                    "doctype": "Idpass Organization Member",
                    "organization": self.name,
                    "user": self.owner_user,
                    "role": "Admin",
                }
            )
        )
