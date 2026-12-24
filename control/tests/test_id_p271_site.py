"""Run the database regression from bench/sites with IDPASS_P271_SITE set to a disposable site."""

import json
import os
from pathlib import Path
import unittest

SITE = os.environ.get("IDPASS_P271_SITE")
DOCTYPE = "Idpass API Key"


class PermissionsTest(unittest.TestCase):
    def test_no_direct_write_grants(self):
        root = Path(__file__).resolve().parents[1] / "idpass_cloud/idpass_cloud/doctype"
        schema = root / "idpass_api_key/idpass_api_key.json"
        self.assertEqual(json.loads(schema.read_text())["permissions"], [{"role": "System Manager", "read": 1}])


@unittest.skipUnless(SITE, "IDPASS_P271_SITE is not set")
class ManagedKeysTest(unittest.TestCase):
    def test_managed_rotation_and_revocation_are_permanent(self):
        import frappe

        frappe.init(site=SITE, sites_path=os.getcwd())
        self.addCleanup(frappe.destroy)
        frappe.connect()
        self.addCleanup(frappe.db.rollback)
        frappe.flags.in_test = True
        frappe.flags.mute_emails = True
        from frappe import client
        from idpass_cloud import environments
        from idpass_cloud.records import insert_record

        owner = "owner@p271.example"
        frappe.get_doc({
            "doctype": "User", "email": owner, "first_name": "Owner",
            "send_welcome_email": 0, "user_type": "Website User",
        }).insert(ignore_permissions=True)
        frappe.set_user(owner)
        org = frappe.get_doc({
            "doctype": "Idpass Organization", "organization_name": "P271",
            "owner_subject": "p271-owner", "owner_user": owner, "free_monthly_users": 10000,
        })
        insert_record(org)
        first = environments.create_key(organization=org.name, environment="test")
        second = environments.rotate(organization=org.name, key_id=first["key_id"])
        self.assertEqual(frappe.db.get_value(DOCTYPE, second["key_id"], "enabled"), 1)
        environments.revoke(organization=org.name, key_id=second["key_id"])

        # Administrator skips normal role checks. Neither a standard save nor
        # a forged "ignore_validate" flag should reopen an existing key.
        frappe.set_user("Administrator")
        for key in (first, second):
            doc = frappe.get_doc(DOCTYPE, key["key_id"])
            self.assertEqual(doc.enabled, 0)
            with self.assertRaises(frappe.PermissionError):
                client.set_value(DOCTYPE, key["key_id"], "enabled", 1)
            doc = frappe.get_doc(DOCTYPE, key["key_id"])
            doc.flags.ignore_validate = True
            doc.enabled = 1
            with self.assertRaises(frappe.PermissionError):
                doc.save()
            self.assertEqual(frappe.db.get_value(DOCTYPE, key["key_id"], "enabled"), 0)
        with self.assertRaises(frappe.PermissionError):
            frappe.get_doc({
                "doctype": DOCTYPE, "organization": org.name, "environment": "test",
                "enabled": 1, "key_hash": "a" * 64,
            }).insert()


if __name__ == "__main__":
    unittest.main()
