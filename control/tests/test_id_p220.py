"""ID-P220: a clean Frappe 16 site opens organization and app records to the manager only.

The static checks always run. The site checks run inside a bench when
IDPASS_P220_SITE names an isolated test site with idpass_cloud installed.
"""

import json
import os
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1] / "idpass_cloud" / "idpass_cloud" / "doctype"
SITE = os.environ.get("IDPASS_P220_SITE")
MANAGED = ("idpass_organization", "idpass_application")


def permissions(slug):
    return json.loads((ROOT / slug / f"{slug}.json").read_text())["permissions"]


class StaticTest(unittest.TestCase):
    def test_manager_reads_organization_and_application(self):
        for slug in MANAGED:
            rows = [p for p in permissions(slug) if p["role"] == "System Manager"]
            self.assertEqual(len(rows), 1, slug)
            (row,) = rows
            self.assertEqual(row.get("read"), 1, slug)
            self.assertFalse(row.get("if_owner"), slug)
            for right in ("write", "create", "delete", "submit", "cancel", "amend"):
                self.assertFalse(row.get(right), f"{slug} {right}")

    def test_ordinary_user_stays_owner_scoped(self):
        for slug in MANAGED:
            for row in permissions(slug):
                if row["role"] != "System Manager":
                    self.assertTrue(row.get("if_owner"), slug)
                    self.assertNotEqual(row["role"], "Guest", slug)


@unittest.skipUnless(SITE, "IDPASS_P220_SITE is not set")
class SiteTest(unittest.TestCase):
    """Run with the bench Python from the sites directory. Every change is rolled back."""

    @classmethod
    def setUpClass(cls):
        import frappe

        frappe.init(site=SITE, sites_path=os.getcwd())
        frappe.connect()
        frappe.flags.in_test = True
        frappe.flags.mute_emails = True
        cls.frappe = frappe
        from idpass_cloud.records import insert_record

        def user(email, roles):
            doc = frappe.get_doc(
                {"doctype": "User", "email": email, "first_name": email.split("@")[0],
                 "send_welcome_email": 0, "user_type": "System User" if roles else "Website User",
                 "roles": [{"role": r} for r in roles]}
            )
            doc.insert(ignore_permissions=True)
            return email

        cls.manager = user("yonetici@p220.example", ["System Manager"])
        cls.owner = user("sahip@p220.example", [])
        cls.ordinary = user("siradan@p220.example", [])
        frappe.set_user(cls.owner)
        org = frappe.get_doc({"doctype": "Idpass Organization", "organization_name": "Deneme Kurum",
                              "owner_subject": "kc-p220-owner", "owner_user": cls.owner,
                              "free_monthly_users": 10000})
        insert_record(org)
        app = frappe.get_doc({"doctype": "Idpass Application", "organization": org.name,
                              "application_name": "Deneme", "name_key": "deneme-p220",
                              "client_id": "p220-deneme", "public_client": 1, "environment": "test"})
        insert_record(app)
        cls.org, cls.app = org.name, app.name
        frappe.set_user("Administrator")

    @classmethod
    def tearDownClass(cls):
        cls.frappe.db.rollback()
        cls.frappe.destroy()

    def can_read(self, user, doctype, name):
        frappe = self.frappe
        frappe.set_user(user)
        try:
            allowed = frappe.has_permission(doctype, "read", name)
            listed = frappe.get_list(doctype, filters={"name": name}, pluck="name")
            return allowed, listed
        finally:
            frappe.set_user("Administrator")

    def test_installed_on_frappe_16(self):
        self.assertTrue(self.frappe.__version__.startswith("16."))
        self.assertIn("idpass_cloud", self.frappe.get_installed_apps())

    def test_manager_reads_organization_and_application(self):
        for doctype, name in (("Idpass Organization", self.org), ("Idpass Application", self.app)):
            self.assertEqual(self.can_read(self.manager, doctype, name), (True, [name]), doctype)
            self.frappe.set_user(self.manager)
            try:
                self.assertFalse(self.frappe.has_permission(doctype, "write", name), doctype)
            finally:
                self.frappe.set_user("Administrator")

    def test_ordinary_user_cannot_read_management_records(self):
        for doctype, name in (("Idpass Organization", self.org), ("Idpass Application", self.app)):
            self.assertEqual(self.can_read(self.ordinary, doctype, name), (False, []), doctype)
            self.assertEqual(self.can_read(self.owner, doctype, name), (True, [name]), doctype)
        for doctype in ("Idpass API Key", "Idpass Monthly Usage"):
            self.frappe.set_user(self.ordinary)
            try:
                self.assertFalse(self.frappe.has_permission(doctype, "read"), doctype)
            finally:
                self.frappe.set_user("Administrator")


if __name__ == "__main__":
    unittest.main()
