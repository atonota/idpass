"""A new site must not fall back to the framework's own default time zone."""

import sys
import types
import unittest
from unittest.mock import patch

from control.idpass_cloud import hooks, site_setup


class FakeSite:
    """The four framework calls the step uses, over one stored value."""

    def __init__(self, stored):
        self.stored = stored
        self.default = stored
        self.calls = []
        self.db = self

    def get_single_value(self, doctype, field):
        assert (doctype, field) == ("System Settings", "time_zone")
        return self.stored

    def set_single_value(self, doctype, field, value):
        assert (doctype, field) == ("System Settings", "time_zone")
        self.stored = value
        self.calls.append("setting")

    def set_default(self, key, value):
        assert key == "time_zone"
        self.default = value
        self.calls.append("default")

    def run(self):
        name = "frappe.core.doctype.system_settings.system_settings"
        settings = types.ModuleType(name)
        settings.clear_system_settings_cache = lambda: self.calls.append("cache")
        with patch.dict(sys.modules, {"frappe": self, name: settings}):
            site_setup.ensure_time_zone()


class SiteTimeZone(unittest.TestCase):
    def test_an_empty_value_is_filled_and_the_cache_is_cleared_last(self):
        for empty in (None, ""):
            with self.subTest(empty=empty):
                site = FakeSite(empty)
                site.run()
                self.assertEqual((site.stored, site.default), ("Europe/Istanbul", "Europe/Istanbul"))
                self.assertEqual(site.calls, ["setting", "default", "cache"])

    def test_a_saved_value_stays(self):
        site = FakeSite("Europe/Berlin")
        site.run()
        self.assertEqual((site.stored, site.calls), ("Europe/Berlin", []))

    def test_a_second_run_changes_nothing(self):
        site = FakeSite(None)
        site.run()
        site.calls.clear()
        site.run()
        self.assertEqual(site.calls, [])

    def test_install_and_update_both_run_the_step(self):
        step = "idpass_cloud.site_setup.ensure_time_zone"
        self.assertEqual((hooks.after_install, hooks.after_migrate), (step, step))


if __name__ == "__main__":
    unittest.main()
