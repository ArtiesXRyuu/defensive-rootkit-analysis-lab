"""Bounded, safe rendering and package identity tests."""

import unittest

from defensive_lab.contracts import LabError
from defensive_lab.report_html import render
from defensive_lab.report_store import package_id


class ForensicReportingTests(unittest.TestCase):
    def test_safe_package_identity(self):
        self.assertEqual(package_id("classroom-09"), "classroom-09")
        for value in ("../other", "C:/outside", "bad/name", "bad:stream", "con", "", "A" * 60):
            with self.assertRaises(LabError):
                package_id(value)

    def test_html_byte_budget(self):
        payload = {"canonical": {"case": {}, "timeline": {}}}
        with self.assertRaises(LabError) as fail:
            render(payload, 4)
        self.assertEqual(fail.exception.code, "RESOURCE_LIMIT")
