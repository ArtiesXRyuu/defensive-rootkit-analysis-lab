"""Exercise schema rules and explicit UTC activity boundaries."""

import json
from pathlib import Path
import tempfile
import unittest

from defensive_lab.contracts import JSON_LIMIT, LabError, json_bytes
from defensive_lab.fixture_io import ROOT_PREFIX
from defensive_lab.integrity import create_manifest
from defensive_lab.ioc import load_catalog, match_catalog, validate_catalog
from test_integrity import ABC, EMPTY

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "manifests"
ACTIVE = "2026-01-15T00:00:00Z"


def fixture_catalog(name="valid"):
    return json.loads((FIXTURES / f"ioc-{name}.json").read_text(encoding="utf-8"))


class IocTests(unittest.TestCase):
    def rejects(self, code, function, *args):
        with self.assertRaises(LabError) as caught:
            function(*args)
        self.assertEqual(caught.exception.code, code)

    def test_hash_case_and_deterministic_catalog(self):
        catalog = fixture_catalog()
        catalog["indicators"][0]["value"] = ABC.upper()
        self.assertEqual(validate_catalog(catalog)["indicators"][0]["value"], ABC)
        self.assertEqual(catalog["indicators"][0]["value"], ABC.upper())

    def test_invalid_fields(self):
        for field, value in [("indicator_id", "../path"), ("type", "md5"), ("value", "g" * 64),
                             ("value", "a" * 63), ("confidence", 1), ("confidence", "critical"),
                             ("confidence", float("nan")), ("confidence", float("inf")), ("source", ""),
                             ("provenance", {}), ("synthetic", 1)]:
            with self.subTest(field=field, value=value):
                catalog = fixture_catalog()
                catalog["indicators"][0][field] = value
                self.rejects("INVALID_IOC", validate_catalog, catalog)
        for field in ("provenance", "confidence", "source"):
            catalog = fixture_catalog()
            del catalog["indicators"][0][field]
            self.rejects("INVALID_IOC", validate_catalog, catalog)

    def test_utc_and_expiry_validation(self):
        for field, value in [("created_at", "2026-01-01T00:00:00"), ("created_at", "2026-02-30T00:00:00Z"),
                             ("expiry", None), ("expiry", "2026-01-01T00:00:00Z"),
                             ("expiry", "2025-01-01T00:00:00Z"), ("expiry", "2026-01-14T00:00:00+00:00")]:
            catalog = fixture_catalog()
            catalog["indicators"][0][field] = value
            self.rejects("INVALID_TIME", validate_catalog, catalog)

    def test_duplicate_or_conflicting_indicators(self):
        catalog = fixture_catalog("duplicate")
        self.rejects("DUPLICATE_INDICATOR", validate_catalog, catalog)
        row = catalog["indicators"][1]
        row.update(value=ABC.upper(), confidence="high")
        self.rejects("DUPLICATE_INDICATOR", validate_catalog, catalog)
        row.update(indicator_id="known-abc", value=EMPTY)
        self.rejects("DUPLICATE_INDICATOR", validate_catalog, catalog)

    def test_catalog_limits(self):
        data = fixture_catalog()
        data["indicators"] *= 257
        self.rejects("RESOURCE_LIMIT", validate_catalog, data)
        with tempfile.TemporaryDirectory(prefix=ROOT_PREFIX) as scratch:
            root = Path(scratch).resolve(strict=True)
            (root / "large.json").write_bytes(b" " * (JSON_LIMIT + 1))
            self.rejects("FILE_TOO_LARGE", load_catalog, str(root), "large.json")

    def test_matching_active_future_expired_and_unmatched(self):
        with tempfile.TemporaryDirectory(prefix=ROOT_PREFIX) as scratch:
            root = Path(scratch).resolve(strict=True)
            for name, data in [("c.txt", b"abc"), ("a.txt", b""), ("z.txt", b"mismatch")]:
                (root / name).write_bytes(data)
            manifest = create_manifest(str(root), ["z.txt", "c.txt", "a.txt"], manifest_id="inventory",
                                       scope_id="exercise", source="unit-test", fixture_label="demo")
            catalog = fixture_catalog()
            option = {**catalog["indicators"][0], "indicator_id": "known-empty",
                      "confidence": "low", "value": EMPTY}
            catalog["indicators"].append(option)
            active = match_catalog(manifest, catalog, ACTIVE)
            self.assertEqual([row["relative_path"] for row in active["matches"]], ["a.txt", "c.txt"])
            self.assertEqual([row["confidence"] for row in active["matches"]], ["low", "medium"])
            self.assertEqual(active["summary"], {"matched": 2, "unmatched": 1})
            self.assertEqual(active["matches"][1]["sha256"], ABC)
            self.assertEqual(active["matches"][1]["as_of"], ACTIVE)
            manifest["artifacts"].reverse()
            catalog["indicators"].reverse()
            self.assertEqual(json_bytes(active), json_bytes(match_catalog(manifest, catalog, ACTIVE)))
            self.assertEqual(len(match_catalog(manifest, catalog, "2026-01-01T00:00:00Z")["matches"]), 2)
            for instant in ("2025-12-31T23:59:59Z", "2026-02-01T00:00:00Z", "2026-02-02T00:00:00Z"):
                self.assertEqual(match_catalog(manifest, catalog, instant)["summary"]["matched"], 0)
            self.assertEqual(match_catalog(manifest, fixture_catalog("expired"), ACTIVE)["matches"], [])
            self.rejects("INVALID_IOC", match_catalog, manifest, fixture_catalog("invalid"), ACTIVE)
