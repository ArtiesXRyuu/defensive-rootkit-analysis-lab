"""Evidence identity, provenance, limits and dependency graph."""

import json
import unittest
from unittest.mock import patch

from defensive_lab.contracts import LabError
from defensive_lab.evidence import Evidence, deadline, text, typed_ref

ARTIFACT = "artifact-" + "1" * 64


def sample():
    return {"case_id": "CASE-TRAINING-001", "analyst": "ANALYST-LAB-001", "evidence": [{
        "evidence_id": "artifact:" + ARTIFACT, "kind": "artifact", "source_id": ARTIFACT,
        "relative_path": "fixture.txt", "size_bytes": 0,
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "availability": "available", "source_evidence_ids": [], "timestamp_utc": None,
        "acquisition_context": "Reviewed classroom text.", "provenance": "authored_fixture", "limitations": [],
    }]}


class ForensicEvidenceTests(unittest.TestCase):
    def test_verified_exact_bytes_and_stable_identity(self):
        left = Evidence("approved", sample(), lambda: None)
        right = Evidence("approved", sample(), lambda: None)
        with patch("defensive_lab.evidence.read_record", return_value=b""):
            left.load()
            right.load()
        self.assertEqual(left.entries, right.entries)
        record, = left.entries.values()
        self.assertEqual(record["integrity_status"], "verified")
        self.assertEqual(record["case_id"], "CASE-TRAINING-001")

    def test_duplicate_hash_and_provenance_errors(self):
        value = sample()
        value["evidence"].append(dict(value["evidence"][0], size_bytes=1))
        with self.assertRaisesRegex(LabError, "unresolved"):
            Evidence("approved", value, lambda: None)
        value = sample()
        with patch("defensive_lab.evidence.read_record", return_value=b"x"):
            with self.assertRaisesRegex(LabError, "differs"):
                Evidence("approved", value, lambda: None).load()
        value["evidence"][0]["provenance"] = "unknown_device"
        with self.assertRaises(LabError):
            Evidence("approved", value, lambda: None)

    def test_cycles_and_restricted_text(self):
        value = sample()
        row = dict(value["evidence"][0], evidence_id="events:example", kind="events",
                   source_id="example", provenance="imported_analysis", source_evidence_ids=["events:example"])
        value["evidence"].append(row)
        with self.assertRaises(LabError):
            Evidence("approved", value, lambda: None)
        for declaration in ("event:/absolute", "case:../invalid", "/Users/test"):
            with self.assertRaises(LabError):
                typed_ref(declaration)
        with self.assertRaises(LabError):
            text(r"C:\personal\record.json")
        with self.assertRaises(LabError) as failure:
            deadline(0)()
        self.assertEqual((failure.exception.code, failure.exception.exit_code), ("FORENSIC_TIMEOUT", 4))
