"""Verify evidence-linked, offline ATT&CK taxonomy."""

import json
import socket
import unittest
from unittest.mock import patch

from defensive_lab.attack_mapping import educational_mapping
from defensive_lab.contracts import LabError, json_bytes
from defensive_lab.correlation import correlate

from test_correlation import DATA, load


class AttackMappingTests(unittest.TestCase):
    def setUp(self):
        self.metadata = json.loads((DATA / "attack-t1014.json").read_bytes())

    def test_valid_offline_deterministic_mapping(self):
        with patch.object(socket, "socket", side_effect=AssertionError("network access")):
            case = load()
            result = correlate(case)
            first = educational_mapping(case, result, self.metadata, "T1014")
            second = educational_mapping(case, result, self.metadata, "T1014")
        self.assertEqual(json_bytes(first), json_bytes(second))
        row, = first["mappings"]
        self.assertEqual((row["framework_version"], row["technique_version"], row["technique_name"]),
                         ("20.1", "2.0", "Rootkit"))
        self.assertEqual(row["reference_url"], "https://attack.mitre.org/techniques/T1014/")
        self.assertEqual(row["verified_on"], "2026-12-01")
        finding = next(item for item in result["findings"] if item["rule_id"] == "combined-observation")
        self.assertEqual((row["related_finding_id"], row["evidence_ids"]),
                         (finding["finding_id"], finding["evidence_ids"]))
        self.assertEqual(row["mapping_status"], "educational_reference")

    def test_unmapped_normal_and_incomplete(self):
        for case_name in ("steady-card", "unavailable-checkpoint", "ambiguous-instance"):
            case = load(case_name)
            self.assertFalse(educational_mapping(case, correlate(case), self.metadata, "T1014")["mappings"])

    def test_invalid_metadata_and_forged_finding(self):
        case = load()
        result = correlate(case)
        bad = dict(self.metadata, framework_version="2.0")
        for metadata, technique, code in ((bad, "T1014", "INVALID_ATTACK_METADATA"),
                                          (self.metadata, "T9999", "UNKNOWN_TECHNIQUE")):
            with self.assertRaises(LabError) as fail:
                educational_mapping(case, result, metadata, technique)
            self.assertEqual(fail.exception.code, code)
        result["findings"][0]["evidence_ids"] = []
        with self.assertRaises(LabError) as fail:
            educational_mapping(case, result, self.metadata, "T1014")
        self.assertEqual(fail.exception.code, "CONFLICTING_EVIDENCE")
