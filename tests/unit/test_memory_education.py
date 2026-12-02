"""Fictional process table validation and uncertainty."""

from copy import deepcopy
import json
from pathlib import Path
import unittest

from defensive_lab.contracts import LabError
from defensive_lab.memory_education import compare_memory

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures/forensics/memory/observations.json"


class MemoryEducationTests(unittest.TestCase):
    def setUp(self):
        self.source = json.loads(FIXTURE.read_bytes())

    def test_all_case_statuses_and_deterministic_rows(self):
        original = deepcopy(self.source)
        result = compare_memory(self.source)
        self.assertEqual(self.source, original)
        self.assertEqual([row["status"] for row in result["results"]],
                         ["consistent", "left_only", "pid_reuse", "different_observation", "ambiguous", "right_only"])
        self.assertEqual(result["memory_status"]["advanced_volatility"], "blocked")
        self.assertEqual(result["memory_status"]["actual_execution"], "not_run")
        self.source["tables"][0]["processes"].reverse()
        self.assertEqual(compare_memory(self.source), result)

    def test_invalid_pid_nonsynthetic_and_cross_scope(self):
        for test in ("pid", "synthetic", "host_id", "session_id", "artifact"):
            value = deepcopy(self.source)
            table = value["tables"][1]
            row = table["processes"][0]
            if test == "pid":
                row["process_id"] = -1
            elif test == "synthetic":
                row["synthetic"] = False
            elif test == "artifact":
                row["artifact_ids"] = ["unlisted"]
            else:
                table[test] = "other"
            with self.assertRaises(LabError):
                compare_memory(value)

    def test_equal_time_does_not_infer_reuse(self):
        self.source["tables"][1]["timestamp_utc"] = "2026-01-02T07:00:00Z"
        row = next(row for row in compare_memory(self.source)["results"] if row["process_id"] == 103)
        self.assertEqual(row["status"], "ambiguous")
