"""Educational history and explicit forensic scope."""

import unittest

from defensive_lab.case import History, operations, scope
from defensive_lab.contracts import LabError


class CaseOperationsTests(unittest.TestCase):
    def test_history_fixtures_and_real_operations_are_distinct(self):
        history = History("case-one", "analyst-lab")
        first = history.add("analysis_started", "case-one", "Started test processing.")
        second = history.add("analysis_completed", "case-one", "Finished test processing.")
        self.assertEqual(first["provenance"], "actual_execution")
        self.assertEqual(second["sequence"], 2)
        fixtures = [dict(row, provenance="synthetic_history_fixture", operation_id=f"history-{index:04}")
                    for index, row in enumerate(history.items, 1)]
        self.assertEqual(operations("case-one", "analyst-lab", fixtures), fixtures)
        for bad in (fixtures[1:], list(reversed(fixtures)), [dict(fixtures[0], status="failed")],
                    [dict(fixtures[0], timestamp_utc="invalid")]):
            with self.assertRaises(LabError):
                operations("case-one", "analyst-lab", bad)

    def test_duplicate_scope(self):
        context = {"host_id": "host", "session_id": "session"}
        self.assertEqual(scope({"scope": [context]}), {("host", "session")})
        with self.assertRaises(LabError):
            scope({"scope": [context, context]})
