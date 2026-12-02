"""UTC canonicalization, equal-time ordering and isolated references."""

import unittest

from defensive_lab.contracts import LabError
from defensive_lab.timeline import build_timeline


def event(stamp, category="process_start", ref="event:one"):
    return {"timestamp_utc": stamp, "time_type": "event", "category": category,
            "source": "events:test", "evidence_ids": [ref], "description": "Classroom event."}


class ForensicTimelineTests(unittest.TestCase):
    def test_order_and_untimed_partition(self):
        events = [event("2026-01-01T10:00:00.42+03:00", "file_modified"),
                  event("2026-01-01T07:00:00.420000Z"), event(None, "unknown")]
        first = build_timeline("case-one", events, {"event:one"})
        second = build_timeline("case-one", reversed(events), {"event:one"})
        self.assertEqual(first, second)
        self.assertEqual([row["timestamp_utc"] for row in first["records"]], ["2026-01-01T07:00:00.420000Z"] * 2)
        self.assertIsNone(first["untimed"][0]["timestamp_utc"])
        self.assertNotEqual(first, build_timeline("case-two", events, {"event:one"}))

    def test_invalid_timestamp_duplicate_and_foreign_ref(self):
        for events, code in (([event("2026-13-32T00:00:00Z")], "INVALID_TIME"),
                             ([event(None), event(None)], "DUPLICATE_TIMELINE_RECORD"),
                             ([event(None, ref="event:other-case")], "FORENSIC_REFERENCE_INVALID")):
            with self.assertRaises(LabError) as fail:
                build_timeline("case-one", events, {"event:one"})
            self.assertEqual(fail.exception.code, code)
