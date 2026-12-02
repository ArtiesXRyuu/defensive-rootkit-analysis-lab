"""Lifecycle inspection with independent, explicit expectations."""

import copy
import json
import unittest

from defensive_lab.contracts import LabError, json_bytes
from defensive_lab.process_inventory import compare_snapshot, inventory, validate_snapshot
from defensive_lab.telemetry import normalize
from test_events import FIXTURES, encode, event, normal


def frame(*events):
    return normalize(encode(*events), "jsonl")


def stop(event_id, second, pid):
    return event(event_id, second, pid, event_type="process_stop")


def snapshot(name="agreement"):
    return json.loads((FIXTURES / f"snapshot-{name}.json").read_text(encoding="utf-8"))


def indexed(result):
    return {row["start_event_id"]: row for row in result["processes"]}


class ProcessTests(unittest.TestCase):
    def reject(self, code, fn, *args):
        with self.assertRaises(LabError) as caught:
            fn(*args)
        self.assertEqual(caught.exception.code, code)

    def test_normal_start_stop_two_children_and_pid_reuse(self):
        result = inventory(normal())
        rows = indexed(result)
        self.assertEqual(set(rows), {"parent", "child", "child2", "reuse", "external-host", "external-session"})
        self.assertEqual(result["unpaired_stops"], [])
        for start, end, time in (("parent", "parent-end", 7), ("child", "child-end", 3), ("child2", "child2-end", 6)):
            row = rows[start]
            self.assertEqual(row["process_instance_id"], "process-" + start)
            self.assertEqual(row["lifecycle_status"], "stopped")
            self.assertEqual(row["stop_timestamp_utc"], f"2026-01-01T00:00:{time:02d}.000000Z")
            self.assertEqual(row["evidence_event_ids"], [start, end])
        for name in ("child", "child2", "reuse"):
            self.assertEqual(rows[name]["parent_process_instance_id"], "process-parent")
            self.assertEqual(rows[name]["relationship_status"], "resolved_parent")
        self.assertEqual(rows["child"]["process_id"], rows["reuse"]["process_id"])
        self.assertNotEqual(rows["child"]["process_instance_id"], rows["reuse"]["process_instance_id"])
        self.assertEqual(rows["reuse"]["lifecycle_status"], "missing_stop")
        self.assertIsNone(rows["reuse"]["stop_event_id"])
        self.assertIn("no_unique_stop_observed", rows["reuse"]["limitations"])

    def test_cross_host_and_session_never_supply_parent(self):
        result = indexed(inventory(frame(event("remote", 0, 14, host_id="host-b"),
                                         event("other-session", 0, 14, session_id="session-b"),
                                         event("child", 2, 15, 14))))
        self.assertEqual(result["child"]["relationship_status"], "missing_parent")
        self.assertIsNone(result["child"]["parent_process_instance_id"])

    def test_parent_interval_ended_or_equal_stop(self):
        result = indexed(inventory(frame(event("p", 0, 20), stop("ends", 2, 20),
                                         event("at-end", 2, 21, 20), event("after", 3, 22, 20))))
        self.assertEqual(result["after"]["relationship_status"], "missing_parent")
        self.assertEqual(result["at-end"]["relationship_status"], "ambiguous_parent")

    def test_overlapping_missing_and_equal_time_cases(self):
        raw = (FIXTURES / "ambiguous.jsonl").read_bytes()
        result = inventory(normalize(raw, "jsonl"))
        rows = indexed(result)
        self.assertEqual(rows["older"]["lifecycle_status"], "ambiguous_lifecycle")
        self.assertEqual(rows["newer"]["lifecycle_status"], "ambiguous_lifecycle")
        self.assertIsNone(rows["older"]["stop_timestamp_utc"])
        self.assertIsNone(rows["newer"]["stop_timestamp_utc"])
        self.assertEqual(rows["child-before-overlap"]["parent_process_instance_id"], "process-older")
        self.assertEqual(rows["child-after-overlap"]["relationship_status"], "ambiguous_parent")
        self.assertEqual(rows["missing-parent"]["relationship_status"], "missing_parent")
        self.assertEqual(rows["self"]["relationship_status"], "inconsistent_relationship")
        self.assertEqual(rows["self"]["limitations"], ["no_unique_stop_observed", "self_parent_pid"])
        for name in ("cycle-a", "cycle-b"):
            self.assertEqual(rows[name]["relationship_status"], "ambiguous_parent")
            self.assertIsNone(rows[name]["parent_process_instance_id"])
        stops = {row["event_id"]: row["reason"] for row in result["unpaired_stops"]}
        self.assertEqual(stops, {"orphan": "missing_start", "late-no-start": "missing_start",
                                 "duplicate-stop": "ambiguous_stop", "undecidable-stop": "ambiguous_stop"})
        self.assertEqual(json_bytes(result), json_bytes(inventory(normalize(
            b"\n".join(reversed(raw.splitlines())), "jsonl"))))

    def test_conflicting_stops_and_same_time_lifecycle(self):
        result = inventory(frame(event("only", 1, 2), stop("first", 2, 2),
                                 stop("second", 2, 2), stop("later", 3, 2),
                                 event("simultaneous", 4, 3), stop("instant", 4, 3),
                                 event("closed", 4, 5), stop("closed-end", 5, 5), stop("extra", 6, 5)))
        self.assertEqual(indexed(result)["only"]["lifecycle_status"], "ambiguous_lifecycle")
        self.assertEqual(indexed(result)["simultaneous"]["lifecycle_status"], "ambiguous_lifecycle")
        self.assertEqual(indexed(result)["closed"]["stop_event_id"], "closed-end")
        self.assertEqual({row["event_id"]: row["reason"] for row in result["unpaired_stops"]},
                         {"first": "ambiguous_stop", "second": "ambiguous_stop", "later": "ambiguous_stop",
                          "instant": "ambiguous_stop", "extra": "missing_start"})

    def test_snapshot_agreement_and_discrepancy(self):
        agreement = compare_snapshot(normal(), snapshot())
        self.assertEqual(agreement["summary"], {"both": 3, "event_only": 0, "snapshot_only": 0, "uncertain": 0})
        self.assertEqual([row["event_instance_ids"] for row in agreement["both"]],
                         [["process-parent"], ["process-reuse"], ["process-child2"]])
        outcome = compare_snapshot(normal(), snapshot("difference"))
        self.assertEqual(outcome["summary"], {"both": 0, "event_only": 1, "snapshot_only": 1, "uncertain": 2})
        self.assertEqual(outcome["event_only"][0]["process_id"], 12)
        self.assertEqual(outcome["snapshot_only"][0]["process_id"], 90)
        self.assertEqual([item["reason"] for item in outcome["uncertain"]],
                         ["snapshot_lacks_instance_evidence", "parent_observations_conflict"])

    def test_snapshot_count_bounds_and_duplicates(self):
        old = snapshot()
        for field, value in [("synthetic", False), ("source", "live"), ("provenance", {}),
                             ("schema_version", "0.1.0"), ("processes", None)]:
            self.reject("INVALID_SNAPSHOT", validate_snapshot, {**old, field: value})
        for mapping in ({"process_id": True}, {"parent_id": 10}, {"process_instance_id": "process-wrong"},
                        {"start_timestamp_utc": "2026-01-01T00:00:06Z"}):
            value = copy.deepcopy(old)
            value["processes"][0].update(mapping)
            self.reject("INVALID_SNAPSHOT", validate_snapshot, value)
        value = copy.deepcopy(old)
        value["processes"].append(value["processes"][0].copy())
        self.reject("DUPLICATE_SNAPSHOT_PROCESS", validate_snapshot, value)
        value = copy.deepcopy(old)
        value["processes"][1]["start_event_id"] = "parent"
        self.reject("DUPLICATE_SNAPSHOT_PROCESS", validate_snapshot, value)
        self.reject("RESOURCE_LIMIT", validate_snapshot, {**old, "processes": old["processes"] * 667})
        old["provenance"]["fixture_id"] = "events-normal"
        self.reject("INVALID_SNAPSHOT", compare_snapshot, normal(), old)

    def test_snapshot_time_and_identity_preserve_uncertainty(self):
        end = snapshot()
        end["timestamp_utc"] = "2026-01-01T00:00:03Z"
        end["processes"] = [{**end["processes"][1], "start_event_id": "child"}]
        result = compare_snapshot(normal(), end)
        self.assertEqual(result["uncertain"][0]["reason"], "event_lifecycle_or_time_is_ambiguous")
        # A future stop and a future reuse must not change an earlier snapshot conclusion.
        earlier = snapshot()
        earlier["timestamp_utc"] = "2026-01-01T00:00:02.5Z"
        earlier["processes"] = [{**earlier["processes"][1], "start_event_id": "child"}]
        outcome = compare_snapshot(normal(), earlier)
        self.assertEqual(outcome["both"][0]["event_instance_ids"], ["process-child"])
        earlier["processes"][0]["start_event_id"] = "parent"
        result = compare_snapshot(normal(), earlier)
        self.assertEqual(result["uncertain"][0]["reason"], "snapshot_identity_conflicts")
