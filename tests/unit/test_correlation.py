"""Correlation rules, case isolation and development-only synthetic evaluation."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from defensive_lab.contracts import LabError, json_bytes
from defensive_lab.correlation import Findings, correlate
from defensive_lab.correlation_evidence import Case, EVIDENCE_LIMIT, Registry

DATA = Path(__file__).resolve().parents[2] / "fixtures" / "cases"


def load(name="combined-classroom"):
    return json.loads((DATA / "development" / (name + ".json")).read_bytes())


def states(result):
    return {row["rule_id"]: row["match_status"] for row in result["evaluations"]}


class CorrelationTests(unittest.TestCase):
    def error(self, code, function, *args, **kwargs):
        with self.assertRaises(LabError) as failure:
            function(*args, **kwargs)
        self.assertEqual(failure.exception.code, code)
        return failure.exception.exit_code

    def test_development_golden_cases_and_metrics(self):
        split = json.loads((DATA / "split.json").read_bytes())
        binary = dict(tp=0, tn=0, fp=0, fn=0)
        ambiguous = 0
        for expected in split["cases"]:
            if expected["dataset_role"] != "development":
                continue
            with self.subTest(case=expected["case_id"]):
                actual = correlate(load(expected["case_id"]))
                self.assertEqual(states(actual), expected["expected"])
                found = {row["rule_id"] for row in actual["findings"]}
                self.assertEqual(found, set(expected["expected_finding_rules"]))
                self.assertEqual(any(row["attack_technique"] for row in actual["findings"]),
                                 expected["attack_expected"])
                for row in actual["findings"]:
                    kinds = {item.split(":")[0] for item in row["evidence_ids"]}
                    self.assertTrue(set(expected["expected_evidence_types"][row["rule_id"]]) <= kinds)
                label = expected["label"]
                if label == "ambiguous":
                    ambiguous += 1
                    continue
                measure = ("tp" if found else "fn") if label == "suspicious-educational" else ("fp" if found else "tn")
                binary[measure] += 1
        self.assertEqual(sum(binary.values()) + ambiguous, 21)
        self.assertEqual(binary["fp"] + binary["fn"], 0)
        print(f"Part 07 development case metrics: {binary}, ambiguous={ambiguous}. Reserved outcomes were not evaluated.",
              flush=True)

    def test_reserved_split_integrity_without_evaluation(self):
        split = json.loads((DATA / "split.json").read_bytes())
        self.assertEqual((len(split["development"]), len(split["reserved"])), (21, 9))
        self.assertEqual(len(split["cases"]), 30)
        indexes = {"development": set(), "reserved": set()}
        labels = {"development": set(), "reserved": set()}
        for entry in split["cases"]:
            role = entry["dataset_role"]
            self.assertIn(entry["case_id"], split[role])
            raw = (DATA / entry["case_path"]).read_bytes()
            case = json.loads(raw)
            refs = [("case", case["case_id"]), ("family", entry["scenario_family"]),
                    ("source-doc", sha256(raw).hexdigest())]
            refs.extend(("provenance", key) for key in entry["source_fixture_ids"])
            if case["sources"]["events"]:
                refs.extend(("event", row["event_id"]) for row in case["sources"]["events"]["events"])
            if case["sources"]["manifests"]:
                for side in ("baseline", "current"):
                    manifest = case["sources"]["manifests"][side]
                    refs.append(("manifest", manifest["manifest_id"]))
                    refs.extend(("artifact-digest", row["sha256"]) for row in manifest["artifacts"])
                    refs.extend(("artifact", row["artifact_id"]) for row in manifest["artifacts"])
            indexes[role].update(refs)
            labels[role].add(entry["label"])
        self.assertFalse(indexes["development"] & indexes["reserved"])
        for category in labels.values():
            self.assertEqual(category, {"normal", "suspicious-educational", "ambiguous"})

    def test_reordered_late_replay_and_rule_order(self):
        value = load("late-batch-replay")
        first = correlate(value)
        reordered = deepcopy(value)
        reordered["sources"]["events"]["events"].reverse()
        reordered["sources"]["events"]["artifact_references"].reverse()
        reordered["scope"].reverse()
        process = reordered["sources"]["inventory"]["processes"][0]
        process["evidence_event_ids"].reverse()
        reordered["sources"]["inventory"]["limitations"].reverse()
        self.assertEqual(json_bytes(first), json_bytes(correlate(reordered)))
        rule_ids = [row["rule_id"] for row in first["evaluations"]]
        self.assertEqual(json_bytes(first), json_bytes(correlate(reordered, rules=list(reversed(rule_ids)))))

    def test_exact_window_and_tie(self):
        case = load("inclusive-window-edge")
        key = "manifest-event"
        self.assertEqual(states(correlate(case, 300))[key], "match")
        self.assertEqual(states(correlate(case, 299))[key], "no_match")
        self.assertEqual(states(correlate(load("simultaneous-observation")))[key], "indeterminate")

    def test_scope_pid_and_cross_case_identity(self):
        for name in ("neighbor-host", "neighbor-session"):
            self.assertFalse(correlate(load(name))["findings"])
        pid = correlate(load("reused-numeric-pid"))
        self.assertEqual(states(pid)["combined-observation"], "no_match")
        value = load()
        first = correlate(value)
        value["case_id"] = "second-separate-classroom"
        second = correlate(value)
        self.assertFalse({row["finding_id"] for row in first["findings"]} &
                         {row["finding_id"] for row in second["findings"]})
        value["sources"]["detections"] = [{"case_id": "combined-classroom", "result": {}, "artifact_alias": None}]
        self.error("INVALID_EVIDENCE_REFERENCE", correlate, value)

    def test_conflicting_and_invalid_derived_records(self):
        for path in ("inventory", "snapshot", "manifests"):
            data = load()
            key = {"inventory": "limitations", "snapshot": "comparison", "manifests": "diff"}[path]
            data["sources"][path][key] = []
            self.error("CONFLICTING_EVIDENCE", correlate, data)
        data = load()
        data["sources"]["snapshot"]["observation"]["processes"] = [{
            "process_id": 9, "parent_id": None, "process_instance_id": None,
            "start_event_id": "different-case-event", "start_timestamp_utc": None}]
        self.error("INVALID_EVIDENCE_REFERENCE", correlate, data)
        data = load()
        events = data["sources"]["events"]["events"]
        events.append(dict(events[0], process_id=50))
        self.error("CONFLICTING_EVENT", correlate, data)
        data = load()
        data["sources"]["events"]["artifact_references"][0]["artifact_id"] = "artifact-" + "0" * 64
        self.error("INVALID_COLLECTION", correlate, data)

    def test_duplicate_finding_and_dangling_evidence(self):
        value = load()
        case = Case(value, lambda: None)
        item = next(row for row in correlate(value)["findings"] if row["rule_id"] == "manifest-event")
        index = Findings(case)
        args = (item["rule_id"], (item["host_id"], item["session_id"]), (item["start_utc"], item["end_utc"]))
        index.add(*args, item["evidence_ids"])
        index.add(*args, [*reversed(item["evidence_ids"]), item["evidence_ids"][0]])
        self.assertEqual(list(index.records), [item["finding_id"]])
        self.error("INVALID_EVIDENCE_REFERENCE", index.add, *args, ["event:not-in-this-case"])
        registry = Registry()
        self.error("INVALID_EVIDENCE_REFERENCE", registry.add, "finding", "recursive", ["finding:recursive"])

    def test_limits_timeout_and_unsupported_rule(self):
        self.assertEqual(self.error("CORRELATION_TIMEOUT", correlate, load(), seconds=0), 4)
        self.error("UNSUPPORTED_CORRELATION_RULE", correlate, load(), rules=["unregistered"])
        self.error("UNSUPPORTED_CORRELATION_RULE", correlate, load(), rules=["manifest-event"] * 2)
        self.error("INVALID_ARGUMENTS", correlate, load(), window=901)
        index = Registry()
        for number in range(EVIDENCE_LIMIT):
            index.add("event", str(number))
        self.error("RESOURCE_LIMIT", index.add, "event", "too-many")
        with patch("defensive_lab.correlation.FINDING_LIMIT", 1):
            self.error("RESOURCE_LIMIT", correlate, load())
        with patch("defensive_lab.correlation.OUTPUT_LIMIT", 640):
            self.error("RESOURCE_LIMIT", correlate, load())

    def test_links_are_transitive(self):
        result = correlate(load())
        records = {row["evidence_id"]: row for row in result["evidence"]}
        self.assertEqual(len(records), len(result["evidence"]))
        def trace(ref, seen):
            self.assertNotIn(ref, seen)
            sources = records[ref]["source_evidence_ids"]
            return {ref}.union(*(trace(parent, seen | {ref}) for parent in sources))
        for finding in result["findings"]:
            trace_ids = set().union(*(trace(ref, set()) for ref in finding["evidence_ids"]))
            self.assertTrue(any(ref.startswith("event:") for ref in trace_ids))
            self.assertTrue(finding["explanation"] and finding["limitations"])
            self.assertLessEqual(finding["confidence"], 50)
