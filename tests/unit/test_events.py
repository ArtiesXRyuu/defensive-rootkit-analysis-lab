"""Synthetic normalization tests with independently specified expectations."""

import csv
from io import StringIO
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from defensive_lab.contracts import JSON_LIMIT, OUTPUT_LIMIT, LabError, json_bytes
from defensive_lab.telemetry import CSV_KEYS, EVENT_LIMIT, LINE_LIMIT, canonical_time, normalize, validate_collection

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "events"
NORMAL_ORDER = ["parent", "external-session", "external-host", "child", "child2", "child-end",
                "reuse", "file-create", "file-delete", "file-modify", "child2-end", "parent-end"]


def event(event_id="start", second=0, process_id=1, parent_id=None, **updates):
    return {"schema_version": "0.2.0", "event_id": event_id, "timestamp_utc": f"2026-01-01T00:00:{second:02d}Z",
            "host_id": "host-a", "session_id": "session-a", "event_type": "process_start",
            "process_id": process_id, "parent_id": parent_id, "artifact_id": None, "source": "lab-synthetic",
            "synthetic": True, "provenance": {"kind": "synthetic_fixture", "fixture_id": "tests"},
            "label": None, **updates}


def encode(*rows):
    return b"\n".join(json.dumps(row, ensure_ascii=False).encode("utf-8") for row in rows)


def normal():
    return normalize((FIXTURES / "normal.jsonl").read_bytes(), "jsonl")


def csv_bytes(rows):
    output = StringIO(newline="")
    csv.writer(output, lineterminator="\r\n").writerows(rows)
    return output.getvalue().encode("utf-8")


class EventTests(unittest.TestCase):
    def reject(self, code, fn, *args):
        with self.assertRaises(LabError) as caught:
            fn(*args)
        self.assertEqual(caught.exception.code, code)

    def test_normal_csv_jsonl_and_independent_order(self):
        raw = (FIXTURES / "normal.jsonl").read_bytes()
        result = normal()
        self.assertEqual([item["event_id"] for item in result["events"]], NORMAL_ORDER)
        self.assertEqual(result["events"][0]["timestamp_utc"], "2026-01-01T00:00:00.000000Z")
        self.assertEqual(result["events"][0]["label"], "Étude 雪")
        self.assertEqual(result, normalize(b"\r\n".join(raw.splitlines()) + b"\r\n", "jsonl"))
        self.assertEqual(result, normalize(b"\n".join(reversed(raw.splitlines())), "jsonl"))
        self.assertEqual(json_bytes(result), json_bytes(normalize((FIXTURES / "normal.csv").read_bytes(), "csv")))
        self.assertEqual([row["status"] for row in result["artifact_references"]],
                         ["manifest_not_supplied", "missing_reference", "missing_reference"])
        self.assertEqual(result["events"][8]["limitations"], ["missing_artifact_reference", "missing_process_reference"])

    def test_utc_conversion_precision_and_calendar_errors(self):
        self.assertEqual(canonical_time("2026-01-01T02:00:00.7+03:00"), "2025-12-31T23:00:00.700000Z")
        self.assertEqual(canonical_time("2026-01-01T00:00:00.000001Z"), "2026-01-01T00:00:00.000001Z")
        for value in ("2026-02-29T00:00:00Z", "2026-01-01T00:00:00", "2026-01-01T00:00:00+24:00",
                      "2026-01-01T00:00:00+01:60", "2026-01-01T00:00:00-00:00",
                      "2026-01-01T00:00:00.1234567Z", "0001-01-01T00:00:00+01:00",
                      "9999-12-31T23:59:59-01:00"):
            self.reject("INVALID_TIME", normalize, encode(event(timestamp_utc=value)), "jsonl")

    def test_duplicate_and_conflicting_even_after_normalization(self):
        original = event()
        copy = {**original, "timestamp_utc": "2026-01-01T03:00:00+03:00"}
        self.reject("DUPLICATE_EVENT", normalize, encode(original, copy), "jsonl")
        for change in ({"host_id": "other"}, {"session_id": "other"}, {"process_id": 8}):
            self.reject("CONFLICTING_EVENT", normalize, encode(original, {**original, **change}), "jsonl")

    def test_fields_and_synthetic_provenance(self):
        for change in ({"schema_version": "0.1.0"}, {"event_id": "../a"}, {"event_type": "network_connect"},
                       {"process_id": -1}, {"process_id": True}, {"process_id": None},
                       {"process_id": 2**32}, {"parent_id": "1"}, {"parent_id": 0},
                       {"source": "live"}, {"synthetic": False}, {"synthetic": 1},
                       {"event_type": "process_stop", "parent_id": 7}, {"artifact_id": "artifact-" + "a" * 64},
                       {"label": "C:\\private"}, {"label": "cafe\u0301"}, {"provenance": {}}):
            with self.subTest(change=change):
                self.reject("INVALID_EVENT", normalize, encode(event(**change)), "jsonl")
        for key in ("parent_id", "artifact_id", "host_id", "provenance"):
            row = event()
            del row[key]
            self.reject("INVALID_EVENT", normalize, encode(row), "jsonl")
        self.assertEqual(normalize(encode(event(process_id=2**32 - 1)), "jsonl")["events"][0]["process_id"], 2**32 - 1)

    def test_jsonl_syntax_encoding_whitespace_and_nesting(self):
        self.assertEqual(normalize(b"", "jsonl")["events"], [])
        for data in (b"{", b"\xef\xbb\xbf{}", b"\xff", b"\n", b" \t\n", b"{\r}", encode(event()) + b"\r", encode(event()) + b"\n\n", b'{"a":NaN}',
                     b'{"a":Infinity}', b'{"a":1.3}'):
            self.reject("INVALID_JSON", normalize, data, "jsonl")
        self.reject("DUPLICATE_KEY", normalize, b'{"a":{"b":1,"b":2}}', "jsonl")
        for data in (b"null", b"[]", b"1", b"true"):
            self.reject("INVALID_EVENT", normalize, data, "jsonl")
        self.reject("INVALID_EVENT", normalize, json.dumps(event(label="\ud800")).encode(), "jsonl")
        self.reject("RESOURCE_LIMIT", normalize, b"[" * 17 + b"0" + b"]" * 17, "jsonl")

    def test_csv_header_shape_field_size_null_and_booleans(self):
        data = (FIXTURES / "normal.csv").read_bytes()
        rows = list(csv.reader(StringIO(data.decode(), newline="")))
        h, first = rows[:2]
        self.assertEqual(set(h), set(CSV_KEYS))
        for header in (h[:-1], h[:-1] + [h[0]], h[:-1] + ["unexpected"]):
            self.reject("INVALID_CSV", normalize, csv_bytes([header, first]), "csv")
        for row in (first[:-1], first + ["extra"]):
            self.reject("INVALID_CSV", normalize, csv_bytes([h, row]), "csv")
        self.reject("INVALID_CSV", normalize, csv_bytes([h]) + b'"unclosed\n', "csv")
        for key, bad, code in (("process_id", "-3", "INVALID_CSV"), ("parent_id", "1.0", "INVALID_CSV"),
                               ("synthetic", "TRUE", "INVALID_CSV"), ("synthetic", "false", "INVALID_EVENT"),
                               ("label", "x" * 513, "RESOURCE_LIMIT")):
            row = first.copy()
            row[h.index(key)] = bad
            self.reject(code, normalize, csv_bytes([h, row]), "csv")
        for malformed in (b"\xef\xbb\xbf" + data, csv_bytes([h, first]) + b"\n", csv_bytes([h]).rstrip(b"\n")):
            self.reject("INVALID_CSV", normalize, malformed, "csv")
        self.assertEqual(normalize(csv_bytes([h]), "csv")["events"], [])

    def test_input_line_count_and_output_limits(self):
        for data in (b"a" * (JSON_LIMIT + 1), b" " * (LINE_LIMIT + 1),
                     encode(*(event(f"case-{i}") for i in range(EVENT_LIMIT + 1)))):
            self.reject("RESOURCE_LIMIT", normalize, data, "jsonl")
        limit = normalize(encode(*(event(f"case-{i}") for i in range(EVENT_LIMIT))), "jsonl")
        self.assertEqual(len(limit["events"]), EVENT_LIMIT)
        self.reject("RESOURCE_LIMIT", json_bytes, {"synthetic": "a" * OUTPUT_LIMIT})

    def test_collection_revalidation_and_no_live_io(self):
        with patch("socket.socket", side_effect=AssertionError("network")), \
             patch("subprocess.Popen", side_effect=AssertionError("external collection")):
            result = normalize(encode(event()), "jsonl")
            self.assertEqual(validate_collection(result)[0]["event_id"], "start")
        corrupted = normal()
        corrupted["events"].reverse()
        self.reject("INVALID_COLLECTION", validate_collection, corrupted)
        corrupted = normal()
        corrupted["artifact_references"][0]["status"] = "resolved"
        self.reject("INVALID_COLLECTION", validate_collection, corrupted)

    def test_scenario_inventory(self):
        cases = json.loads((FIXTURES / "scenarios.json").read_text(encoding="utf-8"))["scenarios"]
        self.assertGreaterEqual(len(cases), 30)
        self.assertEqual(len({row["case_id"] for row in cases}), len(cases))
        self.assertEqual({row["category"] for row in cases}, {"normal", "malformed", "ambiguous"})
        self.assertTrue(all(row["synthetic"] is True and row["expected"] and row["provenance"] for row in cases))
