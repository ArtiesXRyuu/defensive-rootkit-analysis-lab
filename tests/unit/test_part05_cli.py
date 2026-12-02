"""Actual Part 05 CLI tests over confined, generated fixture copies."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from defensive_lab.contracts import JSON_LIMIT, OUTPUT_LIMIT, json_bytes
from defensive_lab.fixture_io import ROOT_PREFIX
from defensive_lab.integrity import create_manifest
from test_events import FIXTURES, NORMAL_ORDER, encode, event
from test_integrity import signature

WORKSPACE = Path(__file__).resolve().parents[2]


class TelemetryCliTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix=ROOT_PREFIX)
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve(strict=True)

    def run_cli(self, *args):
        env = {**os.environ, "PYTHONPATH": str(WORKSPACE / "src")}
        return subprocess.run([sys.executable, "-B", "-m", "defensive_lab", *map(str, args)], shell=False,
                              cwd=WORKSPACE, capture_output=True, timeout=30, env=env, check=False)

    def ok(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertLessEqual(len(result.stdout), OUTPUT_LIMIT)
        return json.loads(result.stdout.decode("utf-8", errors="strict"))

    def rejected(self, result, code, name):
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertTrue(result.stderr.startswith(f"error: {name}:".encode()), result.stderr)
        self.assertNotIn(str(self.root).casefold(), result.stderr.decode("utf-8").casefold())

    def save(self, name, data):
        path = self.root / name
        with path.open("xb") as stream:
            stream.write(data)
        return path

    def normalize(self, name, format_="jsonl", *extra):
        return self.run_cli("events-normalize", "--fixture-root", self.root, "--file", name,
                            "--format", format_, *extra)

    def test_actual_jsonl_csv_snapshot_and_read_only_fingerprints(self):
        files = [self.save(name, (FIXTURES / name).read_bytes())
                 for name in ("normal.jsonl", "normal.csv", "snapshot-agreement.json", "snapshot-difference.json")]
        before = {path.name: signature(path) for path in files}
        self.save("artifact.txt", b"abc")
        manifest = create_manifest(str(self.root), ["artifact.txt"], manifest_id="telemetry-manifest",
                                   scope_id="telemetry", source="project", fixture_label="benign")
        manifest_path = self.save("manifest.json", json_bytes(manifest, JSON_LIMIT))
        before[manifest_path.name] = signature(manifest_path)
        a = self.normalize("normal.jsonl", "jsonl", "--manifest", "manifest.json")
        b = self.normalize("normal.csv", "csv", "--manifest", "manifest.json")
        collection = self.ok(a)
        self.assertEqual(collection, self.ok(b))
        self.assertEqual(a.stdout, b.stdout)
        self.assertEqual([row["event_id"] for row in collection["events"]], NORMAL_ORDER)
        self.assertEqual(collection["artifact_manifest_id"], "telemetry-manifest")
        self.assertEqual(collection["artifact_references"][0]["status"], "unresolved")
        normalized = self.save("normalized.json", a.stdout)
        before[normalized.name] = signature(normalized)
        result = self.ok(self.run_cli("process-inventory", "--fixture-root", self.root, "--events", "normalized.json"))
        self.assertEqual(len(result["processes"]), 6)
        for name, expected in (("snapshot-agreement.json", (3, 0, 0, 0)), ("snapshot-difference.json", (0, 1, 1, 2))):
            result = self.ok(self.run_cli("process-snapshot-compare", "--fixture-root", self.root,
                                          "--events", "normalized.json", "--snapshot", name))
            self.assertEqual(result["summary"], dict(zip(("both", "event_only", "snapshot_only", "uncertain"),
                                                          expected)))
        self.assertEqual({name: signature(self.root / name) for name in before}, before)

    def test_artifact_resolution_preserves_id_and_ignores_iocs(self):
        self.save("artifact.txt", b"abc")
        manifest = create_manifest(str(self.root), ["artifact.txt"], manifest_id="files",
                                   scope_id="exercise", source="project", fixture_label="synthetic")
        artifact = manifest["artifacts"][0]["artifact_id"]
        self.save("manifest.json", json_bytes(manifest, JSON_LIMIT))
        self.save("events.jsonl", encode(
            event("f", event_type="file_created", artifact_id=artifact),
            event("g", event_type="file_deleted", process_id=None)))
        result = self.ok(self.normalize("events.jsonl", "jsonl", "--manifest", "manifest.json"))
        self.assertEqual(result["artifact_references"], [
            {"event_id": "f", "artifact_id": artifact, "status": "resolved"},
            {"event_id": "g", "artifact_id": None, "status": "missing_reference"}])
        self.assertEqual(result["events"][0]["artifact_id"], artifact)

    def test_usage_root_access_rejections_and_help(self):
        help_ = self.run_cli("--help")
        self.assertEqual(help_.returncode, 0)
        for command in ("events-normalize", "process-inventory", "process-snapshot-compare"):
            self.assertIn(command.encode(), help_.stdout)
        self.rejected(self.run_cli("events-normalize", "--fixture-root", self.root.parent,
                                   "--file", "private.jsonl", "--format", "jsonl"), 3, "INVALID_FIXTURE_ROOT")
        self.rejected(self.normalize("../events.jsonl"), 3, "UNSAFE_PATH")
        self.rejected(self.normalize(str(self.root / "absolute.jsonl")), 3, "UNSAFE_PATH")
        self.rejected(self.normalize("events.jsonl:stream"), 3, "UNSAFE_PATH")
        self.rejected(self.normalize("events.jsonl", "evtx"), 2, "INVALID_ARGUMENTS")
        self.rejected(self.normalize("events.jsonl", "jsonl", "--file", "other.jsonl"), 2, "INVALID_ARGUMENTS")
        self.rejected(self.run_cli("process-snapshot-compare", "--fixture-root", self.root), 2, "INVALID_ARGUMENTS")

    def test_failed_inputs_remain_unchanged_and_private_path_is_omitted(self):
        bad = self.save("invalid.jsonl", b'{"broken":' + str(self.root).encode())
        large = self.save("oversized.jsonl", b" " * (JSON_LIMIT + 1))
        rows = self.save("duplicate.jsonl", encode(event(), event()))
        before = [signature(path) for path in (bad, large, rows)]
        self.rejected(self.normalize(bad.name), 3, "INVALID_JSON")
        self.rejected(self.normalize(large.name), 3, "FILE_TOO_LARGE")
        self.rejected(self.normalize(rows.name), 3, "DUPLICATE_EVENT")
        self.assertEqual([signature(path) for path in (bad, large, rows)], before)

    def test_json_contract_syntax(self):
        for name in ("event", "event-collection", "process-inventory", "process-snapshot", "snapshot-comparison"):
            schema = json.loads((WORKSPACE / "schemas" / f"{name}.schema.json").read_text(encoding="utf-8"))
            self.assertTrue(schema["$schema"].endswith("/draft/2020-12/schema"))
            self.assertEqual(schema["properties"]["schema_version"], {"const": "0.2.0"})
            self.assertFalse(schema["additionalProperties"])
            self.assertEqual(set(schema["properties"]), set(schema["required"]))
