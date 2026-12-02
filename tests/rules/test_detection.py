"""Actual engines, CLI safety contracts, and pre-labeled synthetic golden data."""

from collections import Counter
from hashlib import sha256
from importlib.metadata import version
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from jsonschema import Draft202012Validator, FormatChecker
import yara_x

from defensive_lab.contracts import FILE_LIMIT, LabError, json_bytes
from defensive_lab.detection import service
from defensive_lab.detection.sigma_engine import convert, evaluate
from defensive_lab.detection.worker import deny_external_operations
from defensive_lab.detection.yara_engine import scan
from defensive_lab.integrity import artifact_id

PROJECT = Path(__file__).resolve().parents[2]
SOURCE = PROJECT / "fixtures" / "detection"
RULES = PROJECT / "rules"
SCHEMA = json.loads((PROJECT / "schemas" / "detection-result.schema.json").read_bytes())
BASE = os.environ.get("PART06_BASE_PYTHON")


class Detection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory(prefix="defensive-lab-part04-detection-")
        cls.addClassCleanup(directory.cleanup)
        cls.root = Path(directory.name)
        shutil.copytree(RULES, cls.root / "rules")
        shutil.copytree(SOURCE, cls.root / "fixtures")
        cls.yara = cls.root / "rules" / "yara-x"
        cls.sigma = cls.root / "rules" / "sigma"
        cls.fixtures = cls.root / "fixtures"
        cls.manifest = cls.fixtures / "manifest.json"
        normalized = cls.invoke("events-normalize", "--fixture-root", cls.fixtures, "--file",
                                "events.jsonl", "--format", "jsonl")
        cls.assert_return(normalized)
        cls.events = cls.fixtures / "events.json"
        cls.events.write_bytes(normalized.stdout)
        manifest = cls.invoke("manifest-create", "--fixture-root", cls.fixtures, "--file",
                              "files/single-1.txt", "--manifest-id", "detection-manifest",
                              "--scope-id", "detection-fixture", "--source", "lab-synthetic",
                              "--fixture-label", "classroom")
        cls.assert_return(manifest)
        cls.manifest.write_bytes(manifest.stdout)
        cls.validator = Draft202012Validator(SCHEMA, format_checker=FormatChecker())
        cls.validator.check_schema(SCHEMA)

    @staticmethod
    def invoke(*args, executable=sys.executable, prefix=None):
        launch = ["-m", "defensive_lab"] if prefix is None else ["-c", prefix]
        return subprocess.run([executable, "-B", *launch, *(str(arg) for arg in args)],
                              cwd=PROJECT, env={**os.environ, "PYTHONPATH": str(PROJECT / "src")},
                              capture_output=True, timeout=35, check=False)

    @staticmethod
    def assert_return(proc):
        if proc.returncode or proc.stderr or not proc.stdout:
            raise AssertionError((proc.returncode, proc.stderr))

    def ok(self, proc):
        self.assert_return(proc)
        parsed = json.loads(proc.stdout)
        self.validator.validate(parsed)
        return parsed

    def error(self, proc, code, status=3):
        self.assertEqual(proc.returncode, status, proc.stderr)
        self.assertEqual(proc.stdout, b"")
        self.assertEqual(len(proc.stderr.splitlines()), 1)
        self.assertTrue(proc.stderr.startswith(f"error: {code}: ".encode()), proc.stderr)
        self.assertNotIn(str(self.root).encode(), proc.stderr)

    @classmethod
    def command(cls, name, rule_root, *rules):
        return [name, "--rule-root", rule_root, "--rule-metadata", "metadata.json",
                *(value for rule in rules for value in ("--rule", rule))]

    @classmethod
    def yara_scan(cls, name, *rules, **kwargs):
        return cls.invoke(*cls.command("yara-scan", cls.yara, *rules), "--fixture-root",
                          cls.fixtures, "--file", name, **kwargs)

    @classmethod
    def sigma_eval(cls, *rules, events="events.json", **kwargs):
        return cls.invoke(*cls.command("sigma-evaluate", cls.sigma, *rules),
                          "--fixture-root", cls.fixtures, "--events", events, **kwargs)

    def test_engine_versions_and_validation_cli(self):
        self.assertEqual(version("yara-x"), "1.25.0")
        self.assertEqual(version("pysigma"), "2.2.0")
        for engine, folder, names, expected in (
            ("yara", self.yara, ("single.yar", "small.yar", "pair.yar"), "1.25.0"),
            ("sigma", self.sigma, ("process.yml", "artifact.yml", "branch.yml"), "2.2.0"),
        ):
            args = self.command(engine + "-validate", folder, *names)
            if engine == "yara":
                args.extend(("--fixture-root", self.fixtures, "--file", "files/single-1.txt"))
            result = self.ok(self.invoke(*args))
            self.assertEqual(result["engine_version"], expected)
            self.assertEqual(result["operation"], "validate")
            self.assertEqual(len(result["rules"]), 3)
            self.assertEqual(result["evaluations"], [])
            self.assertEqual(result["findings"], [])

    def test_yara_golden_and_evidence(self):
        counts = Counter()
        cases = json.loads((SOURCE / "golden.json").read_bytes())
        for case in (item for item in cases if item["engine"] == "yara-x"):
            name = "files/" + case["evidence_reference"]
            result = self.ok(self.yara_scan(name, "single.yar", "pair.yar", "small.yar"))
            row = next(item for item in result["evaluations"] if item["rule_id"] == case["rule_id"])
            self.assertEqual(row["match_status"], case["expected_status"], case["case_id"])
            self.assertEqual(row["artifact_id"], artifact_id("detection-fixture", name))
            self.assertEqual(row["artifact_sha256"], sha256((self.fixtures / name).read_bytes()).hexdigest())
            self.assertEqual(len(result["findings"]), sum(item["match_status"] == "match" for item in result["evaluations"]))
            for finding in result["findings"]:
                self.assertEqual(finding["evidence_ids"], [row["artifact_id"]])
                self.assertEqual(finding["source_sha256"],
                                 next(rule["source_sha256"] for rule in result["rules"]
                                      if rule["rule_id"] == finding["rule_id"]))
            counts[case["dataset_role"]] += 1
        self.assertEqual(counts, {"positive": 6, "negative": 6})
        print("YARA-X golden: 6 TP, 6 TN, 0 FP, 0 FN.", flush=True)

    def test_sigma_golden_and_evidence(self):
        cases = json.loads((SOURCE / "golden.json").read_bytes())
        self.assertEqual(len(cases), 30)
        self.assertEqual(len({case["case_id"] for case in cases}), len(cases))
        counts = Counter()
        result = self.ok(self.sigma_eval("process.yml", "artifact.yml", "branch.yml"))
        rows = {(item["rule_id"], item["event_id"]): item for item in result["evaluations"]}
        events = {item["event_id"]: item for item in json.loads(self.events.read_bytes())["events"]}
        for case in (item for item in cases if item["engine"] == "pysigma"):
            row = rows[case["rule_id"], case["evidence_reference"]]
            self.assertEqual(row["match_status"], case["expected_status"], case["case_id"])
            for key in ("event_id", "host_id", "session_id", "timestamp_utc"):
                self.assertEqual(row[key], events[row["event_id"]][key])
            counts[case["dataset_role"]] += 1
        self.assertEqual(counts, {"positive": 6, "negative": 6, "ambiguous": 6})
        self.assertEqual(len(result["findings"]), sum(row["match_status"] == "match" for row in rows.values()))
        for item in result["findings"]:
            reference, = item["evidence_ids"]
            self.assertEqual(rows[item["rule_id"], reference]["match_status"], "match")
        print("Sigma golden: 6 TP, 6 TN, 0 FP, 0 FN, 6 expected indeterminate.", flush=True)

    def test_ordering_and_hashes(self):
        rules = ("single.yar", "pair.yar", "small.yar")
        forward = self.yara_scan("files/single-1.txt", *rules)
        backward = self.yara_scan("files/single-1.txt", *reversed(rules))
        result = self.ok(forward)
        self.assertEqual(forward.stdout, backward.stdout)
        expected_hashes = {sha256((self.yara / rule).read_bytes()).hexdigest() for rule in rules}
        self.assertEqual({rule["source_sha256"] for rule in result["rules"]}, expected_hashes)
        manifest_hash = json.loads(self.manifest.read_bytes())["artifacts"][0]["sha256"]
        self.assertEqual(result["evaluations"][0]["artifact_sha256"], manifest_hash)
        rules = ("process.yml", "artifact.yml", "branch.yml")
        forward = self.sigma_eval(*rules)
        self.assertEqual(forward.stdout, self.sigma_eval(*reversed(rules)).stdout)
        reversed_raw = self.fixtures / "reverse.jsonl"
        reversed_raw.write_bytes(b"\n".join(reversed((SOURCE / "events.jsonl").read_bytes().splitlines())) + b"\n")
        alternate = self.invoke("events-normalize", "--fixture-root", self.fixtures, "--file",
                                "reverse.jsonl", "--format", "jsonl")
        self.assert_return(alternate)
        self.assertEqual(alternate.stdout, self.events.read_bytes())
        (self.fixtures / "alternate.json").write_bytes(alternate.stdout)
        self.assertEqual(forward.stdout, self.sigma_eval(*rules, events="alternate.json").stdout)

    def test_real_yara_compile_failure_and_timeout(self):
        path = self.yara / "invalid.yar"
        original = (self.yara / "single.yar").read_text()
        path.write_text(original.replace("  $marker\n", "  $marker and\n"), encoding="utf-8")
        self.error(self.yara_scan("files/single-1.txt", "invalid.yar"), "RULE_COMPILATION_FAILED")
        registry = {"lab_marker_single": {}}
        source = [{"source": original, "sha256": "0" * 64}]
        with self.assertRaisesRegex(LabError, "deadline") as failure:
            scan(source, (self.fixtures / "files" / "single-1.txt").read_bytes(), registry, 0)
        self.assertEqual(failure.exception.code, "DETECTION_TIMEOUT")
        self.assertEqual(failure.exception.exit_code, 4)

    def test_yara_actual_pattern_limit(self):
        compiler = yara_x.Compiler()
        compiler.add_source((RULES / "yara-x" / "single.yar").read_text())
        scanner = yara_x.Scanner(compiler.build())
        data = b"LAB_TRAINING_AMBER " * 3
        scanner.set_timeout(5)
        scanner.max_matches_per_pattern(1)
        match, = scanner.scan(data).matching_rules
        pattern, = match.patterns
        self.assertEqual(len(pattern.matches), 1)

    def test_yara_prohibited_and_duplicate_rules(self):
        original = (self.yara / "single.yar").read_bytes()
        path = self.yara / "copy.yar"
        path.write_bytes(original)
        self.error(self.yara_scan("files/single-1.txt", "single.yar", "copy.yar"), "DUPLICATE_RULE")
        self.error(self.yara_scan("files/single-1.txt", "single.yar", "SINGLE.YAR"), "DUPLICATE_RULE")
        for data in (b'import "pe"\n' + original, b'include "another.yar"\n' + original,
                     original.replace(b'"LAB_TRAINING_AMBER"', b'/LAB_TRAINING_AMBER/'),
                     original.replace(b'$marker\n}', b'1\n}')):
            path.write_bytes(data)
            self.error(self.yara_scan("files/single-1.txt", "copy.yar"), "UNSUPPORTED_RULE")

    def test_rule_and_file_byte_budgets(self):
        (self.yara / "too-long.yar").write_bytes(b"x" * (65536 + 1))
        self.error(self.yara_scan("files/single-1.txt", "too-long.yar"), "RESOURCE_LIMIT")
        self.error(self.yara_scan("files/single-1.txt", *["single.yar"] * 33), "RESOURCE_LIMIT")
        for index in range(5):
            (self.yara / f"full-{index}.yar").write_bytes(b" " * 65536)
        self.error(self.yara_scan("files/single-1.txt", *(f"full-{index}.yar" for index in range(5))),
                   "RESOURCE_LIMIT")
        path = self.fixtures / "large.txt"
        with path.open("wb") as stream:
            stream.write(b"LAB SYNTHETIC FIXTURE\n")
            stream.truncate(FILE_LIMIT + 1)
        self.error(self.yara_scan("large.txt", "single.yar"), "FILE_TOO_LARGE")
        (self.fixtures / "large.events").write_bytes(b" " * (2 * 1024 * 1024 + 1))
        self.error(self.sigma_eval("process.yml", events="large.events"), "FILE_TOO_LARGE")

    def test_sigma_real_conversion_tree(self):
        key, category, tree, level = convert((self.sigma / "branch.yml").read_text())
        self.assertEqual((key[-3:], category, level), ("003", "process_creation", "informational"))
        self.assertEqual(tree, ("and", (("or", (("eq", ("session_id", "session-training")),
                                                ("eq", ("host_id", "host-training-c")))),
                                       ("not", (("eq", ("parent_id", 99)),)))))
        self.assertIsNone(evaluate(tree, {"session_id": "session-training"}))
        self.assertIsNone(evaluate(tree, {"session_id": "session-training", "parent_id": None}))
        self.assertIs(evaluate(("eq", ("process_id", 1)), {"process_id": True}), False)
        self.assertIs(evaluate(("eq", ("host_id", "class")), {"host_id": "CLASS"}), False)

    def test_sigma_rejected_rules(self):
        text = (self.sigma / "process.yml").read_text()
        invalid = self.sigma / "invalid.yml"
        variants = [
            (text.replace("parent_id: 42", "ParentImage: arbitrary"), "UNSUPPORTED_RULE"),
            (text.replace("parent_id: 42", "parent_id|contains: 42"), "UNSUPPORTED_RULE"),
            (text.replace("parent_id: 42", "parent_id: '42'"), "INVALID_RULE"),
            (text.replace("process_creation", "windows"), "UNSUPPORTED_RULE"),
            (text.replace("condition: sel_start", "condition: 1 of sel_*"), "UNSUPPORTED_RULE"),
            (text.replace("condition: sel_start", "condition: sel_start and"), "RULE_CONVERSION_FAILED"),
            (text.replace("condition: sel_start", "condition: (((((sel_start)))))"), "RESOURCE_LIMIT"),
            (text.replace("parent_id: 42", "parent_id: [[[[[[[[[1]]]]]]]]]"), "RESOURCE_LIMIT"),
            (text.replace("source: lab-synthetic", "source: !!str lab-synthetic"), "INVALID_YAML"),
            (text.replace("source: lab-synthetic", "source: ["), "INVALID_YAML"),
            (text.replace("source: lab-synthetic", "source: &name lab-synthetic"), "INVALID_YAML"),
            (text.replace("source: lab-synthetic", "source: *name"), "INVALID_YAML"),
            (text.replace("source: lab-synthetic", "source: lab-synthetic\n    source: lab-synthetic"), "INVALID_YAML"),
            (text + "\n---\ntitle: another\n", "RESOURCE_LIMIT"),
        ]
        for data, diagnostic in variants:
            with self.subTest(expected=diagnostic):
                invalid.write_text(data, encoding="utf-8")
                self.error(self.sigma_eval("invalid.yml"), diagnostic)
        invalid.write_text(text, encoding="utf-8")
        self.error(self.sigma_eval("process.yml", "invalid.yml"), "DUPLICATE_RULE")

    def test_invalid_collection_and_output_limits(self):
        invalid = self.fixtures / "invalid.json"
        for data in (None, [], {}, {"schema_version": "0.1.0"}):
            invalid.write_bytes(json_bytes(data))
            self.error(self.sigma_eval("process.yml", events=invalid.name), "INVALID_COLLECTION")
        data = json.loads(self.events.read_bytes())
        data["events"][0]["process_id"] = "100"
        invalid.write_bytes(json_bytes(data))
        self.error(self.sigma_eval("process.yml", events=invalid.name), "INVALID_EVENT")
        data = json.loads(self.events.read_bytes())
        event = next(item for item in data["events"] if item["event_type"] == "process_start")
        data["events"] = []
        data["artifact_references"] = []
        for i in range(1250):
            row = dict(event, event_id=f"limit-{i:04}", host_id="h" * 64, session_id="s" * 64,
                       timestamp_utc="2026-01-01T00:00:00.000000Z")
            data["events"].append(row)
        invalid.write_bytes(json_bytes(data))
        self.error(self.sigma_eval("process.yml", "branch.yml", events=invalid.name), "RESOURCE_LIMIT")
        # 2,000 matches exceed the byte cap even though they fit the row cap.
        data["events"] = [dict(row, host_id="host-training-a", parent_id=42)
                          for row in data["events"]]
        data["events"].extend(dict(data["events"][0], event_id=f"limit-{i:04}") for i in range(1250, 2000))
        invalid.write_bytes(json_bytes(data))
        self.error(self.sigma_eval("process.yml", events=invalid.name), "RESOURCE_LIMIT")

    def test_cli_paths_arguments_and_input_integrity(self):
        inputs = [p for tree in (self.fixtures, self.yara, self.sigma) for p in tree.rglob("*")
                  if p.is_file() and (p.name != "large.txt")]
        def snapshot():
            return {p: (sha256(p.read_bytes()).hexdigest(), p.stat().st_size,
                        p.stat().st_mtime_ns, p.stat().st_ino) for p in inputs}
        before = snapshot()
        self.ok(self.yara_scan("files/single-1.txt", "single.yar"))
        self.ok(self.sigma_eval("process.yml"))
        self.error(self.yara_scan("../original.txt", "single.yar"), "UNSAFE_PATH")
        self.error(self.yara_scan("files/single-1.txt", "../single.yar"), "UNSAFE_PATH")
        self.error(self.yara_scan("golden.json", "single.yar"), "INVALID_DETECTION_FIXTURE")
        payload = b"LAB SYNTHETIC FIXTURE\nMZ\x00"
        for name in ("classroom.exe", "binary.txt"):
            (self.fixtures / name).write_bytes(payload)
            self.error(self.yara_scan(name, "single.yar"), "INVALID_DETECTION_FIXTURE")
        wrong = self.fixtures / "unmarked.txt"
        wrong.write_bytes(b"Classroom plain text")
        self.error(self.yara_scan(wrong.name, "single.yar"), "INVALID_DETECTION_FIXTURE")
        self.error(self.invoke("yara-scan", "--unknown", "private-path"), "INVALID_ARGUMENTS", 2)
        self.assertEqual(before, snapshot())
        print(f"Input integrity: {len(before)} file signatures unchanged after successful and rejected CLI calls.",
              flush=True)

    def test_controlled_worker_timeout_and_offline_guard(self):
        prefix = ("from defensive_lab.detection.service import DEADLINES;"
                  "DEADLINES.update({'yara-x': 0, 'pysigma': 0});"
                  "from defensive_lab.cli import main;raise SystemExit(main())")
        self.error(self.yara_scan("files/single-1.txt", "single.yar", prefix=prefix), "DETECTION_TIMEOUT", 4)
        self.error(self.sigma_eval("process.yml", prefix=prefix), "DETECTION_TIMEOUT", 4)
        proc = self.invoke(prefix="import socket, sys; "
                           "from defensive_lab.detection.worker import deny_external_operations; "
                           "sys.addaudithook(deny_external_operations); socket.socket()")
        self.assertEqual((proc.returncode, proc.stdout), (1, b""))
        self.assertIn(b"LabError", proc.stderr)
        for event in ("socket.connect", "subprocess.Popen", "os.system"):
            with self.assertRaises(LabError):
                deny_external_operations(event, ())

    def test_missing_dependency_cli(self):
        self.assertIsNotNone(BASE, "Set PART06_BASE_PYTHON to the dependency-free runtime")
        self.error(self.yara_scan("files/single-1.txt", "single.yar", executable=BASE),
                   "DEPENDENCY_UNAVAILABLE", 4)
        self.error(self.sigma_eval("process.yml", executable=BASE), "DEPENDENCY_UNAVAILABLE", 4)

    def test_contract_rejects_finding_without_evidence(self):
        result = self.ok(self.yara_scan("files/single-1.txt", "single.yar"))
        self.assertEqual(result["findings"][0]["schema_version"], "0.2.0")
        result["findings"][0]["evidence_ids"] = []
        self.assertFalse(self.validator.is_valid(result))
