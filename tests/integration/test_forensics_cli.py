"""Actual validated forensic packages with Parts 02–08 evidence and CLI security checks."""

from copy import deepcopy
from hashlib import sha256
from html import escape
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from defensive_lab.contracts import LabError
from defensive_lab.report_store import OUTPUT
from defensive_lab.reporting import case_report, report_verify, write_output

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "education" / "forensics"))
from stage_case import stage


class Elements(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.loads = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.loads.extend(value for key, value in attrs if key in {"src", "href", "srcset", "action"})


class ForensicCLI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directories = {}
        for name in ("complete", "normal", "incomplete", "markup"):
            temp = tempfile.TemporaryDirectory(prefix="defensive-lab-part04-forensic-")
            cls.addClassCleanup(temp.cleanup)
            fixture = Path(temp.name)
            stage(fixture, name)
            cls.directories[name] = fixture
        OUTPUT.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def cli(*args):
        return subprocess.run([sys.executable, "-B", "-m", "defensive_lab", *map(str, args)],
                              cwd=PROJECT, env={**os.environ, "PYTHONPATH": str(PROJECT / "src")},
                              capture_output=True, timeout=35, check=False)

    def ok(self, proc):
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(proc.stderr)
        return json.loads(proc.stdout)

    def denied(self, proc, code, status=3):
        self.assertEqual(proc.returncode, status, proc.stderr)
        self.assertFalse(proc.stdout)
        self.assertEqual(len(proc.stderr.splitlines()), 1)
        self.assertIn(f"error: {code}:".encode(), proc.stderr)
        self.assertNotIn(str(self.directories["complete"]).encode(), proc.stderr)

    def package(self, root, slug=None, *, file="case.json", destination=OUTPUT):
        slug = slug or "forensic-test-" + uuid4().hex[:14]
        return slug, self.cli("case-report", "--fixture-root", root, "--case", file,
                              "--output-root", destination, "--package", slug)

    def verify(self, slug):
        return self.cli("report-verify", "--output-root", OUTPUT, "--package", slug)

    @staticmethod
    def fingerprints(root):
        result = {}
        for path in root.rglob("*"):
            if path.is_file():
                stat = path.stat()
                result[path.relative_to(root).as_posix()] = (
                    sha256(path.read_bytes()).hexdigest(), stat.st_size, stat.st_mtime_ns, stat.st_ino)
        return result

    def test_complete_case_twice_and_input_signatures(self):
        root = self.directories["complete"]
        before = self.fingerprints(root)
        for command in ("case-validate", "evidence-verify", "timeline-build"):
            output = self.ok(self.cli(command, "--fixture-root", root, "--case", "case.json"))
            self.assertEqual(output["case_id"], "integration-classroom-case")
        first, proc = self.package(root)
        one = self.ok(proc)
        second, proc = self.package(root)
        self.ok(proc)
        for slug in (first, second):
            self.assertEqual(self.ok(self.verify(slug))["status"], "verified")
        a, b = (json.loads((OUTPUT / slug / "report.json").read_bytes()) for slug in (first, second))
        self.assertEqual(a["canonical"], b["canonical"])
        self.assertNotEqual(a["execution"]["generated_at"], b["execution"]["generated_at"])
        self.assertEqual(before, self.fingerprints(root))
        self.assertEqual(one["metrics"]["verified_evidence"], 18)
        self.assertEqual(one["metrics"]["findings"], 6)
        self.assertEqual({row["finding"]["schema_version"] for row in a["canonical"]["findings"]}, {"0.2.0", "0.3.0"})
        self.assertEqual(len(a["canonical"]["attack"]), 1)
        self.assertEqual({row["kind"] for row in a["canonical"]["case"]["evidence"]},
                         {"artifact", "native-metadata", "pe-metadata", "manifest", "manifest-diff", "ioc",
                          "events", "inventory", "snapshot", "detection", "correlation-input", "correlation",
                          "attack", "re-analysis"})
        self.assertEqual(len(a["canonical"]["inferences"]), len(a["canonical"]["observations"]))
        html = (OUTPUT / first / "report.html").read_text(encoding="utf-8")
        parser = Elements()
        parser.feed(html)
        self.assertFalse(parser.loads)
        self.assertNotIn("script", parser.tags)
        for row in (*a["canonical"]["case"]["evidence"], *a["canonical"]["findings"]):
            identifier = row.get("evidence_id") or row["finding"]["finding_id"]
            self.assertIn(escape(identifier), html)
        print(f"Part 09 end-to-end: {len(before)} unchanged inputs, 6 findings, canonical model repeated.", flush=True)

    def test_normal_incomplete_and_markup(self):
        for variant in ("normal", "incomplete", "markup"):
            slug, proc = self.package(self.directories[variant])
            data = self.ok(proc)
            self.assertEqual(data["case_status"], "incomplete" if variant == "incomplete" else "complete")
            self.assertEqual(data["metrics"]["findings"], 0)
            self.assertEqual(self.ok(self.verify(slug))["status"], "verified")
            if variant == "incomplete":
                self.assertEqual(data["metrics"]["missing_sources"], 1)
                self.assertGreater(data["metrics"]["untimed_observations"], 0)
                self.assertEqual(data["metrics"]["ambiguous_observations"], 1)
            if variant == "markup":
                raw = (OUTPUT / slug / "report.html").read_text()
                self.assertIn("&lt;img src=x onerror=alert(1)&gt;", raw)
                parser = Elements()
                parser.feed(raw)
                self.assertNotIn("img", parser.tags)

    def test_invalid_case_inputs_do_not_publish(self):
        root = self.directories["normal"]
        original = json.loads((root / "case.json").read_bytes())
        tests = [
            ("hash", lambda data: data["evidence"][0].update(sha256="0" * 64), "EVIDENCE_HASH_MISMATCH"),
            ("missing", lambda data: data["evidence"][0].update(relative_path="does-not-exist.txt"), "FILE_NOT_FOUND"),
            ("duplicate", lambda data: data["evidence"].append(data["evidence"][0].copy()), "FORENSIC_REFERENCE_INVALID"),
            ("time", lambda data: data.update(timestamp_utc="2026-04-99T00:00:00Z"), "INVALID_TIME"),
            ("version", lambda data: data.update(schema_version="9.0.0"), "INVALID_FORENSIC_CASE"),
            ("raw-path", lambda data: data["evidence"][0].update(relative_path="../outside.txt"), "UNSAFE_PATH"),
        ]
        for name, mutate, code in tests:
            with self.subTest(name=name):
                data = deepcopy(original)
                mutate(data)
                (root / "negative.json").write_text(json.dumps(data), encoding="utf-8")
                slug, result = self.package(root, file="negative.json")
                self.denied(result, code)
                self.assertFalse((OUTPUT / slug).exists())

    def test_unresolved_scope_and_re_analysis_refs(self):
        root = self.directories["complete"]
        initial = json.loads((root / "case.json").read_bytes())
        for mode in ("foreign-case", "missing-parent", "binary-re"):
            data = deepcopy(initial)
            if mode == "foreign-case":
                data["case_id"] = "foreign-classroom-case"
            elif mode == "missing-parent":
                next(row for row in data["evidence"] if row["kind"] == "events")["source_evidence_ids"] = ["artifact:not-found"]
            else:
                entry = next(row for row in data["evidence"] if row["kind"] == "re-analysis")
                entry["source_evidence_ids"] = [next(row["evidence_id"] for row in data["evidence"]
                                                     if row["relative_path"] == "current/classroom.txt")]
            (root / "invalid-links.json").write_text(json.dumps(data), encoding="utf-8")
            slug, proc = self.package(root, file="invalid-links.json")
            self.denied(proc, "FORENSIC_REFERENCE_INVALID")
            self.assertFalse((OUTPUT / slug).exists())

    def test_output_path_no_overwrite_and_tamper(self):
        root = self.directories["normal"]
        _, rejected = self.package(root, destination=root)
        self.denied(rejected, "UNSAFE_REPORT_PATH")
        _, rejected = self.package(root, slug="../outside")
        self.denied(rejected, "UNSAFE_REPORT_PATH")
        slug, proc = self.package(root)
        self.ok(proc)
        HTML = OUTPUT / slug / "report.html"
        before = HTML.read_bytes()
        self.denied(self.package(root, slug=slug)[1], "REPORT_ALREADY_EXISTS")
        self.assertEqual(HTML.read_bytes(), before)
        HTML.write_bytes(before + b"\n")
        self.denied(self.verify(slug), "REPORT_HASH_MISMATCH")
        HTML.unlink()
        self.denied(self.verify(slug), "INVALID_REPORT_PACKAGE")

    def test_partial_write_has_no_completion_manifest(self):
        root = self.directories["normal"]
        slug = "forensic-interrupt-" + uuid4().hex[:14]

        def interrupt(directory, name, data):
            if name == "timeline.json":
                raise LabError("IO_ERROR", 4)
            write_output(directory, name, data)

        with patch("defensive_lab.reporting.write_output", side_effect=interrupt):
            with self.assertRaises(LabError) as failure:
                case_report(str(root), "case.json", str(OUTPUT), slug)
        self.assertEqual(failure.exception.exit_code, 4)
        self.assertTrue((OUTPUT / slug / "case-manifest.json").is_file())
        self.assertFalse((OUTPUT / slug / "report-manifest.json").exists())
        self.denied(self.verify(slug), "INVALID_REPORT_PACKAGE")

    def test_memory_cli_and_no_input_mutation(self):
        with tempfile.TemporaryDirectory(prefix="defensive-lab-part04-forensic-") as folder:
            root = Path(folder)
            shutil.copyfile(PROJECT / "fixtures/forensics/memory/observations.json", root / "memory.json")
            before = self.fingerprints(root)
            result = self.ok(self.cli("memory-education", "--fixture-root", root, "--file", "memory.json"))
            self.assertEqual(len(result["results"]), 6)
            self.assertEqual(result["memory_status"]["actual_execution"], "not_run")
            self.assertEqual(before, self.fingerprints(root))
            self.denied(self.cli("memory-education", "--fixture-root", root, "--file", "sample.raw"),
                        "INVALID_MEMORY_TABLE")
