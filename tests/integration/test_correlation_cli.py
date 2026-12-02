"""End-to-end correlation of real Parts 04–06 outputs plus CLI boundary tests."""

from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from defensive_lab.integrity import artifact_id
from defensive_lab.telemetry import sort_key

PROJECT = Path(__file__).resolve().parents[2]
FIXTURES = PROJECT / "fixtures" / "cases"
SCOPE = {"host_id": "classroom-host", "session_id": "classroom-session"}
ALIAS = "artifact-alias:"
CASE_ID = "integration-classroom-case"
RULE_ID = "018ed985-6f6a-4adc-9fbf-1c3cd48da007"


class CorrelationCLI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory(prefix="defensive-lab-part04-correlation-")
        cls.addClassCleanup(directory.cleanup)
        cls.root = Path(directory.name)
        cls.registry = Registry()
        cls.schemas = {}
        for file in (PROJECT / "schemas").glob("*.schema.json"):
            schema = json.loads(file.read_bytes())
            cls.schemas[file.name] = schema
            if "$id" in schema:
                cls.registry = cls.registry.with_resource(schema["$id"], Resource.from_contents(schema))
        for name in ("finding.schema.json", "correlation-case.schema.json", "correlation-result.schema.json",
                     "attack-mapping.schema.json", "detection-result.schema.json"):
            Draft202012Validator.check_schema(cls.schemas[name])
        cls.records = [cls.root / name for name in cls.generate()]
        shutil.copyfile(FIXTURES / "attack-t1014.json", cls.root / "mapping.json")
        cls.records.append(cls.root / "mapping.json")

    @classmethod
    def write(cls, name, value):
        (cls.root / name).write_text(json.dumps(value) + "\n", encoding="utf-8")

    @classmethod
    def cli(cls, *args, source=None):
        launch = ["-m", "defensive_lab"] if source is None else ["-c", source]
        return subprocess.run([sys.executable, "-B", *launch, *(str(arg) for arg in args)],
                              cwd=PROJECT, env={**os.environ, "PYTHONPATH": str(PROJECT / "src")},
                              capture_output=True, timeout=35, check=False)

    @classmethod
    def successful(cls, *args, **kwargs):
        proc = cls.cli(*args, **kwargs)
        if proc.returncode or proc.stderr:
            raise AssertionError((proc.returncode, proc.stdout, proc.stderr))
        return json.loads(proc.stdout)

    @classmethod
    def manifest(cls, side):
        return cls.successful("manifest-create", "--fixture-root", cls.root / side, "--file", "classroom.txt",
                              "--manifest-id", side, "--scope-id", "part07-classroom",
                              "--source", "lab-synthetic", "--fixture-label", side)

    @classmethod
    def generate(cls):
        for side, content in (("baseline", b"An original classroom worksheet.\n"),
                              ("current", b"LAB SYNTHETIC FIXTURE\nLAB_TRAINING_AMBER classroom worksheet revision.\n")):
            (cls.root / side).mkdir()
            (cls.root / side / "classroom.txt").write_bytes(content)
            cls.write(side + ".json", cls.manifest(side))
        changes = cls.successful("manifest-diff", "--record-root", cls.root, "--baseline", "baseline.json", "--current", "current.json")
        cls.write("diff.json", changes)
        current = json.loads((cls.root / "current.json").read_bytes())
        baseline = json.loads((cls.root / "baseline.json").read_bytes())
        artifact, = current["artifacts"]
        aid = artifact["artifact_id"]
        catalog = {"schema_version": "0.1.0", "catalog_id": "classroom-indicators", "synthetic": True,
                   "indicators": [{"indicator_id": "classroom-worksheet", "type": "sha256", "value": artifact["sha256"],
                                   "confidence": "low", "source": "lab-synthetic",
                                   "provenance": {"kind": "synthetic_fixture", "source": "lab-synthetic"},
                                   "created_at": "2026-01-02T00:00:00Z", "expiry": "2026-01-03T00:00:00Z",
                                   "synthetic": True}]}
        cls.write("catalog.json", catalog)
        ioc = cls.successful("ioc-match", "--record-root", cls.root, "--manifest", "current.json",
                             "--catalog", "catalog.json", "--as-of", "2026-01-02T00:06:00Z")
        cls.write("ioc.json", ioc)

        def event(key, at, kind, file=None):
            return {"schema_version": "0.2.0", "event_id": key, "timestamp_utc": at, **SCOPE,
                    "event_type": kind, "process_id": 23, "parent_id": None, "artifact_id": file,
                    "source": "lab-synthetic", "synthetic": True,
                    "provenance": {"kind": "synthetic_fixture", "fixture_id": "integration-event-source"},
                    "label": None}

        raw_events = [event("class-stop", "2026-01-02T00:07:00Z", "process_stop"),
                      event("class-file", "2026-01-02T00:02:00Z", "file_modified", aid),
                      event("class-start", "2026-01-02T00:01:15Z", "process_start")]
        (cls.root / "events.jsonl").write_text("".join(json.dumps(row) + "\n" for row in raw_events), encoding="utf-8")
        events = cls.successful("events-normalize", "--fixture-root", cls.root, "--file", "events.jsonl",
                                "--format", "jsonl", "--manifest", "current.json")
        cls.write("events.json", events)
        inventory = cls.successful("process-inventory", "--fixture-root", cls.root, "--events", "events.json")
        cls.write("inventory.json", inventory)
        snapshot = {"schema_version": "0.2.0", "snapshot_id": "class-detached-snapshot", **SCOPE,
                    "timestamp_utc": "2026-01-02T00:03:00Z", "source": "lab-synthetic",
                    "provenance": {"kind": "synthetic_fixture", "fixture_id": "integration-snapshot-source"},
                    "synthetic": True, "processes": []}
        cls.write("snapshot.json", snapshot)
        comparison = cls.successful("process-snapshot-compare", "--fixture-root", cls.root,
                                    "--events", "events.json", "--snapshot", "snapshot.json")
        cls.write("comparison.json", comparison)
        shutil.copytree(PROJECT / "rules" / "yara-x", cls.root / "yara")
        yara = cls.successful("yara-scan", "--fixture-root", cls.root / "current", "--file", "classroom.txt",
                              "--rule-root", cls.root / "yara", "--rule", "single.yar", "--rule-metadata", "metadata.json")
        cls.write("yara.json", yara)
        (cls.root / "part07.yml").write_text(f"""title: Classroom worksheet revision
id: {RULE_ID}
status: test
description: An authored worksheet revision.
author: Defensive Lab Educational Project
logsource:
  product: defensive_lab
  category: file_event
detection:
  sel_revision:
    event_type: file_modified
    source: lab-synthetic
  condition: sel_revision
level: informational
""", encoding="utf-8")
        cls.write("sigma-metadata.json", [{"rule_id": RULE_ID, "rule_version": "1.0.0",
                                           "description": "Matches the authored worksheet revision.",
                                           "severity": "info", "confidence": 50, "synthetic": True,
                                           "provenance": "defensive-lab-educational", "positive_cases": ["class-file"],
                                           "negative_cases": ["class-start"],
                                           "limitations": ["Classroom exercise only."]}])
        sigma = cls.successful("sigma-evaluate", "--fixture-root", cls.root, "--events", "events.json",
                               "--rule-root", cls.root, "--rule", "part07.yml", "--rule-metadata", "sigma-metadata.json")
        cls.write("sigma.json", sigma)
        alias = {"detection_artifact_id": artifact_id("detection-fixture", "classroom.txt"),
                 "manifest_artifact_id": aid, "manifest_id": "current", **SCOPE}
        case = {"schema_version": "0.1.0", "case_id": CASE_ID, "synthetic": True,
                "scope": [SCOPE], "provenance": {"kind": "synthetic_fixture", "fixture_id": CASE_ID},
                "limitations": ["Classroom worksheet and inspection case."], "sources": {
                    "manifests": {"baseline": baseline, "current": current, "diff": changes, "observation":
                                  {**SCOPE, "baseline_utc": "2026-01-02T00:00:00Z", "current_utc": "2026-01-02T00:06:00Z"}},
                    "events": events, "inventory": inventory, "snapshot": {"observation": snapshot, "comparison": comparison},
                    "ioc": {"catalog": catalog, "result": ioc}, "detections": [
                        {"case_id": CASE_ID, "result": yara, "artifact_alias": alias},
                        {"case_id": CASE_ID, "result": sigma, "artifact_alias": None}]}}
        cls.write("case.json", case)
        return ["case.json", "baseline.json", "current.json", "diff.json", "catalog.json", "ioc.json",
                "events.json", "events.jsonl", "inventory.json", "snapshot.json", "comparison.json", "yara.json",
                "sigma.json", "part07.yml", "sigma-metadata.json", "baseline/classroom.txt", "current/classroom.txt",
                "yara/single.yar", "yara/metadata.json"]

    def correlate(self, path="case.json", *options, **kwargs):
        return self.cli("correlate", "--fixture-root", self.root, "--case", path, *options, **kwargs)

    def mapped(self, result="result.json", technique="T1014", **kwargs):
        return self.cli("attack-map", "--fixture-root", self.root, "--case", "case.json", "--result", result,
                        "--mapping", "mapping.json", "--technique", technique, **kwargs)

    def proof(self, proc, schema):
        self.assertEqual((proc.returncode, proc.stderr), (0, b""))
        result = json.loads(proc.stdout)
        self.validator(schema).validate(result)
        return result

    def validator(self, schema):
        return Draft202012Validator(self.schemas[schema], registry=self.registry, format_checker=FormatChecker())

    def rejected(self, proc, code, status=3):
        self.assertEqual(proc.returncode, status, proc.stderr)
        self.assertEqual(proc.stdout, b"")
        self.assertTrue(proc.stderr.startswith(f"error: {code}: ".encode()), proc.stderr)
        self.assertEqual(len(proc.stderr.splitlines()), 1)
        self.assertNotIn(str(self.root).encode(), proc.stderr)

    def test_actual_parts_04_05_06_and_07_integration(self):
        case = json.loads((self.root / "case.json").read_bytes())
        self.validator("correlation-case.schema.json").validate(case)
        proc = self.correlate()
        result = self.proof(proc, "correlation-result.schema.json")
        self.assertEqual(proc.stdout, self.correlate().stdout)
        self.assertEqual({row["rule_id"]: row["match_status"] for row in result["evaluations"]},
                         dict.fromkeys(("manifest-event", "snapshot-event", "artifact-event", "combined-observation"), "match"))
        records = {row["evidence_id"]: row for row in result["evidence"]}
        observed = next(row for row in result["findings"] if row["rule_id"] == "artifact-event")
        self.assertEqual(sum(ref.startswith("finding:") for ref in observed["evidence_ids"]), 2)
        self.assertTrue(any(ref.startswith("ioc:") for ref in observed["evidence_ids"]))
        self.assertTrue(any(ref.startswith(ALIAS) for ref in records))
        for source in ("sigma.json", "yara.json"):
            original = json.loads((self.root / source).read_bytes())
            self.validator("detection-result.schema.json").validate(original)
            finding, = original["findings"]
            self.assertIn("finding:" + finding["finding_id"], observed["evidence_ids"])
            self.assertEqual(finding["schema_version"], "0.2.0")
        self.write("result.json", result)
        mapping_proc = self.mapped()
        mapped = self.proof(mapping_proc, "attack-mapping.schema.json")
        self.assertEqual(mapping_proc.stdout, self.mapped().stdout)
        self.assertEqual(len(mapped["mappings"]), 1)
        target = next(row for row in result["findings"] if row["rule_id"] == "combined-observation")
        self.assertEqual(mapped["mappings"][0]["related_finding_id"], target["finding_id"])
        self.assertEqual(mapped["mappings"][0]["evidence_ids"], target["evidence_ids"])
        malformed = deepcopy(target)
        malformed["evidence_ids"] = []
        self.assertFalse(self.validator("finding.schema.json").is_valid(malformed))
        evidence = os.environ.get("PART07_EVIDENCE_DIR")
        if evidence:
            path = Path(evidence)
            for name, data in (("actual-case.json", (self.root / "case.json").read_bytes()),
                               ("C01-C02-C03-correlation.json", proc.stdout), ("C02-attack-mapping.json", mapping_proc.stdout)):
                (path / name).write_bytes(data)

    def test_validated_detection_ids_scope_and_hash(self):
        original = json.loads((self.root / "case.json").read_bytes())
        for variant in ("sha", "case", "finding", "scope", "alias", "wrong-type"):
            data = deepcopy(original)
            yara, sigma = data["sources"]["detections"]
            if variant == "sha":
                yara["result"]["evaluations"][0]["artifact_sha256"] = "0" * 64
            if variant == "case":
                sigma["case_id"] = "other-class"
            if variant == "finding":
                sigma["result"]["findings"][0]["evidence_ids"] = ["unresolved-event"]
            if variant == "scope":
                sigma["result"]["evaluations"][0]["session_id"] = "other-session"
            if variant == "alias":
                yara["artifact_alias"]["manifest_artifact_id"] = "artifact-" + "0" * 64
            if variant == "wrong-type":
                sigma["result"]["evaluations"][0]["confidence"] = True
            self.write("mutated.json", data)
            expected = {"finding": "CONFLICTING_EVIDENCE", "wrong-type": "INVALID_CASE"}.get(
                variant, "INVALID_EVIDENCE_REFERENCE")
            self.rejected(self.correlate("mutated.json"), expected)

    def test_input_signatures_and_cli_errors(self):
        def snapshot():
            return {path: (sha256(path.read_bytes()).hexdigest(), path.stat().st_size,
                           path.stat().st_mtime_ns, path.stat().st_ino) for path in self.records}
        before = snapshot()
        result = self.proof(self.correlate(), "correlation-result.schema.json")
        self.write("integrity-result.json", result)
        self.proof(self.mapped("integrity-result.json"), "attack-mapping.schema.json")
        self.rejected(self.mapped("integrity-result.json", technique="T9999"), "UNKNOWN_TECHNIQUE")
        self.rejected(self.correlate("../outside.json"), "UNSAFE_PATH")
        self.rejected(self.correlate(str(self.root / "case.json")), "UNSAFE_PATH")
        self.rejected(self.correlate("case.json", "--unrecognized", "private"), "INVALID_ARGUMENTS", 2)
        self.rejected(self.correlate("case.json", "--correlation-rule", "nonexistent"), "UNSUPPORTED_CORRELATION_RULE")
        self.rejected(self.cli("correlate", "--fixture-root", PROJECT, "--case", "case.json"), "INVALID_FIXTURE_ROOT")
        for name, payload, code in (
            ("duplicate.json", b'{"schema_version":"0.1.0","schema_version":"0.2.0"}', "DUPLICATE_KEY"),
            ("invalid.json", b'\xff', "INVALID_JSON"),
            ("oversized.json", b' ' * (4 * 1024 * 1024 + 1), "FILE_TOO_LARGE"),
        ):
            (self.root / name).write_bytes(payload)
            self.rejected(self.correlate(name), code)
        data = json.loads((self.root / "case.json").read_bytes())
        data["schema_version"] = "0.0.0"
        self.write("wrong-version.json", data)
        self.rejected(self.correlate("wrong-version.json"), "INVALID_CASE")
        self.assertEqual(before, snapshot())
        print(f"Part 07 integrity: {len(before)} source file signatures unchanged.", flush=True)

    def test_actual_cli_normal_and_missing_data(self):
        for name in ("steady-card", "unavailable-checkpoint"):
            shutil.copyfile(FIXTURES / "development" / (name + ".json"), self.root / (name + ".json"))
            proc = self.correlate(name + ".json")
            result = self.proof(proc, "correlation-result.schema.json")
            self.assertFalse(result["findings"])
            states = {row["match_status"] for row in result["evaluations"]}
            self.assertEqual(states, {"no_match"} if name == "steady-card" else {"no_match", "indeterminate"})
            evidence = os.environ.get("PART07_EVIDENCE_DIR")
            if evidence:
                (Path(evidence) / ("C03-" + name + ".json")).write_bytes(proc.stdout)

    def test_actual_cli_count_and_output_budgets(self):
        value = json.loads((self.root / "case.json").read_bytes())
        collection = value["sources"]["events"]
        event = next(row for row in collection["events"] if row["event_type"] == "file_modified")
        collection["events"].extend(dict(event, event_id=f"count-{n}") for n in range(2000))
        self.write("count.json", value)
        self.rejected(self.correlate("count.json"), "RESOURCE_LIMIT")

        value = json.loads((self.root / "case.json").read_bytes())
        collection = value["sources"]["events"]
        stored_ref, = collection["artifact_references"]
        collection["events"].extend(dict(event, event_id=f"count-{n}") for n in range(840))
        collection["events"].sort(key=sort_key)
        collection["artifact_references"].extend(dict(stored_ref, event_id=f"count-{n}") for n in range(840))
        capacity = self.root / "capacity"
        capacity.mkdir()
        args = []
        metadata = []
        for n in range(32):
            rule = f"lab_capacity_{n}"
            name = rule + ".yar"
            (capacity / name).write_text(
                f'rule {rule} {{ strings: $marker = "LAB_TRAINING_AMBER" condition: $marker }}\n',
                encoding="utf-8")
            args.extend(("--rule", name))
            metadata.append({"rule_id": rule, "rule_version": "1.0.0", "confidence": 40,
                             "severity": "info", "description": "Classroom output limit exercise.",
                             "limitations": ["Synthetic classroom evidence."], "synthetic": True,
                             "provenance": "defensive-lab-educational", "positive_cases": ["limit-positive"],
                             "negative_cases": ["limit-negative"]})
        self.write("capacity/metadata.json", metadata)
        yara = self.successful("yara-scan", "--fixture-root", self.root / "current", "--file", "classroom.txt",
                               "--rule-root", capacity, "--rule-metadata", "metadata.json", *args)
        self.assertEqual(len(yara["findings"]), 32)
        value["sources"]["detections"][0]["result"] = yara
        self.write("output-limit.json", value)
        # The result fits finding-count and evidence-count caps but exceeds the 2 MiB JSON cap.
        self.rejected(self.correlate("output-limit.json", "--correlation-rule", "artifact-event"), "RESOURCE_LIMIT")

    def test_actual_cli_evidence_registry_limit(self):
        value = json.loads((self.root / "case.json").read_bytes())
        collection = value["sources"]["events"]
        event = next(row for row in collection["events"] if row["event_type"] == "file_modified")
        stored_ref, = collection["artifact_references"]
        for index in range(1400):
            key = f"registry-{index:04}"
            collection["events"].append(dict(event, event_id=key))
            collection["artifact_references"].append(dict(stored_ref, event_id=key))
        collection["events"].sort(key=sort_key)
        self.write("registry-events.json", collection)
        sigma = self.successful("sigma-evaluate", "--fixture-root", self.root, "--events", "registry-events.json",
                                "--rule-root", self.root, "--rule", "part07.yml", "--rule-metadata", "sigma-metadata.json")
        self.assertEqual(len(sigma["evaluations"]), 1401)
        self.assertEqual(len(sigma["findings"]), 1401)
        template = value["sources"]["detections"][1]
        value["sources"]["detections"] = [dict(template, result=sigma)]
        self.write("registry-case.json", value)
        self.rejected(self.correlate("registry-case.json"), "RESOURCE_LIMIT")

    def test_case_schema_across_both_dataset_partitions(self):
        split = json.loads((FIXTURES / "split.json").read_bytes())
        schema = self.validator("correlation-case.schema.json")
        for row in split["cases"]:
            with self.subTest(case=row["case_id"]):
                schema.validate(json.loads((FIXTURES / row["case_path"]).read_bytes()))

    def test_cli_offline_and_controlled_timeout(self):
        guard = ("import sys; "
                 "sys.addaudithook(lambda event,args: (_ for _ in ()).throw(RuntimeError('network')) "
                 "if event.startswith('socket.') else None); "
                 "from defensive_lab.cli import main; raise SystemExit(main())")
        self.proof(self.correlate(source=guard), "correlation-result.schema.json")
        prefix = ("import defensive_lab.correlation as c; real=c.correlate; "
                  "c.correlate=lambda *a:real(*a,seconds=0); "
                  "from defensive_lab.cli import main; raise SystemExit(main())")
        self.rejected(self.correlate(source=prefix), "CORRELATION_TIMEOUT", 4)
