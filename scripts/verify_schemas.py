"""Validate every schema and concrete active-contract examples entirely locally."""

import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/part10"

CONSUMERS = {
    "file-metadata": "native metadata bridge", "pe-metadata": "native PE metadata bridge",
    "manifest": "integrity and forensic adapters", "manifest-diff": "integrity and forensic adapters",
    "ioc": "IOC catalog loader", "ioc-match": "IOC and forensic adapters", "event": "event normalizer",
    "event-collection": "event normalizer and detection worker", "process-inventory": "process inventory",
    "process-snapshot": "independent snapshot reader", "snapshot-comparison": "snapshot comparator",
    "detection-result": "detection worker and forensic adapters", "finding": "forensic finding adapter",
    "correlation-case": "correlation and forensic adapters", "correlation-result": "correlation command",
    "attack-mapping": "educational mapping and reports", "re-analysis": "RE publication and forensic adapters",
    "case": "forensic input", "forensic-case-manifest": "forensic manifest",
    "evidence-record": "forensic evidence registry", "timeline": "UTC timeline",
    "operation-history": "forensic operation history", "report": "forensic report model",
    "report-manifest": "forensic package verifier", "memory-observation": "synthetic memory reader",
    "memory-education-result": "synthetic memory comparison",
}


def load(path):
    return json.loads(path.read_bytes())


def call(*args):
    process = subprocess.run([sys.executable, "-B", "-m", "defensive_lab", *map(str, args)],
                             cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
                             capture_output=True, check=True, timeout=30)
    return json.loads(process.stdout)


def examples(core):
    memory = ROOT / "fixtures/forensics/memory/observations.json"
    examples = {"case": (load(ROOT / "fixtures/forensics/normal/case.json"), "authored normal case"),
                "memory-observation": (load(memory), "authored observation tables")}
    with tempfile.TemporaryDirectory(prefix="defensive-lab-part04-schema-") as folder:
        local = Path(folder)
        shutil.copyfile(memory, local / "memory.json")
        examples["memory-education-result"] = (call("memory-education", "--fixture-root", local,
                                                  "--file", "memory.json"), "memory-education stdout")
        (local / "note.txt").write_bytes(b"Authorized classroom note\n")
        examples["file-metadata"] = (call("native-metadata", "--fixture-root", local, "--file", "note.txt"),
                                     "native-metadata stdout")
        sys.path.insert(0, str(ROOT / "tests/fixtures/pe"))
        from synthetic import materialize
        materialize(local, ["synthetic64.bin"])
        examples["pe-metadata"] = (call("native-pe-metadata", "--fixture-root", local, "--file", "synthetic64.bin"),
                                   "native-pe-metadata stdout")
    if core:
        return examples
    lab = ROOT / "build/part07"
    case = load(lab / "actual-case.json")
    sources = case["sources"]
    correlation = load(lab / "C01-C02-C03-correlation.json")
    reports = ROOT / "build/part09/cases/accepted-a"
    report = load(reports / "report.json")
    records = {
        "manifest": sources["manifests"]["current"], "manifest-diff": sources["manifests"]["diff"],
        "ioc": sources["ioc"]["catalog"], "ioc-match": sources["ioc"]["result"],
        "event": sources["events"]["events"][0], "event-collection": sources["events"],
        "process-inventory": sources["inventory"], "process-snapshot": sources["snapshot"]["observation"],
        "snapshot-comparison": sources["snapshot"]["comparison"], "detection-result": sources["detections"][0]["result"],
        "finding": correlation["findings"][0], "correlation-case": case, "correlation-result": correlation,
        "attack-mapping": load(lab / "C02-attack-mapping.json"),
        "re-analysis": load(ROOT / "evidence/re/worksheet-release.json"),
        "forensic-case-manifest": load(reports / "case-manifest.json"),
        "evidence-record": report["canonical"]["case"]["evidence"][0],
        "timeline": load(reports / "timeline.json"), "operation-history": report["execution"]["operation_history"],
        "report": report, "report-manifest": load(reports / "report-manifest.json"),
        "finding-0.2": sources["detections"][0]["result"]["findings"][0],
    }
    examples.update((key, (value, "verified Part 07, 08 or 09 source output"))
                    for key, value in records.items())
    return examples


def main(core):
    schemas = {path.name.removesuffix(".schema.json"): load(path)
               for path in sorted((ROOT / "schemas").glob("*.schema.json"))}
    registry = Registry().with_resources((value["$id"], Resource.from_contents(value))
                                         for value in schemas.values()).crawl()
    formats = FormatChecker()

    @formats.checks("date-time", raises=ValueError)
    def strict_time(value):
        if not isinstance(value, str):
            return True
        if not re.fullmatch(r"\d{4}-\d\d-\d\d[Tt]\d\d:\d\d:\d\d(\.\d+)?(?:[Zz]|[+-]\d\d:\d\d)", value):
            return False
        return datetime.fromisoformat(value.upper()).utcoffset() is not None

    actual = examples(core)
    report = []
    if "finding-0.2" in actual:
        schemas["finding-0.2"] = {"$ref": "urn:defensive-lab:schema:finding:0.2.0"}
    for name, schema in schemas.items():
        Draft202012Validator.check_schema(schema)
        checker = Draft202012Validator(schema, registry=registry, format_checker=formats)
        active = name in CONSUMERS or name == "finding-0.2"
        status, source = "archived_meta_pass", "archived Part 01 draft"
        if active and name in actual:
            sample, source = actual[name]
            checker.validate(sample)
            negative = (dict(sample) if isinstance(sample, dict) else None)
            if negative is not None:
                negative.pop(next(iter(schema.get("required", ["finding_id"]))), None)
            if checker.is_valid(negative):
                raise ValueError(f"Negative schema example admitted: {name}")
            status = "positive_negative_pass"
        elif active:
            if not core:
                raise ValueError(f"Missing active sample: {name}")
            status, source = "meta_only_core_subset", "positive example requires local prior evidence"
        report.append({"contract": name, "identity": schema.get("$id", schema.get("$ref")), "draft": "2020-12",
                       "consumer": CONSUMERS.get(name, "versioned detection Finding" if active else None),
                       "active": active, "example": source, "result": status})
    BUILD.mkdir(parents=True, exist_ok=True)
    (BUILD / ("schemas-core.json" if core else "schemas.json")).write_text(
        json.dumps(report, indent=2), encoding="utf-8")
    print(f"{len(report)} meta-schema checks, {sum(r['result'] == 'positive_negative_pass' for r in report)} active validated samples")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--core", action="store_true")
    main(parser.parse_args().core)
