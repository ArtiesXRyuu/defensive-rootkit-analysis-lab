"""Validate and publish the bounded, sanitized evidence from a completed local run."""

import argparse
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from jsonschema import Draft202012Validator

from workflow import AREA, CAP, ROOT, SCRIPTS, CONFIGURATIONS, LabFailure, read_json, require, write_json

PUBLISH = ROOT / "evidence/re"
MANIFEST = ROOT / "tests/fixtures/pe/manifest.json"
SCHEMA = ROOT / "schemas/re-analysis.schema.json"
FUNCTIONS = ("lab_sum", "lab_grade", "lab_valid_tag", "lab_evaluate")
LIMITS = {"heap_mib": 4096, "cpus": 4, "analysis_timeout_seconds": 120,
          "decompiler_timeout_seconds": 30, "outer_timeout_seconds": 300, "output_bytes": CAP}
LIMITATIONS = [
    "Decompiler output is a C-like reconstruction with inferred names and types.",
    "Static control flow describes modeled edges and does not establish all runtime paths.",
    "Scope is limited to named classroom exports and their resolved code bodies.",
]
PATH_PATTERN = re.compile(r"(?i)(?:\b[A-Z]:[/\\]|\\\\[^\\\s]+[\\]|file:/+)", re.ASCII)


def validate_analysis(record, artifact, pe, *, check_schema=True):
    if check_schema:
        schema = read_json(SCHEMA)
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema).validate(record)
    actual = record["ghidra"]
    require(artifact is not None and record["artifact_id"] == artifact["artifact_id"],
            "UNRESOLVED_ANALYSIS_ARTIFACT")
    require(record["binary_sha256"] == artifact["sha256"] == actual["binary_sha256"]
            == pe["secure_reader_sha256"] and record["configuration"] == artifact["configuration"],
            "ANALYSIS_ARTIFACT_MISMATCH")
    require(int(actual["image_base"], 16) == int(pe["native"]["image_base"], 16)
            and pe["native"]["pe_format"] == "PE32+" and pe["native"]["architecture"] == "x86_64",
            "ANALYSIS_PE_MISMATCH")
    require(tuple(row["source_name"] for row in actual["functions"]) == FUNCTIONS, "FUNCTION_IDENTITY_MISMATCH")
    base = int(actual["image_base"], 16)
    for function in actual["functions"]:
        require(function["rva"] == int(function["entry"], 16) - base
                and function["export_rva"] == int(function["export_address"], 16) - base,
                "FUNCTION_RVA_MISMATCH")
        require(len(function["instructions"]) > 1 and function["decompiler"]["status"] == "complete"
                and "{" in function["decompiler"]["c"], "FUNCTION_ANALYSIS_INCOMPLETE")
        ranges = [(int(row["start"], 16), int(row["end"], 16)) for row in function["ranges"]]
        require(all(start <= end for start, end in ranges), "FUNCTION_RANGE_INVALID")
        addresses = {item["address"] for item in function["instructions"]}
        require(len(addresses) == len(function["instructions"]) and function["entry"] in addresses
                and all(any(start <= int(address, 16) <= end for start, end in ranges) for address in addresses),
                "FUNCTION_INSTRUCTION_RANGE_INVALID")
        require(all(item["address"] in addresses for item in function["calls"]), "FUNCTION_CALL_SITE_INVALID")
        nodes = {node["id"] for node in function["cfg"]["nodes"]}
        require(len(nodes) == len(function["cfg"]["nodes"]) and function["entry"] in nodes
                and all(int(node["start"], 16) <= int(node["id"], 16) <= int(node["end"], 16)
                        for node in function["cfg"]["nodes"]), "INVALID_CFG_NODES")
        require(all(edge["from"] in nodes and edge["internal"] == (edge["to"] in nodes)
                    for edge in function["cfg"]["edges"]), "INVALID_CFG_EDGE")
    require(any(row["text"] == "CLASSROOM READY" and row["references"] for row in actual["strings"]),
            "STRING_REFERENCE_NOT_VERIFIED")
    verify_safe(record)


def verify_safe(value):
    payload = json.dumps(value, ensure_ascii=False)
    require(len(payload.encode()) <= CAP, "UNSAFE_PUBLIC_EVIDENCE")
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            require(PATH_PATTERN.search(item) is None, "UNSAFE_PUBLIC_EVIDENCE")
        elif isinstance(item, dict):
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)


def analyses(run):
    completed = read_json(run / "completed.json")
    records, files = [], {}
    for entry in completed["variants"]:
        artifact, pe = entry["artifact"], entry["pe_comparison"]
        config = artifact["configuration"]
        require(entry["status"] == "complete" and entry["ghidra_exit_code"] == 0, "RUN_INCOMPLETE")
        log = (run / f"worksheet-{config.lower()}.log").read_text(encoding="utf-8", errors="replace")
        actual = read_json(run / f"ghidra-{config}.json")
        markers = tuple(check in log for check in ("REPORT: Import succeeded", "REPORT: Analysis succeeded",
                                                   "WORKSHEET_EXPORT_COMPLETE", "WORKSHEET_PDB_DISABLED"))
        require(all(markers), "HEADLESS_MARKER_MISSING")
        metadata = {"schema_version": "0.1.0",
                    "analysis_id": "re-" + sha256((artifact["artifact_id"] + ":ghidra-12.2").encode()).hexdigest(),
                    "artifact_id": artifact["artifact_id"], "binary_sha256": artifact["sha256"],
                    "configuration": config, "tool_versions": artifact["tool_versions"],
                    "analysis_status": "complete", "synthetic": True,
                    "evidence_references": ["tests/fixtures/pe/manifest.json", "education/re/scripts/WorksheetEvidence.java",
                                            "docs/reverse-engineering-report.md"],
                    "limits": LIMITS, "integrity": entry["integrity"], "ghidra": actual,
                    "run": {"imported": markers[0], "analyzed": markers[1], "script_completed": markers[2],
                            "exit_code": 0, "pdb_used": False},
                    "limitations": LIMITATIONS}
        validate_analysis(metadata, artifact, pe)
        records.append(artifact)
        files[config] = metadata, pe
    require(tuple(files) == CONFIGURATIONS, "INCOMPLETE_VARIANTS")
    return records, files


def publish(first, second):
    records, exported = analyses(first)
    repeated, compared = analyses(second)
    require(records == repeated and exported == compared, "ANALYSIS_NOT_STABLE")
    require(not MANIFEST.exists(), "PUBLIC_MANIFEST_ALREADY_EXISTS")
    targets = [PUBLISH / f"worksheet-{key.lower()}.json" for key in CONFIGURATIONS]
    comparison = PUBLISH / "pe-comparison.json"
    require(not any(path.exists() for path in [*targets, comparison]), "PUBLIC_EVIDENCE_ALREADY_EXISTS")
    previous = [
        {"kind": "synthetic-header", "reference": "tests/expected/pe-synthetic-provenance.json"},
        {"kind": "self-compiled", "reference": "tests/expected/pe-compiled-dumpbin.json"},
    ]
    require(all((ROOT / item["reference"]).is_file() for item in previous), "PART03_EVIDENCE_REFERENCE_MISSING")
    manifest = {"schema_version": "0.1.0", "earlier_fixture_indexes": previous, "artifacts": records}
    pe_records = {variant: values[1] for variant, values in exported.items()}
    for payload in (manifest, pe_records):
        verify_safe(payload)
    PUBLISH.mkdir(parents=True, exist_ok=True)
    for key, target in zip(CONFIGURATIONS, targets, strict=True):
        write_json(target, exported[key][0])
    write_json(comparison, pe_records)
    write_json(MANIFEST, manifest)
    print("Published 2 validated Ghidra records with identical canonical outputs across 2 runs.")


def run_path(name):
    require(re.fullmatch(r"[a-z0-9-]{1,32}", name), "INVALID_RUN_ID")
    return AREA / "runs" / name


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("first")
    parser.add_argument("repeat")
    args = parser.parse_args()
    try:
        publish(run_path(args.first), run_path(args.repeat))
    except (LabFailure, OSError, ValueError) as error:
        print(f"Evidence publication failed: {error if type(error) is LabFailure else type(error).__name__}",
              file=sys.stderr)
        raise SystemExit(4) from None
