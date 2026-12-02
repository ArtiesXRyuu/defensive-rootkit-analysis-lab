"""Attach reviewed ATT&CK metadata to verified synthetic findings."""

from .contracts import OUTPUT_LIMIT, LabError, json_bytes, strict_json
from .correlation import WINDOW_MAX, correlate
from .fixture_io import read_record

REFERENCE = {
    "technique_id": "T1014",
    "technique_name": "Rootkit",
    "framework": "MITRE ATT&CK Enterprise",
    "framework_version": "20.1",
    "technique_version": "2.0",
    "reference_url": "https://attack.mitre.org/techniques/T1014/",
    "version_reference_url": "https://attack.mitre.org/resources/versions/",
    "verified_on": "2026-12-01",
    "provenance": "MITRE ATT&CK technique page and catalog version history"
}
RATIONALE = ("A synthetic observation gap, manifest deviation and related event provide a classroom example "
             "for discussing the Rootkit technique taxonomy.")


def educational_mapping(case, result, metadata, technique):
    if technique != REFERENCE["technique_id"]:
        raise LabError("UNKNOWN_TECHNIQUE")
    if metadata != REFERENCE:
        raise LabError("INVALID_ATTACK_METADATA")
    if type(result) is not dict or type(result.get("evaluations")) is not list or len(result["evaluations"]) > 32:
        raise LabError("INVALID_CASE")
    window = result.get("window_seconds")
    if type(window) is not int or not 1 <= window <= WINDOW_MAX:
        raise LabError("INVALID_CASE")
    evaluations = result["evaluations"]
    if any(type(row) is not dict or type(row.get("rule_id")) is not str for row in evaluations):
        raise LabError("INVALID_CASE")
    verified = correlate(case, window, [row["rule_id"] for row in evaluations])
    if json_bytes(verified) != json_bytes(result):
        raise LabError("CONFLICTING_EVIDENCE")
    mappings = [
        {**REFERENCE, "mapping_rationale": RATIONALE, "related_finding_id": finding["finding_id"],
         "evidence_ids": finding["evidence_ids"], "mapping_status": "educational_reference",
         "educational_context": "Synthetic taxonomy exercise.",
         "limitations": ["An ATT&CK reference does not establish rootkit presence or causal behavior."]}
        for finding in verified["findings"] if finding["attack_technique"] == technique
    ]
    return {"schema_version": "0.1.0", "case_id": verified["case_id"], "synthetic": True, "mappings": mappings}


def load_mapping(root, path, limit=16 * 1024):
    return strict_json(read_record(root, path, limit), limit=limit)


def map_command(root, case, result, mapping, technique):
    return educational_mapping(case, load_mapping(root, result, OUTPUT_LIMIT),
                               load_mapping(root, mapping), technique)
