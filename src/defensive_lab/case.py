"""Validate and assemble a synthetic forensic case from verified evidence."""

from collections import Counter
from datetime import UTC, datetime
from hashlib import sha256

from .contracts import LabError, identifier, relative_path, strict_json
from .evidence import CASE_LIMIT, CASE_ERROR, REF_ERROR, Evidence, deadline, fields, rows, text
from .fixture_io import read_record
from .forensic_adapters import Analysis
from .forensic_schema import validate
from .telemetry import canonical_time
from .timeline import build_timeline

CASE_KEYS = ("schema_version", "case_id", "title", "description", "analyst", "synthetic", "provenance",
             "timestamp_utc", "scope", "evidence", "operation_history", "limitations")
OPERATIONS = ("evidence_registered", "integrity_verified", "analysis_started", "analysis_completed",
              "report_generated", "report_verified")
MEMORY_STATUS = {"synthetic": "available", "advanced_volatility": "blocked",
                 "actual_execution": "not_run",
                 "prerequisites": ["Approved benign memory image", "Verified rights and provenance",
                                   "Sensitive-data assurance", "Approved isolated runtime",
                                   "Matching operating-system metadata and offline symbols"]}


def operations(case, analyst, entries):
    result, previous = [], ""
    for sequence, item in enumerate(rows(entries, 4096), 1):
        if (item["sequence"] != sequence or item["operation_id"] != f"history-{sequence:04}"
                or item["case_id"] != case or item["actor"] != analyst
                or item["operation_type"] not in OPERATIONS or item["status"] != "completed"
                or item["provenance"] != "synthetic_history_fixture"):
            raise LabError("INVALID_OPERATION_HISTORY")
        stamp = canonical_time(item["timestamp_utc"])
        if stamp < previous:
            raise LabError("INVALID_OPERATION_HISTORY")
        previous = stamp
        result.append({**item, "timestamp_utc": stamp, "description": text(item["description"]),
                       "limitations": sorted(text(value) for value in item["limitations"])})
    return result


class History:
    def __init__(self, case_id, actor):
        self.case_id, self.actor = case_id, actor
        self.items = []

    def add(self, kind, ref, description, *, input_hash=None, output_hash=None):
        if len(self.items) >= 4096:
            raise LabError("RESOURCE_LIMIT")
        sequence = len(self.items) + 1
        now = canonical_time(datetime.now(UTC).isoformat())
        if self.items:
            now = max(now, self.items[-1]["timestamp_utc"])
        item = {"operation_id": f"operation-{sequence:04}", "sequence": sequence,
                "case_id": self.case_id, "actor": self.actor, "operation_type": kind,
                "object_id": ref, "description": description, "timestamp_utc": now,
                "input_sha256": input_hash, "output_sha256": output_hash, "status": "completed",
                "provenance": "actual_execution", "limitations": ["Educational traceability record."]}
        self.items.append(item)
        return item


def scope(case):
    keys = set()
    for entry in rows(case["scope"], 32):
        fields(entry, ("host_id", "session_id"))
        key = tuple(identifier(entry[name], CASE_ERROR) for name in ("host_id", "session_id"))
        if key in keys:
            raise LabError(CASE_ERROR)
        keys.add(key)
    if not keys:
        raise LabError(CASE_ERROR)
    return keys


def prepare(root, case_path, check=None):
    check = deadline() if check is None else check
    relative_path(case_path)
    initial = read_record(root, case_path, CASE_LIMIT)
    case_hash = sha256(initial).hexdigest()
    case = strict_json(initial, limit=CASE_LIMIT)
    fields(case, CASE_KEYS)
    validate("case.schema.json", case)
    case_id, analyst = (identifier(case[name], CASE_ERROR) for name in ("case_id", "analyst"))
    title, description = text(case["title"]), text(case["description"], 600)
    case_time = canonical_time(case["timestamp_utc"])
    scopes = scope(case)
    history = History(case_id, analyst)
    fixed_history = operations(case_id, analyst, case["operation_history"])
    evidence = Evidence(root, case, check)
    if any(row["relative_path"] and row["relative_path"].casefold() == case_path.casefold()
           for row in evidence.entries.values()):
        raise LabError(REF_ERROR)
    evidence.load()
    for ref in evidence.registered:
        history.add("evidence_registered", ref, "Registered the declared classroom evidence record.")
    for ref in evidence.verified:
        history.add("integrity_verified", ref, "Verified the declared SHA-256 and size.",
                    input_hash=evidence.entries[ref]["sha256"])
    history.add("analysis_started", case_id, "Started local verification of imported case sources.",
                input_hash=case_hash)
    analysis = Analysis(evidence, scopes, check)
    for op in fixed_history:
        ref = op["object_id"]
        if ref != case_id and ref not in analysis.graph:
            raise LabError(REF_ERROR)
    for ref, item in sorted(evidence.entries.items()):
        analysis.observe(item["timestamp_utc"], "acquisition_context", "evidence-registration", ref, [ref],
                         "Included in the classroom evidence manifest.")
    timeline = build_timeline(case_id, analysis.observations, analysis.graph)
    validate("timeline.schema.json", timeline)
    evidence.verify_again()
    if sha256(read_record(root, case_path, CASE_LIMIT)).hexdigest() != case_hash:
        raise LabError("EVIDENCE_HASH_MISMATCH", 4)
    history.add("analysis_completed", case_id, "Validated the case and rechecked the evidence input digests.",
                input_hash=case_hash)
    validate("operation-history.schema.json", history.items)
    missing = sum(item["availability"] != "available" for item in evidence.entries.values())
    ordered = [evidence.entries[key] for key in sorted(evidence.entries)]
    case_manifest = {"schema_version": "0.2.0", "case_id": case_id, "title": title, "description": description,
                     "analyst": analyst, "scope": [{"host_id": host, "session_id": session}
                                                 for host, session in sorted(scopes)],
                     "timestamp_utc": case_time, "synthetic": True,
                     "provenance": case["provenance"], "status": "incomplete" if missing else "complete",
                     "case_source_sha256": case_hash, "evidence": ordered,
                     "evidence_registry": [analysis.graph[key] for key in sorted(analysis.graph)],
                     "operation_history": fixed_history, "limitations": sorted(text(row) for row in case["limitations"])}
    findings = analysis.findings
    counts = Counter(row["finding"]["severity"] for row in findings)
    metrics = {"total_evidence": len(ordered), "verified_evidence": len(evidence.verified),
               "failed_integrity": 0, "findings": len(findings), "findings_by_severity": dict(sorted(counts.items())),
               "timeline_records": len(timeline["records"]), "untimed_observations": len(timeline["untimed"]),
               "missing_sources": missing, "analysis_sources": len(evidence.data),
               "ambiguous_observations": analysis.ambiguous_observations,
               "indeterminate_evaluations": analysis.indeterminate_evaluations,
               "report_verification_status": "see_package_manifest"}
    return case_manifest, timeline, analysis, metrics, history
