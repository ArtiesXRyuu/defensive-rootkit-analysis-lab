"""Evaluate bounded synthetic correlations and emit deterministic findings."""

from collections import defaultdict
from datetime import datetime
from time import monotonic

from .deadline import remaining
from .contracts import OUTPUT_LIMIT, LabError, json_bytes, strict_json
from .correlation_evidence import CASE_LIMIT, Case, identity, scope
from .fixture_io import read_record
from .telemetry import FILE_TYPES

VERSION = "0.1.0"
FINDING_VERSION = "0.3.0"
RULE_VERSION = "1.0.0"
WINDOW_DEFAULT = 300
WINDOW_MAX = 900
FINDING_LIMIT = 1000
EVALUATION_SECONDS = 10
RULES = {
    "manifest-event": ("A verified manifest deviation and a scoped file event share the artifact.",
                       "info", 35),
    "snapshot-event": ("An independent snapshot omits an event-supported process instance.",
                       "info", 35),
    "artifact-event": ("A synthetic IOC or YARA-X observation and a scoped file event share verified content evidence.",
                       "info", 35),
    "combined-observation": ("A manifest deviation and an independent snapshot discrepancy link to the same verified process lifetime and a scoped file event.",
                             "low", 50),
}
LIMITATIONS = [
    "These case-scoped observations are synthetic educational evidence.",
    "Temporal proximity and discrepancies do not establish causation or rootkit presence.",
]
RULE_LIMITS = {
    "manifest-event": ["The manifest bounds the change interval. It cannot establish who changed the artifact."],
    "snapshot-event": ["The independent snapshot and event stream can differ because of collection coverage."],
    "artifact-event": ["A content observation does not establish that a process used the file.",
                       "Detection and inventory evidence derived from the same event are not independent."],
    "combined-observation": ["The shared process identifier describes a synthetic lifetime. It does not establish file use or causal order.",
                             "ATT&CK is an educational technique reference."],
}
UNKNOWN_PARENT = {"ambiguous_parent", "missing_parent", "inconsistent_relationship"}


def within(left, right, seconds):
    a, b = datetime.fromisoformat(left), datetime.fromisoformat(right)
    return abs((a - b).total_seconds()) <= seconds


def timed(start, stop, instant, window):
    if start is None or stop is None or instant in (start, stop):
        return None
    if not start < instant < stop:
        return False
    return within(instant, stop, window)


class Findings:
    def __init__(self, case):
        self.case = case
        self.records = {}

    def add(self, rule, context, times, evidence, process=None):
        evidence = sorted(set(evidence))
        if not evidence or any(ref not in self.case.registry.records for ref in evidence):
            raise LabError("INVALID_EVIDENCE_REFERENCE")
        start, end = min(times), max(times)
        key = "finding-" + identity(self.case.case_id, rule, RULE_VERSION, context, start, end, process, evidence)
        explanation, severity, confidence = RULES[rule]
        row = {"finding_id": key, "schema_version": FINDING_VERSION, "case_id": self.case.case_id,
               "host_id": context[0], "session_id": context[1], "start_utc": start, "end_utc": end,
               "rule_id": rule, "rule_version": RULE_VERSION, "process_instance_id": process,
               "evidence_ids": evidence, "explanation": explanation, "severity": severity,
               "confidence": confidence, "limitations": [*LIMITATIONS, *RULE_LIMITS[rule]],
               "synthetic": True, "match_status": "match",
               "attack_technique": "T1014" if rule == "combined-observation" else None}
        if key in self.records and self.records[key] != row:
            raise LabError("CONFLICTING_EVIDENCE")
        if key not in self.records and len(self.records) >= FINDING_LIMIT:
            raise LabError("RESOURCE_LIMIT")
        self.records[key] = row


def file_links(case, window, findings, enabled, states, check):
    have_manifests = case.manifest_scope is not None
    have_events = case.collection is not None
    have_signals = case.sources["detections"] is not None or case.sources["ioc"] is not None
    if not (have_events and have_manifests):
        for rule in ("manifest-event", "artifact-event", "combined-observation"):
            states[rule] = "indeterminate"
        return []
    if not have_signals:
        states["artifact-event"] = "indeterminate"
    links = []
    for event in case.events.values():
        check()
        if event["event_type"] not in FILE_TYPES or scope(event) != case.manifest_scope:
            continue
        event_id, aid, instant = (event[key] for key in ("event_id", "artifact_id", "timestamp_utc"))
        changed = case.deviations.get(aid)
        event_ref = case.event_refs[event_id]
        if (aid is None or case.collection["artifact_manifest_id"] is None
                or (aid not in case.current and not (changed and changed[0] == "removed"))):
            for rule in ("manifest-event", "artifact-event", "combined-observation"):
                states[rule] = "indeterminate"
            continue
        if changed and changed[0] == "removed" and event["event_type"] != "file_deleted":
            continue
        anchor = f"event:{event_id}"
        source = [case.artifacts[aid], anchor]
        if changed and event["event_type"] == {"added": "file_created", "removed": "file_deleted",
                                                "modified": "file_modified"}[changed[0]]:
            state = timed(case.baseline_time, case.current_time, instant, window)
            if state is None:
                states["manifest-event"] = "indeterminate"
                states["combined-observation"] = "indeterminate"
            elif state:
                linked = [*source, changed[1]]
                links.append((event, linked))
                if "manifest-event" in enabled:
                    findings.add("manifest-event", scope(event), (instant, case.current_time), linked)
        positive = [*case.yara.get(aid, ()), *case.sigma.get(event_id, ())]
        ioc = case.ioc.get(aid)
        if ioc:
            positive.append(ioc)
        if "artifact-event" not in enabled or not (ioc or case.yara.get(aid)):
            continue
        if case.current_time is None:
            states["artifact-event"] = "indeterminate"
        elif within(instant, case.current_time, window):
            findings.add("artifact-event", scope(event), (instant, case.current_time), [*source, *positive])
    return links


def snapshot_links(case, window, findings, enabled, states, check):
    if case.comparison is None:
        for rule in ("snapshot-event", "combined-observation"):
            states[rule] = "indeterminate"
        return {}
    comparison, snapshot = case.comparison, case.snapshot
    instant, context = snapshot["timestamp_utc"], scope(snapshot)
    if comparison["uncertain"] or comparison["snapshot_only"]:
        states["snapshot-event"] = "indeterminate"
        states["combined-observation"] = "indeterminate"
    links = {}
    for item in comparison["event_only"]:
        check()
        process_id, = item["event_instance_ids"]
        process = case.processes[process_id]
        start = process["start_timestamp_utc"]
        if not within(start, instant, window):
            continue
        if process["lifecycle_status"] != "stopped" or process["relationship_status"] in UNKNOWN_PARENT:
            states["snapshot-event"] = "indeterminate"
            states["combined-observation"] = "indeterminate"
            continue
        source = [case.snapshot_refs["event_only", item["process_id"]], f"process:{process_id}",
                  f"event:{process['start_event_id']}"]
        links[(*context, process["process_id"])] = (process, source)
        if "snapshot-event" in enabled:
            findings.add("snapshot-event", context, (start, instant), source, process_id)
    return links


def combined_links(case, window, files, snapshots, findings, states, check):
    if case.snapshot is None:
        return
    instant = case.snapshot["timestamp_utc"]
    for event, source in files:
        check()
        if scope(event) != scope(case.snapshot):
            continue
        date = event["timestamp_utc"]
        if not within(date, instant, window) or not within(case.current_time, instant, window):
            continue
        if event["process_id"] is None:
            states["combined-observation"] = "indeterminate"
            continue
        candidate = snapshots.get((*scope(event), event["process_id"]))
        if candidate is None:
            continue
        process, related = candidate
        start, stop = process["start_timestamp_utc"], process["stop_timestamp_utc"]
        if date in (start, stop, instant):
            states["combined-observation"] = "indeterminate"
        elif start < date < stop and within(start, max(date, instant, case.current_time), window):
            findings.add("combined-observation", scope(event), (start, date, instant, case.current_time),
                         [*source, *related], process["process_instance_id"])


def correlate(value, window=WINDOW_DEFAULT, rules=None, *, seconds=EVALUATION_SECONDS):
    if type(window) is not int or not 1 <= window <= WINDOW_MAX:
        raise LabError("INVALID_ARGUMENTS", 2)
    if rules is None:
        rules = list(RULES)
    if (type(rules) is not list or not rules or len(rules) > 32 or
            any(type(rule) is not str or rule not in RULES for rule in rules)
            or len(rules) != len(set(rules))):
        raise LabError("UNSUPPORTED_CORRELATION_RULE")
    deadline = monotonic() + remaining(seconds)

    def check():
        if monotonic() >= deadline:
            raise LabError("CORRELATION_TIMEOUT", 4)

    check()
    case = Case(value, check)
    findings = Findings(case)
    states = {rule: "no_match" for rule in RULES}
    files = file_links(case, window, findings, rules, states, check)
    snapshots = snapshot_links(case, window, findings, rules, states, check)
    if ((not files and states["manifest-event"] == "no_match")
            or (not snapshots and states["snapshot-event"] == "no_match")):
        states["combined-observation"] = "no_match"
    elif "combined-observation" in rules:
        combined_links(case, window, files, snapshots, findings, states, check)
    grouped = defaultdict(list)
    for key, finding in sorted(findings.records.items()):
        grouped[finding["rule_id"]].append(key)
    evaluations = [
        {"rule_id": rule, "rule_version": RULE_VERSION,
         "match_status": "match" if grouped[rule] else states[rule],
         "finding_ids": grouped[rule],
         "limitations": (["Required data or temporal context is incomplete or ambiguous."]
                         if not grouped[rule] and states[rule] == "indeterminate" else RULE_LIMITS[rule])}
        for rule in sorted(rules)
    ]
    result = {"schema_version": VERSION, "case_id": case.case_id, "synthetic": True,
              "window_seconds": window, "evaluations": evaluations,
              "evidence": [entry for _, entry in sorted(case.registry.records.items())],
              "findings": [entry for _, entry in sorted(findings.records.items())],
              "limitations": [*LIMITATIONS, *case.limitations]}
    json_bytes(result, OUTPUT_LIMIT)
    check()
    return result


def load_case(root, path):
    return strict_json(read_record(root, path, CASE_LIMIT), limit=CASE_LIMIT)
