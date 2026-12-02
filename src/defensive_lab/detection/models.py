"""Rule limits, evidence identities and deterministic detection records."""

from hashlib import sha256
import re

from ..contracts import JSON_LIMIT, LabError, identifier, object_with, path_key, relative_path, strict_json
from ..fixture_io import read_record

RULE_LIMIT = 64 * 1024
TOTAL_RULE_LIMIT = 256 * 1024
MAX_RULES = 32
MAX_RESULTS = 2000
VERSION = "0.1.0"
FINDING_VERSION = "0.2.0"
LIMITATIONS = ["Educational observations from synthetic evidence only.",
               "Severity and confidence are rule annotations."]
RULE_KEYS = ("rule_id", "rule_version", "description", "severity", "confidence",
             "provenance", "synthetic", "positive_cases", "negative_cases", "limitations")


def rule_sources(root, paths, suffix):
    if not 0 < len(paths) <= MAX_RULES:
        raise LabError("RESOURCE_LIMIT")
    seen, sources = set(), []
    remaining = TOTAL_RULE_LIMIT
    for path in paths:
        path = relative_path(path)
        key = path_key(path)
        if key in seen:
            raise LabError("DUPLICATE_RULE")
        if not key.endswith(suffix):
            raise LabError("UNSUPPORTED_RULE")
        seen.add(key)
        try:
            data = read_record(root, path, min(RULE_LIMIT, remaining))
        except LabError as error:
            if error.code == "FILE_TOO_LARGE":
                raise LabError("RESOURCE_LIMIT") from None
            raise
        remaining -= len(data)
        try:
            source = data.decode("utf-8", errors="strict")
        except UnicodeError:
            raise LabError("INVALID_RULE") from None
        sources.append({"source": source, "sha256": sha256(data).hexdigest()})
    return sources


def metadata(root, path):
    entries = strict_json(read_record(root, path, JSON_LIMIT))
    if type(entries) is not list or not 0 < len(entries) <= MAX_RULES:
        raise LabError("INVALID_RULE")
    records = {}
    for entry in entries:
        object_with(entry, RULE_KEYS, "INVALID_RULE")
        key = identifier(entry["rule_id"], "INVALID_RULE")
        if key in records:
            raise LabError("DUPLICATE_RULE")
        version = entry["rule_version"]
        if (type(version) is not str or not re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){2}", version)
                or entry["provenance"] != "defensive-lab-educational"
                or entry["synthetic"] is not True
                or entry["severity"] not in ("info", "low", "medium", "high", "critical")
                or type(entry["confidence"]) is not int or not 0 <= entry["confidence"] <= 100):
            raise LabError("INVALID_RULE")
        description, limitations = entry["description"], entry["limitations"]
        if (type(limitations) is not list or not 1 <= len(limitations) <= 4
                or any(type(value) is not str or not re.fullmatch(r"[A-Za-z0-9 ,.'-]{1,160}", value)
                       for value in [description, *limitations])):
            raise LabError("INVALID_RULE")
        for field in ("positive_cases", "negative_cases"):
            cases = entry[field]
            if type(cases) is not list or not 1 <= len(cases) <= MAX_RULES:
                raise LabError("INVALID_RULE")
            for case in cases:
                identifier(case, "INVALID_RULE")
            if len(cases) != len(set(cases)):
                raise LabError("INVALID_RULE")
        records[key] = entry
    return records


def registered(registry, rules):
    for rule in rules:
        if rule["rule_id"] not in registry:
            raise LabError("INVALID_RULE")


def finding_identity(engine, rule_id, rule_version, source_digest, evidence_id, artifact_digest=""):
    material = "\0".join((engine, rule_id, rule_version, source_digest, evidence_id, artifact_digest))
    return "finding-" + sha256(material.encode()).hexdigest()


def result(engine, version, rules, registry, outcomes=None):
    findings, evaluations = [], []
    rule_rows = []
    for rule in sorted(rules, key=lambda item: item["rule_id"]):
        rule_info = dict(rule, rule_version=registry[rule["rule_id"]]["rule_version"])
        rule_rows.append(rule_info)
    info_by_id = {rule["rule_id"]: rule for rule in rule_rows}
    for key, status, evidence in sorted(outcomes or (), key=lambda row: (row[0], row[2].get("event_id", ""))):
        entry = registry[key]
        evidence_id = evidence.get("event_id") or evidence["artifact_id"]
        shared = {**info_by_id[key], "engine": engine, "engine_version": version,
                  "schema_version": VERSION, "match_status": status, "synthetic": True,
                  "severity": entry["severity"], "confidence": entry["confidence"],
                  "limitations": entry["limitations"]}
        explanation = {
            "match": entry["description"],
            "no_match": "The educational condition did not match.",
            "indeterminate": "The available evidence does not determine the rule outcome.",
        }[status]
        evaluations.append({**shared, **evidence, "explanation": explanation})
        if status == "match":
            identifier = finding_identity(engine, key, entry["rule_version"], shared["source_sha256"],
                                          evidence_id, evidence.get("artifact_sha256", ""))
            findings.append({**shared, "schema_version": FINDING_VERSION, "finding_id": identifier,
                             "evidence_ids": [evidence_id], "explanation": explanation})
    return {"schema_version": VERSION, "engine": engine, "engine_version": version, "synthetic": True,
            "operation": "validate" if outcomes is None else "evaluate", "rules": rule_rows,
            "evaluations": evaluations, "findings": findings, "limitations": LIMITATIONS}
