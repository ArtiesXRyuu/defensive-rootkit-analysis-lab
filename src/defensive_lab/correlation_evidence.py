"""Validate source documents and assemble a bounded case evidence registry."""

from collections import defaultdict
from hashlib import sha256
import re

from .contracts import JSON_LIMIT, OUTPUT_LIMIT, LabError, digest, identifier, json_bytes, object_with, relative_path
from .detection.models import FINDING_VERSION, LIMITATIONS as DETECTION_LIMITATIONS, finding_identity
from .integrity import artifact_id, diff_manifests, validate_manifest
from .ioc import match_catalog, validate_catalog
from .process_inventory import compare_snapshot, inventory, validate_snapshot
from .telemetry import EVENT_LIMIT, canonical_time, sort_key, validate_collection

CASE_LIMIT = 4 * JSON_LIMIT
EVIDENCE_LIMIT = 4096
REFERENCE_LIMIT = 16384
INVALID = "INVALID_CASE"
REFERENCE = "INVALID_EVIDENCE_REFERENCE"
SOURCE_NAMES = ("events", "manifests", "ioc", "inventory", "snapshot", "detections")
CASE_FIELDS = ("schema_version", "case_id", "synthetic", "provenance", "scope", "sources", "limitations")


def identity(*parts):
    return sha256(json_bytes(parts)).hexdigest()


def fields(value, keys):
    return object_with(value, keys, INVALID)


def rows(value, limit):
    if type(value) is not list:
        raise LabError(INVALID)
    if len(value) > limit:
        raise LabError("RESOURCE_LIMIT")
    return value


def token(value):
    return identifier(value, INVALID)


def timestamp(value):
    return canonical_time(value) if value is not None else None


def scope(value):
    return token(value["host_id"]), token(value["session_id"])


def sized(value, limit=OUTPUT_LIMIT):
    json_bytes(value, limit)
    return value


def fixed_text(value, max_length):
    if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9 ,.'-]{1," + str(max_length) + "}", value):
        raise LabError(INVALID)
    return value


def equal_source(provided, expected):
    # These derived arrays contain independent records, references or limitations.
    def canonical(value):
        if isinstance(value, dict):
            return {key: canonical(member) for key, member in value.items()}
        if isinstance(value, list):
            return sorted((canonical(member) for member in value), key=json_bytes)
        return value

    try:
        same = json_bytes(canonical(provided)) == json_bytes(canonical(expected))
    except RecursionError:
        raise LabError(INVALID) from None
    if not same:
        raise LabError("CONFLICTING_EVIDENCE")


class Registry:
    def __init__(self):
        self.records = {}
        self.edges = 0

    def add(self, kind, key, parents=()):
        ref = f"{kind}:{key}"
        parents = sorted(set(parents))
        if ref in self.records:
            raise LabError("CONFLICTING_EVIDENCE")
        self.edges += len(parents)
        if len(self.records) >= EVIDENCE_LIMIT or self.edges > REFERENCE_LIMIT:
            raise LabError("RESOURCE_LIMIT")
        if any(parent not in self.records for parent in parents):
            raise LabError(REFERENCE)
        self.records[ref] = {"evidence_id": ref, "type": kind, "source_evidence_ids": parents}
        return ref


class Case:
    def __init__(self, value, check):
        fields(value, CASE_FIELDS)
        if value["schema_version"] != "0.1.0" or value["synthetic"] is not True:
            raise LabError(INVALID)
        self.case_id = token(value["case_id"])
        origin = fields(value["provenance"], ("kind", "fixture_id"))
        if origin["kind"] != "synthetic_fixture":
            raise LabError(INVALID)
        token(origin["fixture_id"])
        self.limitations = sorted(set(fixed_text(item, 160) for item in rows(value["limitations"], 8)))
        keys = [scope(fields(entry, ("host_id", "session_id"))) for entry in rows(value["scope"], 32)]
        if not keys or len(keys) != len(set(keys)):
            raise LabError(INVALID)
        self.scopes = set(keys)
        self.registry = Registry()
        self.sources = fields(value["sources"], SOURCE_NAMES)
        self.manifest_refs, self.current, self.artifacts = {}, {}, {}
        self.manifest_scope = None
        self.baseline_time, self.current_time = None, None
        self.deviations, self.ioc, self.yara, self.sigma = {}, {}, {}, defaultdict(list)
        self.events, self.processes = {}, {}
        self.snapshot, self.comparison, self.snapshot_refs = None, None, {}
        self.aliases = {}
        self.load_manifests(self.sources["manifests"])
        check()
        self.collection = self.load_events(self.sources["events"])
        if self.sources["inventory"] is not None:
            self.load_inventory(self.sources["inventory"])
        if self.sources["snapshot"] is not None:
            self.load_snapshot(self.sources["snapshot"])
        check()
        if self.sources["ioc"] is not None:
            self.load_ioc(self.sources["ioc"])
        if self.sources["detections"] is not None:
            self.load_detections(self.sources["detections"], check)
        check()

    def load_manifests(self, pack):
        if pack is None:
            return
        fields(pack, ("baseline", "current", "diff", "observation"))
        obs = fields(pack["observation"], ("host_id", "session_id", "baseline_utc", "current_utc"))
        self.manifest_scope = scope(obs)
        if self.manifest_scope not in self.scopes:
            raise LabError(REFERENCE)
        self.baseline_time, self.current_time = timestamp(obs["baseline_utc"]), timestamp(obs["current_utc"])
        if self.baseline_time and self.current_time and self.baseline_time >= self.current_time:
            raise LabError(INVALID)
        baseline, current = (validate_manifest(sized(pack[key], JSON_LIMIT)) for key in ("baseline", "current"))
        self.current_manifest = current
        if baseline["manifest_id"] == current["manifest_id"]:
            raise LabError("CONFLICTING_EVIDENCE")
        for manifest in (baseline, current):
            manifest_id = manifest["manifest_id"]
            manifest_ref = self.registry.add("manifest", manifest_id)
            for artifact in manifest["artifacts"]:
                aid = artifact["artifact_id"]
                if aid not in self.artifacts:
                    self.artifacts[aid] = self.registry.add("artifact", aid)
                self.manifest_refs[manifest_id, aid] = self.registry.add(
                    "artifact-version", identity(manifest_id, aid, artifact["sha256"]),
                    (manifest_ref, self.artifacts[aid]))
        self.current = {record["artifact_id"]: record for record in current["artifacts"]}
        expected = diff_manifests(baseline, current)
        equal_source(pack["diff"], expected)
        self.baseline_artifacts = {record["artifact_id"] for record in baseline["artifacts"]}
        for change in ("added", "modified", "removed"):
            for entry in expected[change]:
                aid = entry["artifact_id"]
                parents = [self.manifest_refs[record["manifest_id"], aid] for record in (baseline, current)
                           if (record["manifest_id"], aid) in self.manifest_refs]
                self.deviations[aid] = (change, self.registry.add("deviation", identity(self.case_id, change, aid, *parents), parents))

    def load_events(self, collection):
        if collection is None:
            return None
        sized(collection)
        fields(collection, ("schema_version", "synthetic", "events", "artifact_manifest_id",
                            "artifact_references", "limitations"))
        events = rows(collection["events"], EVENT_LIMIT)
        for event in events:
            if not isinstance(event, dict) or any(type(event.get(key)) is not str for key in
                                                  ("event_id", "timestamp_utc", "host_id", "session_id")):
                raise LabError(INVALID)
        refs = {}
        for ref in rows(collection["artifact_references"], EVENT_LIMIT):
            fields(ref, ("event_id", "artifact_id", "status"))
            key = token(ref["event_id"])
            if key in refs:
                raise LabError("CONFLICTING_EVIDENCE")
            refs[key] = ref
        order = sorted(events, key=sort_key)
        ordered = [refs[event["event_id"]] for event in order if event["event_id"] in refs]
        if len(ordered) != len(refs):
            raise LabError(REFERENCE)
        canonical = {**collection, "events": order, "artifact_references": ordered}
        events = validate_collection(canonical)
        manifest_id = canonical["artifact_manifest_id"]
        if manifest_id is not None and self.manifest_scope is not None and manifest_id != self.current_manifest["manifest_id"]:
            raise LabError(REFERENCE)
        for event in events:
            key, aid = event["event_id"], event["artifact_id"]
            if scope(event) not in self.scopes:
                raise LabError(REFERENCE)
            ref = refs.get(key)
            parents = []
            if ref and manifest_id is not None and self.manifest_scope is not None:
                resolved = aid in self.current
                if aid is not None and (ref["status"] == "resolved") != resolved:
                    raise LabError("CONFLICTING_EVIDENCE")
                removed = aid in self.baseline_artifacts and aid not in self.current
                if scope(event) == self.manifest_scope and (resolved or (removed and event["event_type"] == "file_deleted")):
                    parents.append(self.artifacts[aid])
            self.registry.add("event", key, parents)
            self.events[key] = event
        self.event_refs = refs
        return canonical

    def load_inventory(self, provided):
        if self.collection is None:
            raise LabError(REFERENCE)
        expected = inventory(self.collection)
        equal_source(provided, expected)
        for record in expected["processes"]:
            key = record["process_instance_id"]
            parents = [f"event:{event}" for event in record["evidence_event_ids"]]
            self.registry.add("process", key, parents)
            self.processes[key] = record

    def load_snapshot(self, pack):
        fields(pack, ("observation", "comparison"))
        if self.collection is None or self.sources["inventory"] is None:
            raise LabError(REFERENCE)
        self.snapshot = validate_snapshot(sized(pack["observation"]))
        if scope(self.snapshot) not in self.scopes:
            raise LabError(REFERENCE)
        for record in self.snapshot["processes"]:
            start = record["start_event_id"]
            claimed = record["process_instance_id"]
            if ((start is not None and start not in self.events) or
                    (claimed is not None and claimed not in self.processes)):
                raise LabError(REFERENCE)
            if ((start is not None and scope(self.events[start]) != scope(self.snapshot)) or
                    (claimed is not None and scope(self.processes[claimed]) != scope(self.snapshot))):
                raise LabError(REFERENCE)
        self.comparison = compare_snapshot(self.collection, self.snapshot)
        equal_source(pack["comparison"], self.comparison)
        snapshot_ref = self.registry.add("snapshot", self.snapshot["snapshot_id"])
        for group in ("both", "event_only", "snapshot_only", "uncertain"):
            for item in self.comparison[group]:
                parents = [snapshot_ref, *(f"process:{key}" for key in item["event_instance_ids"])]
                self.snapshot_refs[group, item["process_id"]] = self.registry.add(
                    "snapshot-observation", identity(snapshot_ref, group, item["process_id"]), parents)

    def load_ioc(self, pack):
        fields(pack, ("catalog", "result"))
        if self.manifest_scope is None or not isinstance(pack["result"], dict):
            raise LabError(REFERENCE)
        catalog = validate_catalog(sized(pack["catalog"], JSON_LIMIT))
        expected = match_catalog(self.current_manifest, catalog, pack["result"].get("as_of"))
        catalog_ref = self.registry.add("ioc-catalog", catalog["catalog_id"])
        activity, indicator_refs = {}, {}
        for item in catalog["indicators"]:
            key = item["indicator_id"]
            indicator_refs[key] = self.registry.add("indicator", key, (catalog_ref,))
            activity[key] = timestamp(item["created_at"]), timestamp(item["expiry"])
        equal_source(pack["result"], expected)
        for match in expected["matches"]:
            aid = match["artifact_id"]
            parents = (self.manifest_refs[self.current_manifest["manifest_id"], aid], indicator_refs[match["indicator_id"]])
            evidence = self.registry.add("ioc", identity(aid, match["indicator_id"], match["as_of"]), parents)
            start, end = activity[match["indicator_id"]]
            if self.current_time is None or start <= self.current_time < end:
                self.ioc[aid] = evidence

    def load_detections(self, packs, check):
        for pack in rows(packs, 32):
            check()
            fields(pack, ("case_id", "result", "artifact_alias"))
            if pack["case_id"] != self.case_id:
                raise LabError(REFERENCE)
            self.load_detection(sized(pack["result"]), pack["artifact_alias"])

    def load_detection(self, output, alias):
        fields(output, ("schema_version", "engine", "engine_version", "synthetic", "operation",
                        "rules", "evaluations", "findings", "limitations"))
        engine = output["engine"]
        if (engine not in ("yara-x", "pysigma") or output["schema_version"] != "0.1.0"
                or output["synthetic"] is not True or output["operation"] != "evaluate"
                or output["limitations"] != DETECTION_LIMITATIONS):
            raise LabError(INVALID)
        validate_version(output["engine_version"])
        if engine == "pysigma" and alias is not None:
            raise LabError(INVALID)
        rules = {}
        for rule in rows(output["rules"], 32):
            fields(rule, ("rule_id", "rule_version", "source_sha256"))
            key = token(rule["rule_id"])
            validate_version(rule["rule_version"])
            digest(rule["source_sha256"], INVALID)
            if key in rules:
                raise LabError("CONFLICTING_EVIDENCE")
            rules[key] = rule
        if not rules:
            raise LabError(INVALID)
        seen, required = set(), {}
        for record in rows(output["evaluations"], 2000):
            underlying, aid = self.detection_reference(record, engine, alias)
            shared = detection_shared(record, output, rules, engine)
            ref = identity(engine, shared["rule_id"], shared["source_sha256"], underlying)
            if ref in seen:
                raise LabError("CONFLICTING_EVIDENCE")
            seen.add(ref)
            rule_ref = "rule-source:" + shared["source_sha256"]
            if rule_ref not in self.registry.records:
                self.registry.add("rule-source", shared["source_sha256"])
            detection = self.registry.add("detection", ref, (underlying, rule_ref))
            if record["match_status"] == "match":
                raw_id = record["event_id"] if engine == "pysigma" else record["artifact_id"]
                finding = finding_identity(engine, shared["rule_id"], shared["rule_version"],
                                           shared["source_sha256"], raw_id, record.get("artifact_sha256", ""))
                expected = {**shared, "schema_version": FINDING_VERSION, "finding_id": finding,
                            "evidence_ids": [raw_id]}
                required[finding] = (expected, detection, aid)
        seen_findings = set()
        for finding in rows(output["findings"], 2000):
            if type(finding) is not dict:
                raise LabError(INVALID)
            key = finding.get("finding_id")
            if type(key) is not str or key not in required or key in seen_findings:
                raise LabError(REFERENCE)
            seen_findings.add(key)
            expected, detection, aid = required[key]
            equal_source(finding, expected)
            ref = self.registry.add("finding", key, (detection,))
            if engine == "yara-x":
                self.yara.setdefault(aid, []).append(ref)
            else:
                self.sigma[aid].append(ref)
        if seen_findings != required.keys():
            raise LabError(REFERENCE)

    def detection_reference(self, record, engine, alias):
        if type(record) is not dict:
            raise LabError(INVALID)
        if engine == "pysigma":
            event_id = token(record.get("event_id"))
            event = self.events.get(event_id)
            if event is None or any(record.get(field) != event[field] for field in ("host_id", "session_id", "timestamp_utc")):
                raise LabError(REFERENCE)
            return f"event:{event_id}", event_id
        reported = record.get("artifact_id")
        path = record.get("relative_path")
        relative_path(path, INVALID)
        if reported != artifact_id("detection-fixture", path):
            raise LabError(REFERENCE)
        aid = reported
        if alias is not None:
            link = fields(alias, ("detection_artifact_id", "manifest_artifact_id", "manifest_id", "host_id", "session_id"))
            if (self.manifest_scope is None or link["manifest_id"] != self.current_manifest["manifest_id"]
                    or scope(link) != self.manifest_scope or link["detection_artifact_id"] != reported):
                raise LabError(REFERENCE)
            aid = link["manifest_artifact_id"]
            if type(aid) is not str or not re.fullmatch(r"artifact-[a-f0-9]{64}", aid):
                raise LabError(INVALID)
            if reported in self.aliases and aid != self.aliases[reported]:
                raise LabError("CONFLICTING_EVIDENCE")
            self.aliases[reported] = aid
        artifact = self.current.get(aid)
        if artifact is None or path != artifact["relative_path"] or record.get("artifact_sha256") != artifact["sha256"]:
            raise LabError(REFERENCE)
        parent = self.manifest_refs[self.current_manifest["manifest_id"], aid]
        if reported != aid:
            alias_ref = f"artifact-alias:{reported}"
            if alias_ref not in self.registry.records:
                self.registry.add("artifact-alias", reported, (parent,))
            parent = alias_ref
        return parent, aid


def validate_version(value):
    if type(value) is not str or not re.fullmatch(r"[0-9]{1,8}(?:\.[0-9]{1,8}){2}", value):
        raise LabError(INVALID)


def detection_shared(record, output, rules, engine):
    extra = ("event_id", "host_id", "session_id", "timestamp_utc") if engine == "pysigma" else (
        "artifact_id", "artifact_sha256", "relative_path")
    common = ("rule_id", "rule_version", "source_sha256", "schema_version", "engine", "engine_version",
              "synthetic", "match_status", "severity", "confidence", "explanation", "limitations")
    fields(record, (*common, *extra))
    key = token(record["rule_id"])
    if key not in rules or any(record[field] != value for field, value in rules[key].items()):
        raise LabError(REFERENCE)
    statuses = ("match", "no_match", "indeterminate") if engine == "pysigma" else ("match", "no_match")
    if (record["engine"] != engine or record["engine_version"] != output["engine_version"]
            or record["schema_version"] != "0.1.0" or record["synthetic"] is not True
            or record["match_status"] not in statuses
            or record["severity"] not in ("info", "low", "medium", "high", "critical")
            or type(record["confidence"]) is not int or not 0 <= record["confidence"] <= 100):
        raise LabError(INVALID)
    fixed_text(record["explanation"], 160)
    if not rows(record["limitations"], 4):
        raise LabError(INVALID)
    for item in record["limitations"]:
        fixed_text(item, 160)
    return {field: record[field] for field in common}
