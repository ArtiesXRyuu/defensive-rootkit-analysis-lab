"""Link versioned upstream observations to the forensic case registry."""

from collections import defaultdict

from .attack_mapping import REFERENCE, educational_mapping
from .contracts import LabError, json_bytes
from .correlation import correlate
from .evidence import EVIDENCE_COUNT, REF_ERROR, typed_ref
from .forensic_schema import validate
from .integrity import validate_manifest
from .telemetry import validate_collection

SCHEMAS = {
    "native-metadata": "file-metadata", "pe-metadata": "pe-metadata", "manifest": "manifest",
    "manifest-diff": "manifest-diff", "ioc": "ioc-match", "events": "event-collection",
    "inventory": "process-inventory", "snapshot": "snapshot-comparison", "detection": "detection-result",
    "correlation-input": "correlation-case", "correlation": "correlation-result",
    "attack": "attack-mapping", "re-analysis": "re-analysis",
}


def equal(left, right):
    if json_bytes(left) != json_bytes(right):
        raise LabError("FORENSIC_SOURCE_CONFLICT")


def same_scope(context, scopes):
    return {(entry["host_id"], entry["session_id"]) for entry in context} == scopes


class Analysis:
    def __init__(self, evidence, scopes, check):
        self.evidence, self.scopes, self.check = evidence, scopes, check
        self.graph = {key: {"evidence_id": key, "source_evidence_ids": row["source_evidence_ids"],
                            "type": row["kind"], "integrity_status": row["integrity_status"]}
                      for key, row in evidence.entries.items()}
        case_ref = "case:" + evidence.case["case_id"]
        self.graph[case_ref] = {"evidence_id": case_ref, "source_evidence_ids": [],
                                "type": "case", "integrity_status": "verified"}
        self.findings, self.attack, self.observations = [], [], []
        self.origins = {}
        self.finding_ids = set()
        self.indeterminate_evaluations = 0
        self.ambiguous_observations = 0
        for ref, payload in evidence.data.items():
            check()
            validate(SCHEMAS[evidence.entries[ref]["kind"]] + ".schema.json", payload, "FORENSIC_SOURCE_INVALID")
        context = self.one("correlation-input")
        upstream = context[1]["sources"] if context else {}
        if context:
            ref, case = context
            if case["case_id"] != evidence.case["case_id"] or not same_scope(case["scope"], scopes):
                raise LabError(REF_ERROR)
            if upstream["manifests"]:
                for side in ("baseline", "current"):
                    manifest = upstream["manifests"][side]
                    self.check_artifacts(ref, manifest)
                    if side == "current":
                        for record in manifest["artifacts"]:
                            logical = "artifact:" + record["artifact_id"]
                            if logical in self.graph and self.match_artifact(ref, record) != logical:
                                raise LabError(REF_ERROR)
            imported = self.one("correlation")
            kwargs = {}
            if imported:
                _, claimed = imported
                kwargs = {"window": claimed["window_seconds"],
                          "rules": [row["rule_id"] for row in claimed["evaluations"]]}
            computed = correlate(case, **kwargs)
            self.indeterminate_evaluations = sum(row["match_status"] == "indeterminate"
                                                 for row in computed["evaluations"])
            if upstream["snapshot"]:
                self.ambiguous_observations = len(upstream["snapshot"]["comparison"]["uncertain"])
            if imported:
                self.depends(imported[0], ref)
                equal(imported[1], computed)
            self.add_registry(computed["evidence"], ref)
            self.read_context(upstream, ref)
            if imported:
                for finding in computed["findings"]:
                    self.add_finding(finding, imported[0], finding["evidence_ids"], finding["end_utc"])
            self.read_attack(case, imported)
        elif any(evidence.by_kind(kind) for kind in ("correlation", "attack", "detection", "inventory",
                                                    "snapshot", "manifest-diff", "ioc")):
            raise LabError(REF_ERROR)
        self.reconcile(upstream, context)
        self.findings.sort(key=lambda row: row["finding"]["finding_id"])
        self.attack.sort(key=lambda row: row["related_finding_id"])
        self.check()

    def one(self, kind):
        targets = self.evidence.by_kind(kind)
        if len(targets) > 1:
            raise LabError("FORENSIC_SOURCE_CONFLICT")
        return targets[0] if targets else None

    def depends(self, ref, parent):
        if parent not in self.evidence.entries[ref]["source_evidence_ids"]:
            raise LabError(REF_ERROR)

    def match_artifact(self, ref, record):
        parents = self.evidence.parents(ref, "artifact")
        path = record["relative_path"]
        matches = [row for row in parents if row["sha256"] == record["sha256"]
                   and row["size_bytes"] == record["size_bytes"]
                   and (row["relative_path"] == path or row["relative_path"].endswith("/" + path))]
        if len(matches) != 1:
            raise LabError(REF_ERROR)
        return matches[0]["evidence_id"]

    def check_artifacts(self, ref, manifest):
        for row in validate_manifest(manifest)["artifacts"]:
            self.match_artifact(ref, row)

    def add_registry(self, items, source):
        # Part 07 supplies its already validated DAG. Add a physical source only
        # on logical roots. A physical root may also carry the same artifact ID.
        for item in items:
            ref = typed_ref(item["evidence_id"])
            if ref in self.graph:
                if item["type"] != "artifact" or self.graph[ref]["type"] != "artifact":
                    raise LabError(REF_ERROR)
                self.origins[ref] = source
                continue
            if len(self.graph) >= EVIDENCE_COUNT:
                raise LabError("RESOURCE_LIMIT")
            self.graph[ref] = {**item, "source_evidence_ids": item["source_evidence_ids"] or [source],
                               "integrity_status": "verified"}
            self.origins[ref] = source
        if any(parent not in self.graph for item in items for parent in item["source_evidence_ids"]):
            raise LabError(REF_ERROR)

    def add_finding(self, finding, source, refs, stamp):
        if finding["finding_id"] in self.finding_ids:
            raise LabError(REF_ERROR)
        if len(self.findings) >= 1000:
            raise LabError("RESOURCE_LIMIT")
        if not refs or any(ref not in self.graph or self.graph[ref]["integrity_status"] != "verified" for ref in refs):
            raise LabError(REF_ERROR)
        self.finding_ids.add(finding["finding_id"])
        self.findings.append({"finding": finding, "case_id": self.evidence.case["case_id"], "timestamp_utc": stamp,
                              "provenance": "imported_analysis", "source_evidence_id": source,
                              "resolved_evidence_ids": sorted(set(refs))})
        self.observe(stamp, "observation", "finding", source, [source, *refs],
                     "Imported educational rule finding " + finding["rule_id"] + ".")

    def observe(self, stamp, time_type, category, source, refs, description):
        self.observations.append({"timestamp_utc": stamp, "time_type": time_type, "category": category,
                                  "source": source, "evidence_ids": refs, "description": description})

    def read_events(self, collection, source, known=False):
        for event in validate_collection(collection):
            self.check()
            if (event["host_id"], event["session_id"]) not in self.scopes:
                raise LabError(REF_ERROR)
            ref = "event:" + event["event_id"]
            if not known:
                if ref in self.graph or len(self.graph) >= EVIDENCE_COUNT:
                    raise LabError(REF_ERROR if ref in self.graph else "RESOURCE_LIMIT")
                self.graph[ref] = {"evidence_id": ref, "type": "event", "source_evidence_ids": [source],
                                   "integrity_status": "verified"}
            self.observe(event["timestamp_utc"], "event", event["event_type"], source, [ref, source],
                         "Normalized synthetic event " + event["event_id"] + ".")

    def read_context(self, upstream, source):
        collection = upstream["events"]
        if collection is not None:
            self.read_events(collection, source, known=True)
        manifests = upstream["manifests"]
        if manifests:
            for side in ("baseline", "current"):
                manifest = manifests[side]
                keys = [source, "manifest:" + manifest["manifest_id"]]
                self.observe(manifests["observation"][side + "_utc"], "observation", side + "-manifest",
                             source, keys, "Manifest observation supplied for this classroom scope.")
        snapshot = upstream["snapshot"]
        if snapshot:
            value = snapshot["observation"]
            self.observe(value["timestamp_utc"], "observation", "process-snapshot", source,
                         [source, "snapshot:" + value["snapshot_id"]], "Independent synthetic process snapshot.")
        ioc = upstream["ioc"]
        if ioc:
            self.observe(ioc["result"]["as_of"], "observation", "ioc-evaluation", source, [source],
                         "As-of time of the imported synthetic catalog comparison.")
        for pack in upstream["detections"] or []:
            output = pack["result"]
            kinds = {entry["finding_id"]: entry for entry in output["findings"]}
            event_rows = {(row["rule_id"], row.get("event_id")): row for row in output["evaluations"]}
            for finding_id, finding in kinds.items():
                stamp = None
                if output["engine"] == "pysigma":
                    event_id, = finding["evidence_ids"]
                    stamp = event_rows[finding["rule_id"], event_id]["timestamp_utc"]
                underlying = []
                for raw in finding["evidence_ids"]:
                    if output["engine"] == "pysigma":
                        underlying.append("event:" + raw)
                    else:
                        alias = "artifact-alias:" + raw
                        underlying.append(alias if alias in self.graph else "artifact:" + raw)
                self.add_finding(finding, source, ["finding:" + finding_id, *underlying], stamp)

    def read_attack(self, case, imported):
        attack = self.one("attack")
        if attack:
            if not imported:
                raise LabError(REF_ERROR)
            self.depends(attack[0], imported[0])
            equal(attack[1], educational_mapping(case, imported[1], REFERENCE, "T1014"))
            self.attack.extend(attack[1]["mappings"])

    def reconcile(self, upstream, context):
        shared = {
            "events": [upstream.get("events")],
            "inventory": [upstream.get("inventory")],
            "manifest-diff": [(upstream.get("manifests") or {}).get("diff")],
            "snapshot": [(upstream.get("snapshot") or {}).get("comparison")],
            "ioc": [(upstream.get("ioc") or {}).get("result")],
            "detection": [entry["result"] for entry in upstream.get("detections") or []],
        }
        for kind, versions in shared.items():
            for ref, output in self.evidence.by_kind(kind):
                self.check()
                if kind == "events" and context is None:
                    if output["artifact_manifest_id"] is not None:
                        manifest_links = self.evidence.parents(ref, "manifest")
                        if len(manifest_links) != 1:
                            raise LabError(REF_ERROR)
                        register = self.evidence.data[manifest_links[0]["evidence_id"]]
                        if register["manifest_id"] != output["artifact_manifest_id"]:
                            raise LabError(REF_ERROR)
                        known = {item["artifact_id"] for item in register["artifacts"]}
                        for link in output["artifact_references"]:
                            if link["artifact_id"] is not None and (link["status"] == "resolved") != (link["artifact_id"] in known):
                                raise LabError(REF_ERROR)
                    self.read_events(output, ref)
                else:
                    self.depends(ref, context[0])
                    if all(json_bytes(output) != json_bytes(version) for version in versions if version is not None):
                        raise LabError("FORENSIC_SOURCE_CONFLICT")
        for ref, output in self.evidence.by_kind("manifest"):
            self.check_artifacts(ref, output)
        for kind in ("native-metadata", "pe-metadata", "re-analysis"):
            for ref, output in self.evidence.by_kind(kind):
                self.check()
                parents = self.evidence.parents(ref, "artifact")
                if len(parents) != 1:
                    raise LabError(REF_ERROR)
                record, = parents
                if kind == "re-analysis":
                    if (record["source_id"] != output["artifact_id"] or
                            record["sha256"] != output["binary_sha256"] or
                            output["ghidra"]["binary_sha256"] != record["sha256"]):
                        raise LabError(REF_ERROR)
                elif (output["size_bytes"] != record["size_bytes"] or
                      output["relative_path"].split("/")[-1] != record["relative_path"].split("/")[-1]):
                    raise LabError(REF_ERROR)
                if kind == "pe-metadata" and output["number_of_sections"] != len(output["sections"]):
                    raise LabError("FORENSIC_SOURCE_CONFLICT")
