"""Produce and independently verify a bounded offline report package."""

from hashlib import sha256
from importlib.metadata import version

from .case import MEMORY_STATUS, History, OPERATIONS, prepare
from .contracts import LabError, json_bytes, strict_json
from .evidence import CASE_LIMIT, deadline
from .forensic_schema import validate
from .report_html import render
from .report_store import FILES, output_directory, read_output, write_output
from .telemetry import canonical_time
from .timeline import build_timeline

METHOD = [
    {"id": "NIST SP 800-61 Rev. 3", "url": "https://csrc.nist.gov/pubs/sp/800/61/r3/final",
     "role": "Incident response considerations and risk management context."},
    {"id": "NIST SP 800-86", "url": "https://csrc.nist.gov/pubs/sp/800/86/final",
     "role": "Collection, examination, analysis and reporting concepts."},
]
SCHEMAS = {"case-manifest.json": ("forensic-case-manifest.schema.json", "0.2.0"),
           "timeline.json": ("timeline.schema.json", "0.1.0"),
           "report.json": ("report.schema.json", "0.2.0"),
           "report.html": (None, None)}


def hash_bytes(payload):
    return sha256(payload).hexdigest()


def execution_timeline(history, graph):
    records = []
    case_refs = sorted(key for key, row in graph.items()
                       if row["type"] == "case")
    for item in history.items:
        ref = item["object_id"]
        records.append({"timestamp_utc": item["timestamp_utc"], "time_type": "processing",
                        "category": item["operation_type"], "source": item["operation_id"],
                        "evidence_ids": [ref] if ref in graph else case_refs,
                        "description": item["description"]})
    return build_timeline(history.case_id, records, graph)


def make_model(case, timeline, analysis, metrics, history):
    observed, inferences = [], []
    for finding in analysis.findings:
        info = finding["finding"]
        refs = finding["resolved_evidence_ids"]
        identifier = "observation-" + info["finding_id"].removeprefix("finding-")
        observed.append({"observation_id": identifier, "description": "Imported rule " + info["rule_id"]
                         + " produced a positive classroom result.", "evidence_ids": refs})
        inferences.append({"observation_ids": [identifier], "evidence_ids": refs,
                           "rationale": info["explanation"], "limitations": info["limitations"]})
    if not observed:
        observed = [{"observation_id": "observation-no-imported-finding",
                     "description": "No verified positive finding was imported for this case.",
                     "evidence_ids": [f"case:{case['case_id']}"]}]
    limitations = sorted({*case["limitations"], "The report covers authored classroom observations.",
                          "Digest consistency does not establish historical authenticity."})
    if metrics["missing_sources"]:
        limitations.append("Some declared sources were unavailable or unverified.")
    execution = {"generated_at": history.items[-1]["timestamp_utc"], "operation_history": history.items,
                 "timeline": execution_timeline(history, analysis.graph)}
    tools = {"forensic_cli": "0.1.0", "native_reader": "0.1.0", "jsonschema": version("jsonschema")}
    for _, output in analysis.evidence.by_kind("detection"):
        tools[output["engine"]] = output["engine_version"]
    for _, output in analysis.evidence.by_kind("re-analysis"):
        tools.update({key: output["tool_versions"][key] for key in ("ghidra", "jdk")})
    canonical = {"case": case, "timeline": timeline, "findings": analysis.findings, "attack": analysis.attack,
                 "observations": observed, "inferences": inferences, "limitations": limitations,
                 "recommendations": ["Preserve the verified package alongside the synthetic input manifest.",
                                     "Review unresolved observations using approved classroom sources."],
                 "metrics": metrics, "tool_versions": tools,
                 "memory_education": MEMORY_STATUS, "methodology": METHOD}
    return {"schema_version": "0.2.0", "case_id": case["case_id"], "synthetic": True,
            "status": case["status"], "integrity_verification": "input_digests_rechecked",
            "canonical": canonical, "execution": execution}


def assert_links(report):
    canonical = report["canonical"]
    case = canonical["case"]
    cid = report["case_id"]
    entries = {row["evidence_id"]: row for row in case["evidence"]}
    registry = {row["evidence_id"]: row for row in case["evidence_registry"]}
    if (case["case_id"] != cid or case["status"] != report["status"]
            or canonical["timeline"]["case_id"] != cid or report["execution"]["timeline"]["case_id"] != cid
            or len(entries) != len(case["evidence"]) or len(registry) != len(case["evidence_registry"])):
        raise LabError("INVALID_REPORT_PACKAGE")
    for key, entry in entries.items():
        if (entry["case_id"] != cid or key not in registry
                or any(entry[field] != registry[key][field] for field in ("integrity_status", "source_evidence_ids"))):
            raise LabError("INVALID_REPORT_PACKAGE")
    # The graph can carry 4,096 nodes, so validate without recursive traversal.
    children = {key: [] for key in registry}
    pending = {}
    for key, row in registry.items():
        parents = row["source_evidence_ids"]
        pending[key] = len(parents)
        for parent in parents:
            if parent not in children:
                raise LabError("INVALID_REPORT_PACKAGE")
            children[parent].append(key)
    ready = [key for key, count in pending.items() if count == 0]
    count = 0
    while ready:
        count += 1
        for child in children[ready.pop()]:
            pending[child] -= 1
            if not pending[child]:
                ready.append(child)
    if count != len(registry):
        raise LabError("INVALID_REPORT_PACKAGE")

    def linked(refs, *, verified=False):
        if not refs or any(key not in registry or (verified and registry[key]["integrity_status"] != "verified")
                           for key in refs):
            raise LabError("INVALID_REPORT_PACKAGE")

    for timeline in (canonical["timeline"], report["execution"]["timeline"]):
        reconstructed = [
            {k: row[k] for k in ("timestamp_utc", "time_type", "category", "source", "evidence_ids", "description")}
            for row in (*timeline["records"], *timeline["untimed"])]
        if build_timeline(cid, reconstructed, registry) != timeline:
            raise LabError("INVALID_REPORT_PACKAGE")
    seen = {}
    for row in canonical["findings"]:
        keys, finding = row["resolved_evidence_ids"], row["finding"]
        linked([*keys, row["source_evidence_id"]], verified=True)
        if row["case_id"] != cid or finding["finding_id"] in seen:
            raise LabError("INVALID_REPORT_PACKAGE")
        if finding["schema_version"] == "0.3.0":
            if finding["case_id"] != cid or set(finding["evidence_ids"]) != set(keys):
                raise LabError("INVALID_REPORT_PACKAGE")
        else:
            for raw in finding["evidence_ids"]:
                if not {f"event:{raw}", f"artifact:{raw}", f"artifact-alias:{raw}"} & set(keys):
                    raise LabError("INVALID_REPORT_PACKAGE")
        seen[finding["finding_id"]] = finding
    for mapping in canonical["attack"]:
        target = seen.get(mapping["related_finding_id"])
        linked(mapping["evidence_ids"], verified=True)
        if (target is None or target.get("attack_technique") != mapping["technique_id"]
                or target["evidence_ids"] != mapping["evidence_ids"]):
            raise LabError("INVALID_REPORT_PACKAGE")
    observation_ids = {}
    for row in canonical["observations"]:
        linked(row["evidence_ids"], verified=True)
        if row["observation_id"] in observation_ids:
            raise LabError("INVALID_REPORT_PACKAGE")
        observation_ids[row["observation_id"]] = set(row["evidence_ids"])
    for row in canonical["inferences"]:
        linked(row["evidence_ids"], verified=True)
        if (not set(row["observation_ids"]) <= observation_ids.keys()
                or not set(row["evidence_ids"]) <= set().union(*(observation_ids[key] for key in row["observation_ids"]))):
            raise LabError("INVALID_REPORT_PACKAGE")
    for history, provenance in ((case["operation_history"], "synthetic_history_fixture"),
                                (report["execution"]["operation_history"], "actual_execution")):
        previous = ""
        for sequence, row in enumerate(history, 1):
            stamp = canonical_time(row["timestamp_utc"])
            if (row["sequence"] != sequence or row["case_id"] != cid or row["actor"] != case["analyst"]
                    or row["provenance"] != provenance or row["operation_type"] not in OPERATIONS
                    or stamp != row["timestamp_utc"] or stamp < previous
                    or (row["object_id"] != cid and row["object_id"] not in registry)):
                raise LabError("INVALID_REPORT_PACKAGE")
            previous = stamp


def packaged_payloads(case, timeline, report, *, html_limit=CASE_LIMIT, confidence=True):
    for filename, value in (("case-manifest.json", case), ("timeline.json", timeline), ("report.json", report)):
        validate(SCHEMAS[filename][0], value, "INVALID_REPORT_PACKAGE")
    assert_links(report)
    html = render(report, html_limit, confidence=confidence)
    return {"case-manifest.json": json_bytes(case, CASE_LIMIT), "timeline.json": json_bytes(timeline, CASE_LIMIT),
            "report.json": json_bytes(report, CASE_LIMIT), "report.html": html}


def artifacts(payloads, case_id):
    return [{"relative_filename": filename, "size_bytes": len(raw), "sha256": hash_bytes(raw),
             "artifact_type": "html_report" if filename.endswith(".html") else filename.removesuffix(".json"),
             "schema_version": SCHEMAS[filename][1], "case_id": case_id, "generation_status": "complete"}
            for filename, raw in payloads.items()]


def case_report(root, path, destination, package, *, check=None):
    check = deadline() if check is None else check
    prepared = prepare(root, path, check)
    case, timeline, analysis, metrics, history = prepared
    report = make_model(*prepared)
    payloads = packaged_payloads(case, timeline, report)
    check()
    with output_directory(destination, package, create=True) as folder:
        for filename, raw in payloads.items():
            check()
            write_output(folder, filename, raw)
        for filename, raw in payloads.items():
            check()
            if hash_bytes(read_output(folder, filename, CASE_LIMIT)) != hash_bytes(raw):
                raise LabError("REPORT_HASH_MISMATCH", 4)
        metadata = {"schema_version": "0.1.0", "case_id": case["case_id"], "synthetic": True,
                    "status": "complete", "files": artifacts(payloads, case["case_id"]),
                    "operation": history.add("report_generated", case["case_id"],
                                             "Wrote and checked the four report payloads.",
                                             output_hash=hash_bytes(payloads["report.json"]))}
        validate("report-manifest.schema.json", metadata, "INVALID_REPORT_PACKAGE")
        check()
        write_output(folder, FILES[-1], json_bytes(metadata, CASE_LIMIT))
    return {"schema_version": "0.1.0", "case_id": case["case_id"], "case_status": case["status"],
            "package": package, "status": "written", "metrics": metrics, "files": metadata["files"]}


def report_verify(root, package):
    check = deadline()
    with output_directory(root, package) as folder:
        index_bytes = read_output(folder, FILES[-1], CASE_LIMIT)
        index = strict_json(index_bytes, limit=CASE_LIMIT)
        validate("report-manifest.schema.json", index, "INVALID_REPORT_PACKAGE")
        actual = {}
        for name in FILES[:-1]:
            check()
            actual[name] = read_output(folder, name, CASE_LIMIT)
        if artifacts(actual, index["case_id"]) != index["files"]:
            raise LabError("REPORT_HASH_MISMATCH")
        case, timeline, report = (strict_json(actual[name], limit=CASE_LIMIT) for name in FILES[:3])
        validate("report.schema.json", report, "INVALID_REPORT_PACKAGE")
        if (index["case_id"] != report.get("case_id") or
                report.get("canonical", {}).get("case") != case or
                report.get("canonical", {}).get("timeline") != timeline):
            raise LabError("INVALID_REPORT_PACKAGE")
        expected = packaged_payloads(case, timeline, report)
        if expected != actual and {**expected, "report.html": render(report, CASE_LIMIT, confidence=False)} != actual:
            raise LabError("INVALID_REPORT_PACKAGE")
        reports = report["execution"]["operation_history"]
        operation = index["operation"]
        if (operation["case_id"] != report["case_id"] or operation["actor"] != case["analyst"]
                or operation["object_id"] != report["case_id"] or operation["provenance"] != "actual_execution"
                or operation["operation_type"] != "report_generated"
                or operation["sequence"] != len(reports) + 1
                or operation["timestamp_utc"] < reports[-1]["timestamp_utc"]
                or operation["output_sha256"] != hash_bytes(actual["report.json"])):
            raise LabError("INVALID_REPORT_PACKAGE")
        history = History(index["case_id"], case["analyst"])
        history.items = [*reports, operation]
        verification = history.add("report_verified", index["case_id"], "Verified the package and its report model.",
                                   input_hash=hash_bytes(index_bytes), output_hash=hash_bytes(actual["report.json"]))
        check()
    return {"schema_version": "0.1.0", "case_id": index["case_id"], "status": "verified",
            "verification": verification, "files": index["files"]}
