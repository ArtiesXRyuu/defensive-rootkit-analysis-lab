"""Bounded normalization for explicitly synthetic JSONL and CSV observations."""

import csv
from datetime import datetime, timezone
import re
import unicodedata

from .contracts import JSON_LIMIT, OUTPUT_LIMIT, LabError, identifier, object_with, strict_json
from .fixture_io import read_record

EVENT_VERSION = "0.2.0"
EVENT_LIMIT = 2000
LINE_LIMIT = 16 * 1024
CSV_FIELD_LIMIT = 512
MAX_PID = 2**32 - 1
SOURCE = "lab-synthetic"
PROCESS_TYPES = ("process_start", "process_stop")
FILE_TYPES = ("file_created", "file_modified", "file_deleted")
EVENT_TYPES = PROCESS_TYPES + FILE_TYPES
RAW_KEYS = ("schema_version", "event_id", "timestamp_utc", "host_id", "session_id", "event_type",
            "process_id", "parent_id", "artifact_id", "source", "synthetic", "provenance", "label")
CSV_KEYS = tuple(key for key in RAW_KEYS if key != "provenance") + ("fixture_id",)
COLLECTION_KEYS = ("schema_version", "synthetic", "events", "artifact_manifest_id",
                   "artifact_references", "limitations")
COLLECTION_LIMITATIONS = ["Synthetic observations only.", "Equal timestamps do not establish causality."]


def canonical_time(value):
    pattern = (r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
               r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])")
    if type(value) is not str or not re.fullmatch(pattern, value) or value.endswith("-00:00"):
        raise LabError("INVALID_TIME")
    try:
        moment = datetime.fromisoformat(value).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise LabError("INVALID_TIME") from None
    return moment.isoformat(timespec="microseconds").removesuffix("+00:00") + "Z"


def pid(value, code="INVALID_EVENT", *, nullable=False):
    if value is None and nullable:
        return None
    if type(value) is not int or not 1 <= value <= MAX_PID:
        raise LabError(code)
    return value


def synthetic_source(obj, code):
    if obj["source"] != SOURCE or obj["synthetic"] is not True:
        raise LabError(code)
    provenance = object_with(obj["provenance"], ("kind", "fixture_id"), code)
    if provenance["kind"] != "synthetic_fixture":
        raise LabError(code)
    return {"kind": "synthetic_fixture", "fixture_id": identifier(provenance["fixture_id"], code)}


def event_record(raw):
    code = "INVALID_EVENT"
    object_with(raw, RAW_KEYS, code)
    if raw["schema_version"] != EVENT_VERSION or raw["event_type"] not in EVENT_TYPES:
        raise LabError(code)
    for field in ("event_id", "host_id", "session_id"):
        identifier(raw[field], code)
    provenance = synthetic_source(raw, code)
    event_type = raw["event_type"]
    pid(raw["process_id"], code, nullable=event_type in FILE_TYPES)
    pid(raw["parent_id"], code, nullable=True)
    if event_type != "process_start" and raw["parent_id"] is not None:
        raise LabError(code)
    artifact = raw["artifact_id"]
    if artifact is not None and (event_type not in FILE_TYPES or type(artifact) is not str
                                 or not re.fullmatch(r"artifact-[0-9a-f]{64}", artifact)):
        raise LabError(code)
    label = raw["label"]
    if label is not None and (type(label) is not str or not 1 <= len(label) <= 96
                              or unicodedata.normalize("NFC", label) != label
                              or any(not (ch.isalnum() or ch in " ._-") for ch in label)):
        raise LabError(code)
    limitations = []
    if event_type in FILE_TYPES and artifact is None:
        limitations.append("missing_artifact_reference")
    if event_type in FILE_TYPES and raw["process_id"] is None:
        limitations.append("missing_process_reference")
    return {**raw, "timestamp_utc": canonical_time(raw["timestamp_utc"]),
            "provenance": provenance, "limitations": limitations}


def bounded_json(data, limit=JSON_LIMIT):
    if len(data) > limit:
        raise LabError("RESOURCE_LIMIT")
    depth, quoted, escaped = 0, False, False
    for byte in data:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
        elif byte == 34:
            quoted = True
        elif byte in (91, 123):
            depth += 1
            if depth > 16:
                raise LabError("RESOURCE_LIMIT")
        elif byte in (93, 125):
            depth -= 1
            if depth < 0:
                raise LabError("INVALID_JSON")
    return strict_json(data, limit=limit)


def _lines(data, code="INVALID_JSON"):
    if len(data) > JSON_LIMIT:
        raise LabError("RESOURCE_LIMIT")
    if data.startswith(b"\xef\xbb\xbf"):
        raise LabError(code)
    if not data:
        return
    if data.endswith(b"\r"):
        raise LabError(code)
    lines = data.split(b"\n", EVENT_LIMIT + 2)
    if lines[-1] == b"":
        lines.pop()
    for line in lines:
        if len(line) > LINE_LIMIT:
            raise LabError("RESOURCE_LIMIT")
        line = line.removesuffix(b"\r")
        if not line.strip() or b"\r" in line:
            raise LabError(code)
        yield line


def _csv_row(line):
    try:
        row = next(csv.reader([line.decode("utf-8")], strict=True))
    except (UnicodeError, csv.Error, StopIteration):
        raise LabError("INVALID_CSV") from None
    if any(len(field.encode("utf-8")) > CSV_FIELD_LIMIT for field in row):
        raise LabError("RESOURCE_LIMIT")
    return row


def _csv_records(data):
    lines = iter(_lines(data, "INVALID_CSV"))
    header = next(lines, None)
    if header is None:
        raise LabError("INVALID_CSV")
    names = _csv_row(header)
    if len(names) != len(CSV_KEYS) or set(names) != set(CSV_KEYS):
        raise LabError("INVALID_CSV")
    for line in lines:
        values = _csv_row(line)
        if len(values) != len(names):
            raise LabError("INVALID_CSV")
        row = dict(zip(names, values))
        for key in ("process_id", "parent_id"):
            value = row[key]
            if value and not re.fullmatch(r"[1-9][0-9]{0,9}", value):
                raise LabError("INVALID_CSV")
            row[key] = int(value) if value else None
        for key in ("artifact_id", "label"):
            row[key] = row[key] or None
        if row["synthetic"] not in ("true", "false"):
            raise LabError("INVALID_CSV")
        row["synthetic"] = row["synthetic"] == "true"
        row["provenance"] = {"kind": "synthetic_fixture", "fixture_id": row.pop("fixture_id")}
        yield row


def sort_key(event):
    return event["timestamp_utc"], event["host_id"], event["session_id"], event["event_id"]


def _unique(records):
    result = {}
    for index, event in enumerate(records):
        if index >= EVENT_LIMIT:
            raise LabError("RESOURCE_LIMIT")
        event_id = event["event_id"]
        if event_id in result:
            code = "DUPLICATE_EVENT" if event == result[event_id] else "CONFLICTING_EVENT"
            raise LabError(code)
        result[event_id] = event
    return sorted(result.values(), key=sort_key)


def normalize(data, input_format, manifest=None):
    if input_format == "jsonl":
        raw = (bounded_json(line, LINE_LIMIT) for line in _lines(data))
    elif input_format == "csv":
        raw = _csv_records(data)
    else:
        raise LabError("INVALID_ARGUMENTS", 2)
    events = _unique(event_record(item) for item in raw)
    if manifest is not None:
        from .integrity import validate_manifest

        manifest = validate_manifest(manifest)
    known = {entry["artifact_id"] for entry in manifest["artifacts"]} if manifest is not None else set()
    refs = []
    for event in events:
        if event["event_type"] not in FILE_TYPES:
            continue
        artifact = event["artifact_id"]
        status = ("missing_reference" if artifact is None else "manifest_not_supplied" if manifest is None
                  else "resolved" if artifact in known else "unresolved")
        refs.append({"event_id": event["event_id"], "artifact_id": artifact, "status": status})
    return {"schema_version": EVENT_VERSION, "synthetic": True, "events": events,
            "artifact_manifest_id": manifest["manifest_id"] if manifest is not None else None,
            "artifact_references": refs, "limitations": list(COLLECTION_LIMITATIONS)}


def validate_collection(value):
    code = "INVALID_COLLECTION"
    object_with(value, COLLECTION_KEYS, code)
    if (value["schema_version"] != EVENT_VERSION or value["synthetic"] is not True
            or value["limitations"] != COLLECTION_LIMITATIONS or type(value["events"]) is not list):
        raise LabError(code)
    if len(value["events"]) > EVENT_LIMIT:
        raise LabError("RESOURCE_LIMIT")

    def checked(item):
        object_with(item, (*RAW_KEYS, "limitations"), code)
        canonical = event_record({key: item[key] for key in RAW_KEYS})
        if canonical != item:
            raise LabError(code)
        return canonical

    events = _unique(checked(item) for item in value["events"])
    ref_events = [event for event in events if event["event_type"] in FILE_TYPES]
    refs = value["artifact_references"]
    if type(refs) is not list or len(refs) != len(ref_events):
        raise LabError(code)
    manifest = value["artifact_manifest_id"]
    if manifest is not None:
        identifier(manifest, code)
    for event, ref in zip(ref_events, refs):
        object_with(ref, ("event_id", "artifact_id", "status"), code)
        if ref["event_id"] != event["event_id"] or ref["artifact_id"] != event["artifact_id"]:
            raise LabError(code)
        allowed = (("missing_reference",) if event["artifact_id"] is None
                   else ("manifest_not_supplied",) if manifest is None else ("resolved", "unresolved"))
        if ref["status"] not in allowed:
            raise LabError(code)
    if events != value["events"]:
        raise LabError(code)
    return events


def load_collection(root, filename):
    return bounded_json(read_record(root, filename, OUTPUT_LIMIT), OUTPUT_LIMIT)
