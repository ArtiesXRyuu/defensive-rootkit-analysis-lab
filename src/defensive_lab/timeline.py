"""Canonical UTC timeline records and a separate untimed inventory."""

from datetime import datetime
from hashlib import sha256

from .contracts import LabError, json_bytes
from .evidence import typed_ref
from .telemetry import canonical_time

VERSION = "0.1.0"
LIMIT = 4096
TYPES = ("event", "observation", "acquisition_context", "processing")
LIMITATION = "Equal timestamps do not establish causal order."


def build_timeline(case_id, observations, evidence_ids):
    records, untimed, seen = [], [], set()
    for item in observations:
        stamp = canonical_time(item["timestamp_utc"]) if item["timestamp_utc"] is not None else None
        refs = sorted(set(typed_ref(ref) for ref in item["evidence_ids"]))
        if not refs or any(ref not in evidence_ids for ref in refs) or item["time_type"] not in TYPES:
            raise LabError("FORENSIC_REFERENCE_INVALID")
        material = [case_id, stamp, item["time_type"], item["category"], item["source"], refs]
        key = "timeline-" + sha256(json_bytes(material)).hexdigest()
        if key in seen:
            raise LabError("DUPLICATE_TIMELINE_RECORD")
        if len(seen) >= LIMIT:
            raise LabError("RESOURCE_LIMIT")
        seen.add(key)
        entry = {**item, "case_id": case_id, "timeline_id": key, "timestamp_utc": stamp, "evidence_ids": refs,
                 "synthetic": True, "limitations": [LIMITATION] if stamp else ["Observation time is unavailable."]}
        (records if stamp else untimed).append(entry)
    records.sort(key=lambda row: (datetime.fromisoformat(row["timestamp_utc"]), row["time_type"],
                                  row["category"], row["timeline_id"]))
    untimed.sort(key=lambda row: row["timeline_id"])
    return {"schema_version": VERSION, "case_id": case_id, "synthetic": True,
            "records": records, "untimed": untimed}
