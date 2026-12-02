"""Compare fictional process-instance tables without opening memory images."""

from .contracts import LabError, strict_json
from .evidence import RECORD_LIMIT, rows
from .fixture_io import read_record
from .forensic_schema import validate
from .telemetry import canonical_time
from .case import MEMORY_STATUS


def compare_memory(value):
    validate("memory-observation.schema.json", value, "INVALID_MEMORY_TABLE")
    left, right = value["tables"]
    if left["snapshot_id"] == right["snapshot_id"] or left["fixture_id"] == right["fixture_id"]:
        raise LabError("INVALID_MEMORY_TABLE")
    times = [canonical_time(table["timestamp_utc"]) for table in (left, right)]
    if any(left[key] != right[key] for key in ("host_id", "session_id")):
        raise LabError("FORENSIC_REFERENCE_INVALID")
    known = set(value["artifact_ids"])
    normalized, observations = [], set()
    for table in (left, right):
        by_pid, instances = {}, set()
        for row in rows(table["processes"], 512):
            pid, instance, key = (row[name] for name in ("process_id", "process_instance_id", "observation_id"))
            if (key in observations or pid in by_pid or (instance is not None and instance in instances)
                    or row["parent_id"] == pid or set(row["artifact_ids"]) - known):
                raise LabError("INVALID_MEMORY_TABLE")
            if instance is not None:
                instances.add(instance)
            observations.add(key)
            by_pid[pid] = row
        normalized.append(by_pid)
    comparison = []
    for pid in sorted(normalized[0].keys() | normalized[1].keys()):
        before, after = (table.get(pid) for table in normalized)
        if before is None or after is None:
            status = "left_only" if after is None else "right_only"
        elif None in (before["process_instance_id"], after["process_instance_id"]):
            status = "ambiguous"
        elif before["process_instance_id"] != after["process_instance_id"]:
            status = "pid_reuse" if times[0] != times[1] else "ambiguous"
        elif any(before[field] != after[field] for field in ("parent_id", "process_name")) or (
                 set(before["artifact_ids"]) != set(after["artifact_ids"])):
            status = "different_observation"
        else:
            status = "consistent"
        comparison.append({"process_id": pid, "status": status,
                           "left_observation": before["observation_id"] if before else None,
                           "right_observation": after["observation_id"] if after else None})
    return {"schema_version": "0.1.0", "synthetic": True, "snapshot_ids": [left["snapshot_id"], right["snapshot_id"]],
            "scope": {"host_id": left["host_id"], "session_id": left["session_id"]},
            "results": comparison, "memory_status": MEMORY_STATUS,
            "limitations": ["The rows are independent authored tables.",
                            "Differences alone do not establish hidden processes or a security finding."]}


def load_memory(root, path):
    if not path.endswith(".json"):
        raise LabError("INVALID_MEMORY_TABLE")
    raw = read_record(root, path, RECORD_LIMIT)
    result = compare_memory(strict_json(raw, limit=RECORD_LIMIT))
    validate("memory-education-result.schema.json", result, "INVALID_MEMORY_TABLE")
    return result
