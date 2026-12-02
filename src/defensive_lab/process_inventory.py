"""Evidence-limited lifecycles and independent synthetic snapshot comparison."""

from collections import defaultdict
from itertools import groupby
import re

from .contracts import LabError, identifier, object_with
from .telemetry import EVENT_LIMIT, EVENT_VERSION, PROCESS_TYPES
from .telemetry import canonical_time, pid, synthetic_source, validate_collection

INVENTORY_LIMITATIONS = ["Lifecycles describe collected observations, not live state.",
                         "Simultaneous observations do not imply causal order."]
SNAPSHOT_LIMITATIONS = ["Comparison uses event evidence available through the snapshot time.",
                       "Disagreement or absence is not a security diagnosis."]
SNAPSHOT_KEYS = ("schema_version", "snapshot_id", "timestamp_utc", "host_id",
                 "session_id", "processes", "source", "provenance", "synthetic")
SNAPSHOT_ROW_KEYS = ("process_id", "parent_id", "process_instance_id", "start_event_id",
                     "start_timestamp_utc")


def instance_id(start_event_id):
    return "process-" + start_event_id


def _process_key(event):
    return event["host_id"], event["session_id"], event["process_id"]


def _start(event):
    return {
        "process_instance_id": instance_id(event["event_id"]),
        "host_id": event["host_id"], "session_id": event["session_id"],
        "process_id": event["process_id"], "parent_id": event["parent_id"],
        "parent_process_instance_id": None, "start_event_id": event["event_id"],
        "stop_event_id": None, "start_timestamp_utc": event["timestamp_utc"],
        "stop_timestamp_utc": None, "lifecycle_status": "missing_stop",
        "relationship_status": "no_parent_declared", "evidence_event_ids": [event["event_id"]],
        "limitations": [],
    }


def _mark_ambiguous(instances, reason, instant):
    for row in instances:
        row["lifecycle_status"] = "ambiguous_lifecycle"
        row.setdefault("_ambiguity_since", instant)
        if reason not in row["limitations"]:
            row["limitations"].append(reason)


def _lifecycles(events):
    active, starts, unpaired = [], [], []
    for instant, batch in groupby(events, key=lambda row: row["timestamp_utc"]):
        batch = list(batch)
        new = [_start(row) for row in batch if row["event_type"] == "process_start"]
        stops = [row for row in batch if row["event_type"] == "process_stop"]
        if new and len(active) + len(new) > 1:
            _mark_ambiguous([*active, *new], "overlapping_pid_instances", instant)
        if len(active) == len(stops) == 1 and not new and active[0]["lifecycle_status"] == "missing_stop":
            row, stop = active.pop(), stops[0]
            row.update(stop_event_id=stop["event_id"], stop_timestamp_utc=instant, lifecycle_status="stopped")
            row["evidence_event_ids"].append(stop["event_id"])
        elif stops:
            if active or new:
                reason = "ambiguous_stop"
                _mark_ambiguous([*active, *new], reason, instant)
            else:
                reason = "missing_start"
            unpaired.extend({
                "event_id": stop["event_id"], "host_id": stop["host_id"],
                "session_id": stop["session_id"], "process_id": stop["process_id"],
                "timestamp_utc": instant, "reason": reason,
            } for stop in stops)
        active.extend(new)
        starts.extend(new)
    for row in active:
        row["limitations"].append("no_unique_stop_observed")
    return starts, unpaired


def _at(row, time):
    start, stop = row["start_timestamp_utc"], row["stop_timestamp_utc"]
    return start <= time and (stop is None or stop >= time)


def _clear(row, time):
    start, stop = row["start_timestamp_utc"], row["stop_timestamp_utc"]
    since = row.get("_ambiguity_since")
    ambiguous = since <= time if since is not None else row["lifecycle_status"] == "ambiguous_lifecycle"
    return start < time and (stop is None or stop > time) and not ambiguous


def _parents(groups):
    for (host, session, _), instances in groups.items():
        for row in instances:
            parent = row["parent_id"]
            if parent is None:
                continue
            if parent == row["process_id"]:
                row["relationship_status"] = "inconsistent_relationship"
                row["limitations"].append("self_parent_pid")
                continue
            time = row["start_timestamp_utc"]
            possible = [candidate for candidate in groups.get((host, session, parent), ())
                        if _at(candidate, time)]
            if not possible:
                row["relationship_status"] = "missing_parent"
                row["limitations"].append("no_parent_candidate_at_child_start")
            elif len(possible) == 1 and _clear(possible[0], time):
                # Strictly earlier start time excludes cycles in all resolved edges.
                row["relationship_status"] = "resolved_parent"
                row["parent_process_instance_id"] = possible[0]["process_instance_id"]
            else:
                row["relationship_status"] = "ambiguous_parent"
                row["limitations"].append("parent_lifecycle_or_time_is_ambiguous")


def _inventory(events):
    by_pid = defaultdict(list)
    for row in events:
        if row["event_type"] in PROCESS_TYPES:
            by_pid[_process_key(row)].append(row)
    groups, unpaired = {}, []
    for key, history in by_pid.items():
        groups[key], stops = _lifecycles(history)
        unpaired.extend(stops)
    _parents(groups)
    instances = [instance for group in groups.values() for instance in group]
    for row in instances:
        row.pop('_ambiguity_since', None)
    instances.sort(key=lambda row: (row["host_id"], row["session_id"], row["process_id"],
                                    row["start_timestamp_utc"], row["start_event_id"]))
    unpaired.sort(key=lambda row: (row["timestamp_utc"], row["host_id"], row["session_id"], row["event_id"]))
    return {"schema_version": EVENT_VERSION, "synthetic": True, "processes": instances,
            "unpaired_stops": unpaired, "limitations": list(INVENTORY_LIMITATIONS)}


def inventory(collection):
    return _inventory(validate_collection(collection))


def validate_snapshot(snapshot):
    code = "INVALID_SNAPSHOT"
    object_with(snapshot, SNAPSHOT_KEYS, code)
    if snapshot["schema_version"] != EVENT_VERSION or type(snapshot["processes"]) is not list:
        raise LabError(code)
    if len(snapshot["processes"]) > EVENT_LIMIT:
        raise LabError("RESOURCE_LIMIT")
    for field in ("snapshot_id", "host_id", "session_id"):
        identifier(snapshot[field], code)
    provenance = synthetic_source(snapshot, code)
    time = canonical_time(snapshot["timestamp_utc"])
    seen_pids, seen_ids, rows = set(), set(), []
    for row in snapshot["processes"]:
        object_with(row, SNAPSHOT_ROW_KEYS, code)
        process = pid(row["process_id"], code)
        parent = pid(row["parent_id"], code, nullable=True)
        if parent == process:
            raise LabError(code)
        start_event = row["start_event_id"]
        if start_event is not None:
            identifier(start_event, code)
        instance = row["process_instance_id"]
        if instance is not None and (type(instance) is not str or
                                     not re.fullmatch(r"process-[A-Za-z0-9][A-Za-z0-9._-]{0,63}", instance)):
            raise LabError(code)
        if instance is not None and start_event is not None and instance != instance_id(start_event):
            raise LabError(code)
        identity = instance if instance is not None else instance_id(start_event) if start_event is not None else None
        start_time = row["start_timestamp_utc"]
        if start_time is not None:
            start_time = canonical_time(start_time)
            if start_time > time:
                raise LabError(code)
        if process in seen_pids or (identity is not None and identity in seen_ids):
            raise LabError("DUPLICATE_SNAPSHOT_PROCESS")
        seen_pids.add(process)
        if identity is not None:
            seen_ids.add(identity)
        rows.append({**row, "start_timestamp_utc": start_time})
    return {**snapshot, "timestamp_utc": time, "provenance": provenance,
            "processes": sorted(rows, key=lambda row: row["process_id"])}


def _snapshot_match(snapshot_row, choices, time, known_id):
    if snapshot_row is None:
        if len(choices) == 1 and _clear(choices[0], time):
            return "event_only", "no_snapshot_row"
        return "uncertain", "event_lifecycle_or_time_is_ambiguous"
    hints = tuple(key for key in ("process_instance_id", "start_event_id", "start_timestamp_utc")
                  if snapshot_row[key] is not None)
    if known_id is not None and (known_id["process_id"] != snapshot_row["process_id"]
                                 or not _at(known_id, time)):
        return "uncertain", "snapshot_identity_conflicts"
    if not choices:
        return "snapshot_only", "no_event_candidate_at_snapshot_time"
    if not hints:
        return "uncertain", "snapshot_lacks_instance_evidence"
    if len(choices) != 1 or not _clear(choices[0], time):
        return "uncertain", "event_lifecycle_or_time_is_ambiguous"
    candidate = choices[0]
    if any(snapshot_row[key] != candidate[key] for key in hints):
        return "uncertain", "snapshot_identity_conflicts"
    if snapshot_row["parent_id"] is not None and candidate["parent_id"] is not None:
        if snapshot_row["parent_id"] != candidate["parent_id"]:
            return "uncertain", "parent_observations_conflict"
    return "both", "matching_instance_observations"


def compare_snapshot(collection, raw_snapshot):
    events = validate_collection(collection)
    snapshot = validate_snapshot(raw_snapshot)
    host, session, time = (snapshot[k] for k in ("host_id", "session_id", "timestamp_utc"))
    context = [row for row in events if row["host_id"] == host and row["session_id"] == session]
    if any(row["provenance"]["fixture_id"] == snapshot["provenance"]["fixture_id"] for row in context):
        raise LabError("INVALID_SNAPSHOT")
    # Later stops must not retrospectively affect uncertainty at the snapshot time.
    prior = _inventory(row for row in context if row["timestamp_utc"] <= time)
    possible = defaultdict(list)
    identities = {row["process_instance_id"]: row for row in prior["processes"]}
    for row in prior["processes"]:
        if _at(row, time):
            possible[row["process_id"]].append(row)
    separate = {record["process_id"]: record for record in snapshot["processes"]}
    groups = {key: [] for key in ("both", "event_only", "snapshot_only", "uncertain")}
    for process in sorted(possible.keys() | separate.keys()):
        choices, record = possible.get(process, []), separate.get(process)
        claimed = None
        if record is not None:
            claimed = record["process_instance_id"]
            if claimed is None and record["start_event_id"] is not None:
                claimed = instance_id(record["start_event_id"])
        group, reason = _snapshot_match(record, choices, time, identities.get(claimed))
        groups[group].append({
            "process_id": process, "event_instance_ids": [row["process_instance_id"] for row in choices],
            "snapshot_process": record, "reason": reason,
        })
    return {
        "schema_version": EVENT_VERSION, "synthetic": True, "snapshot_id": snapshot["snapshot_id"],
        "host_id": host, "session_id": session, "timestamp_utc": time, **groups,
        "summary": {group: len(rows) for group, rows in groups.items()},
        "limitations": list(SNAPSHOT_LIMITATIONS),
    }
