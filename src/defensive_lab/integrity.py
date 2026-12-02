"""Streaming SHA-256, normalized manifest validation, and deterministic diff."""

import hashlib
import re

from . import __version__
from .contracts import FILE_LIMIT, JSON_LIMIT, SCHEMA_VERSION, LabError, digest, identifier, json_bytes
from .contracts import object_with, path_key, relative_path, strict_json
from .fixture_io import approved_root, read_record, transfer

MAX_ARTIFACTS = 256
TOTAL_BYTES = 64 * 1024 * 1024
MANIFEST_LIMITATION = "This manifest represents an explicit synthetic fixture inventory."
DIFF_LIMITATION = "Changes compare hash and size; renames appear as removal and addition."
ARTIFACT_FIELDS = ("artifact_id", "relative_path", "size_bytes", "sha256", "provenance", "synthetic")
MANIFEST_FIELDS = ("schema_version", "manifest_id", "scope_id", "source", "fixture_label",
                   "synthetic", "artifacts", "limitations", "tool_version")


def hash_file(root, path, *, limit=FILE_LIMIT, configuration="Release"):
    """Hash data from the prevalidated, fixed, read-only native stream."""
    path = relative_path(path)
    sha = hashlib.sha256()
    size = transfer(root, path, sha.update, limit=limit, configuration=configuration)
    return {"relative_path": path, "size_bytes": size, "sha256": sha.hexdigest()}


def artifact_id(scope, path):
    material = (scope + "\0" + path_key(path)).encode("utf-8")
    return "artifact-" + hashlib.sha256(material).hexdigest()


def _provenance(source, label):
    return {"kind": "synthetic_fixture", "source": source, "fixture_label": label}


def _sizes(artifacts):
    sizes = {}
    for item in artifacts:
        old = sizes.setdefault(item["sha256"], item["size_bytes"])
        if old != item["size_bytes"]:
            raise LabError("INCONSISTENT_CONTENT")


def validate_manifest(value):
    code = "INVALID_MANIFEST"
    manifest = object_with(value, MANIFEST_FIELDS, code)
    if manifest["schema_version"] != SCHEMA_VERSION or manifest["synthetic"] is not True:
        raise LabError(code)
    for field in ("manifest_id", "scope_id", "source", "fixture_label"):
        identifier(manifest[field], code)
    version = manifest["tool_version"]
    if type(version) is not str or not re.fullmatch(r"[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}", version):
        raise LabError(code)
    if manifest["limitations"] != [MANIFEST_LIMITATION]:
        raise LabError(code)
    entries = manifest["artifacts"]
    if type(entries) is not list:
        raise LabError(code)
    if len(entries) > MAX_ARTIFACTS:
        raise LabError("RESOURCE_LIMIT")
    paths, ids = set(), set()
    total = 0
    for entry in entries:
        object_with(entry, ARTIFACT_FIELDS, code)
        path = relative_path(entry["relative_path"], code)
        key = path_key(path)
        aid = entry["artifact_id"]
        if type(aid) is not str or not re.fullmatch(r"artifact-[0-9a-f]{64}", aid):
            raise LabError(code)
        if key in paths or aid in ids:
            raise LabError("DUPLICATE_ARTIFACT")
        if aid != artifact_id(manifest["scope_id"], path):
            raise LabError(code)
        paths.add(key)
        ids.add(aid)
        size = entry["size_bytes"]
        if type(size) is not int or not 0 <= size <= FILE_LIMIT:
            raise LabError(code)
        total += size
        if total > TOTAL_BYTES:
            raise LabError("RESOURCE_LIMIT")
        digest(entry["sha256"], code)
        if entry["synthetic"] is not True or entry["provenance"] != _provenance(
            manifest["source"], manifest["fixture_label"]
        ):
            raise LabError(code)
    _sizes(entries)
    return {**manifest, "artifacts": sorted(entries, key=lambda item: path_key(item["relative_path"]))}


def create_manifest(root, paths, *, manifest_id, scope_id, source, fixture_label):
    approved_root(root)
    manifest = validate_manifest({
        "schema_version": SCHEMA_VERSION, "manifest_id": manifest_id, "scope_id": scope_id,
        "source": source, "fixture_label": fixture_label, "synthetic": True,
        "artifacts": [], "limitations": [MANIFEST_LIMITATION], "tool_version": __version__,
    })
    if not paths or len(paths) > MAX_ARTIFACTS:
        raise LabError("RESOURCE_LIMIT")
    chosen = {}
    for path in paths:
        path = relative_path(path)
        key = path_key(path)
        if key in chosen:
            raise LabError("DUPLICATE_ARTIFACT")
        chosen[key] = path
    entries = []
    remaining = TOTAL_BYTES
    for key in sorted(chosen):
        path = chosen[key]
        result = hash_file(root, path, limit=min(remaining, FILE_LIMIT))
        remaining -= result["size_bytes"]
        entries.append({**result, "artifact_id": artifact_id(scope_id, path),
                        "provenance": _provenance(source, fixture_label), "synthetic": True})
    manifest["artifacts"] = entries
    result = validate_manifest(manifest)
    json_bytes(result, JSON_LIMIT)
    return result


def load_manifest(root, filename):
    return validate_manifest(strict_json(read_record(root, filename, JSON_LIMIT)))


def diff_manifests(baseline, current):
    baseline, current = map(validate_manifest, (baseline, current))
    if (baseline["scope_id"], baseline["source"]) != (current["scope_id"], current["source"]):
        raise LabError("INCOMPARABLE_MANIFESTS")
    _sizes([*baseline["artifacts"], *current["artifacts"]])

    def by_path(manifest):
        return {path_key(item["relative_path"]): item for item in manifest["artifacts"]}

    def evidence(item):
        if item is None:
            return None
        return {"size_bytes": item["size_bytes"], "sha256": item["sha256"]}

    left, right = by_path(baseline), by_path(current)
    groups = {name: [] for name in ("added", "modified", "removed", "unchanged")}
    for key in sorted(left.keys() | right.keys()):
        before, after = left.get(key), right.get(key)
        previous, current_content = evidence(before), evidence(after)
        if before is None:
            kind = "added"
        elif after is None:
            kind = "removed"
        else:
            kind = "unchanged" if previous == current_content else "modified"
        item = after or before
        groups[kind].append({"relative_path": item["relative_path"], "artifact_id": item["artifact_id"],
                             "previous": previous, "current": current_content})
    return {
        "schema_version": SCHEMA_VERSION, "baseline_manifest_id": baseline["manifest_id"],
        "current_manifest_id": current["manifest_id"], "scope_id": baseline["scope_id"], **groups,
        "summary": {key: len(rows) for key, rows in groups.items()},
        "limitations": [DIFF_LIMITATION], "tool_version": __version__,
    }
