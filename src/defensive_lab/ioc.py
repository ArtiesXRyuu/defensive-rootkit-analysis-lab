"""Validation and exact matching for synthetic SHA-256 indicators."""

from datetime import datetime
import re

from . import __version__
from .contracts import JSON_LIMIT, SCHEMA_VERSION, LabError, digest, identifier, object_with, strict_json
from .fixture_io import read_record
from .integrity import validate_manifest

MAX_INDICATORS = 256
CONFIDENCES = ("low", "medium", "high")
TYPE = "sha256"
LIMITATIONS = ["Synthetic SHA-256 equality is an observation, not a malware or breach diagnosis.",
               "Confidence is a catalog label, not a probability or accuracy metric."]
CATALOG_FIELDS = ("schema_version", "catalog_id", "synthetic", "indicators")
INDICATOR_FIELDS = ("indicator_id", "type", "value", "confidence", "source",
                    "created_at", "expiry", "provenance", "synthetic")


def utc(value):
    if type(value) is not str or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value):
        raise LabError("INVALID_TIME")
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        raise LabError("INVALID_TIME") from None


def validate_catalog(value):
    code = "INVALID_IOC"
    catalog = object_with(value, CATALOG_FIELDS, code)
    if catalog["schema_version"] != SCHEMA_VERSION or catalog["synthetic"] is not True:
        raise LabError(code)
    identifier(catalog["catalog_id"], code)
    rows = catalog["indicators"]
    if type(rows) is not list:
        raise LabError(code)
    if len(rows) > MAX_INDICATORS:
        raise LabError("RESOURCE_LIMIT")
    by_id, by_value, normalized = set(), set(), []
    for row in rows:
        object_with(row, INDICATOR_FIELDS, code)
        key = identifier(row["indicator_id"], code)
        source = identifier(row["source"], code)
        if row["type"] != TYPE or row["synthetic"] is not True or row["confidence"] not in CONFIDENCES:
            raise LabError(code)
        if row["provenance"] != {"kind": "synthetic_fixture", "source": source}:
            raise LabError(code)
        sha = digest(row["value"], code, normalize=True)
        if utc(row["expiry"]) <= utc(row["created_at"]):
            raise LabError("INVALID_TIME")
        if key in by_id or sha in by_value:
            raise LabError("DUPLICATE_INDICATOR")
        by_id.add(key)
        by_value.add(sha)
        normalized.append({**row, "value": sha})
    return {**catalog, "indicators": sorted(normalized, key=lambda item: item["indicator_id"])}


def load_catalog(root, filename):
    return validate_catalog(strict_json(read_record(root, filename, JSON_LIMIT)))


def match_catalog(manifest, catalog, as_of):
    evaluation = utc(as_of)
    manifest = validate_manifest(manifest)
    catalog = validate_catalog(catalog)
    active = {item["value"]: item for item in catalog["indicators"]
              if utc(item["created_at"]) <= evaluation < utc(item["expiry"])}
    matches = []
    for item in manifest["artifacts"]:
        indicator = active.get(item["sha256"])
        if indicator is None:
            continue
        matches.append({
            "artifact_id": item["artifact_id"], "relative_path": item["relative_path"],
            "indicator_id": indicator["indicator_id"], "indicator_type": TYPE,
            "sha256": item["sha256"], "confidence": indicator["confidence"], "source": indicator["source"],
            "as_of": as_of, "explanation": "Exact equality with an active synthetic SHA-256 indicator.",
            "limitations": list(LIMITATIONS),
        })
    return {
        "schema_version": SCHEMA_VERSION, "manifest_id": manifest["manifest_id"],
        "catalog_id": catalog["catalog_id"], "as_of": as_of, "matches": matches,
        "summary": {"matched": len(matches), "unmatched": len(manifest["artifacts"]) - len(matches)},
        "limitations": list(LIMITATIONS), "tool_version": __version__,
    }
