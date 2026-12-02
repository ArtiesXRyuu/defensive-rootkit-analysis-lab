"""Read bounded case evidence through the existing handle-based native bridge."""

from hashlib import sha256
from pathlib import Path
import re
from time import monotonic

from .deadline import remaining
from .contracts import FILE_LIMIT, LabError, digest, identifier, object_with, relative_path, strict_json
from .fixture_io import read_record
from .integrity import hash_file
from .telemetry import canonical_time

CASE_LIMIT = 4 * 1024**2
RECORD_LIMIT = 2 * 1024**2
TOTAL_LIMIT = 64 * 1024**2
FILE_COUNT = 128
EVIDENCE_COUNT = 4096
KINDS = ("artifact", "native-metadata", "pe-metadata", "manifest", "manifest-diff", "ioc", "events",
         "inventory", "snapshot", "detection", "correlation-input", "correlation", "attack", "re-analysis")
ENTRY_KEYS = ("evidence_id", "kind", "source_id", "relative_path", "size_bytes", "sha256", "availability",
              "source_evidence_ids", "timestamp_utc", "acquisition_context", "provenance", "limitations")
CASE_ERROR = "INVALID_FORENSIC_CASE"
REF_ERROR = "FORENSIC_REFERENCE_INVALID"
SENSITIVE_PATH = re.compile(r"(?i)(?:\b[A-Z]:[/\\]|file:/+|\\\\[^\s]+|/(?:Users|home)/)")


def fields(value, keys, code=CASE_ERROR):
    return object_with(value, keys, code)


def text(value, limit=240):
    if (type(value) is not str or not 0 < len(value) <= limit or
            any(ord(char) < 32 or 0xd800 <= ord(char) <= 0xdfff for char in value) or
            SENSITIVE_PATH.search(value)):
        raise LabError(CASE_ERROR)
    return value


def rows(value, maximum):
    if type(value) is not list:
        raise LabError(CASE_ERROR)
    if len(value) > maximum:
        raise LabError("RESOURCE_LIMIT")
    return value


def typed_ref(value):
    if type(value) is not str or not re.fullmatch(r"[a-z][a-z-]{0,23}:[A-Za-z0-9][A-Za-z0-9._-]{0,79}", value):
        raise LabError(REF_ERROR)
    return value


def deadline(seconds=15):
    end = monotonic() + remaining(seconds)

    def check():
        if monotonic() >= end:
            raise LabError("FORENSIC_TIMEOUT", 4)
    return check


class Evidence:
    def __init__(self, root, case, check):
        self.root, self.case, self.check = root, case, check
        self.entries, self.data = {}, {}
        self.registered = []
        self.verified = []
        self.remaining = TOTAL_LIMIT
        paths = set()
        for entry in rows(case["evidence"], FILE_COUNT):
            item = fields(entry, ENTRY_KEYS)
            kind, source = item["kind"], item["source_id"]
            if kind not in KINDS or type(source) is not str:
                raise LabError(CASE_ERROR)
            if kind == "artifact":
                if not re.fullmatch(r"artifact-[a-f0-9]{64}", source):
                    raise LabError(CASE_ERROR)
            else:
                identifier(source, CASE_ERROR)
            ref = typed_ref(item["evidence_id"])
            if ref != f"{kind}:{source}" or ref in self.entries:
                raise LabError(REF_ERROR)
            availability = item["availability"]
            if availability not in ("available", "unavailable", "unverified"):
                raise LabError(CASE_ERROR)
            provenance = item["provenance"]
            allowed = ("authored_fixture", "self_compiled") if kind == "artifact" else ("imported_analysis",)
            if provenance not in allowed:
                raise LabError(CASE_ERROR)
            parents = [typed_ref(parent) for parent in rows(item["source_evidence_ids"], 32)]
            if len(set(parents)) != len(parents) or (kind == "artifact" and parents):
                raise LabError(REF_ERROR)
            stamp = canonical_time(item["timestamp_utc"]) if item["timestamp_utc"] is not None else None
            path, size, expected = (item[field] for field in ("relative_path", "size_bytes", "sha256"))
            if availability == "available":
                relative_path(path)
                if path.casefold() in paths or type(size) is not int or not 0 <= size <= FILE_LIMIT:
                    raise LabError(CASE_ERROR)
                if kind != "artifact" and size > RECORD_LIMIT:
                    raise LabError("RESOURCE_LIMIT")
                digest(expected, CASE_ERROR)
                paths.add(path.casefold())
            elif (path, size, expected) != (None, None, None):
                raise LabError(CASE_ERROR)
            reported = {**item, "timestamp_utc": stamp, "source_evidence_ids": sorted(parents),
                        "source": source, "case_id": case["case_id"], "analyst": case["analyst"], "synthetic": True,
                        "schema_version": "0.2.0", "integrity_status": availability,
                        "acquisition_context": text(item["acquisition_context"]),
                        "limitations": sorted(text(value) for value in rows(item["limitations"], 8))}
            self.entries[ref] = reported
        if not self.entries:
            raise LabError(CASE_ERROR)
        self.check_graph()

    def check_graph(self):
        visited, visiting = set(), set()

        def visit(ref):
            if ref not in self.entries or ref in visiting:
                raise LabError(REF_ERROR)
            if ref in visited:
                return
            visiting.add(ref)
            entry = self.entries[ref]
            for parent in entry["source_evidence_ids"]:
                visit(parent)
                if entry["availability"] == "available" and self.entries[parent]["availability"] != "available":
                    raise LabError(REF_ERROR)
            visiting.remove(ref)
            visited.add(ref)

        for ref in sorted(self.entries):
            visit(ref)

    def load(self):
        for ref, item in sorted(self.entries.items()):
            self.check()
            self.registered.append(ref)
            if item["availability"] != "available":
                continue
            path = item["relative_path"]
            limit = FILE_LIMIT if item["kind"] == "artifact" else RECORD_LIMIT
            raw = read_record(self.root, path, min(limit, self.remaining))
            actual = sha256(raw).hexdigest()
            if (len(raw), actual) != (item["size_bytes"], item["sha256"]):
                raise LabError("EVIDENCE_HASH_MISMATCH")
            self.remaining -= len(raw)
            item["integrity_status"] = "verified"
            self.verified.append(ref)
            if item["kind"] != "artifact":
                self.data[ref] = strict_json(raw, limit=RECORD_LIMIT)

    def by_kind(self, kind):
        return [(ref, self.data[ref]) for ref in sorted(self.data) if self.entries[ref]["kind"] == kind]

    def parents(self, ref, kind):
        return [self.entries[key] for key in self.entries[ref]["source_evidence_ids"]
                if self.entries[key]["kind"] == kind and self.entries[key]["integrity_status"] == "verified"]

    def verify_again(self):
        remaining = TOTAL_LIMIT
        for ref in self.verified:
            self.check()
            row = self.entries[ref]
            result = hash_file(self.root, row["relative_path"], limit=min(FILE_LIMIT, remaining))
            remaining -= result["size_bytes"]
            if (result["size_bytes"], result["sha256"]) != (row["size_bytes"], row["sha256"]):
                raise LabError("EVIDENCE_HASH_MISMATCH", 4)
        self.check()
