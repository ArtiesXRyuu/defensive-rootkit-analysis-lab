"""Stage only the authorized synthetic records from this repository and prior runs."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import stat
import sys
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CASE_ID = "integration-classroom-case"
STAMP = "2026-01-02T00:06:30Z"
SCOPE = [{"host_id": "classroom-host", "session_id": "classroom-session"}]


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode()


def stage(root, variant="complete"):
    base = Path(tempfile.gettempdir()).resolve()
    if root.parent != base or not re.fullmatch(r"defensive-lab-part04-forensic-[a-z0-9_-]{1,40}", root.name):
        raise ValueError("INVALID_STAGING_PATH")
    if (not root.is_dir() or root.resolve() != root or root.is_symlink()
            or getattr(root.lstat(), "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or any(root.iterdir())):
        raise ValueError("STAGING_NOT_EMPTY")
    records = []

    def add(kind, source, name, raw, *, parents=(), input_type="imported_analysis", stamp=None):
        ref = f"{kind}:{source}"
        if name is not None:
            location = root / name
            location.parent.mkdir(exist_ok=True)
            with location.open("xb") as stream:
                stream.write(raw)
        records.append({"evidence_id": ref, "kind": kind, "source_id": source, "relative_path": name,
                        "size_bytes": len(raw) if raw is not None else None,
                        "sha256": sha256(raw).hexdigest() if raw is not None else None,
                        "availability": "available" if raw is not None else "unavailable",
                        "source_evidence_ids": list(parents), "timestamp_utc": stamp,
                        "acquisition_context": "Staged an authored classroom file or its traceable local result.",
                        "provenance": input_type, "limitations": ["Synthetic classroom scope."]})
        return ref

    if variant == "complete":
        prior = ROOT / "build/part07"
        raw = (prior / "actual-case.json").read_bytes()
        previous = json.loads(raw)
        sources = previous["sources"]
        original, current = (sources["manifests"][name]["artifacts"][0] for name in ("baseline", "current"))
        before = b"An original classroom worksheet.\n"
        after = b"LAB SYNTHETIC FIXTURE\nLAB_TRAINING_AMBER classroom worksheet revision.\n"
        if (sha256(before).hexdigest(), sha256(after).hexdigest()) != (original["sha256"], current["sha256"]):
            raise ValueError("SOURCE_DIGEST_MISMATCH")
        baseline = add("artifact", "artifact-" + sha256(before).hexdigest(), "baseline/classroom.txt", before,
                       input_type="authored_fixture")
        primary = add("artifact", current["artifact_id"], "current/classroom.txt", after,
                      input_type="authored_fixture", stamp=STAMP)
        context = add("correlation-input", "part07-context", "correlation-input.json", raw, parents=(baseline, primary))
        for side, parent in (("baseline", baseline), ("current", primary)):
            add("manifest", side + "-report", side + "-manifest.json", json_bytes(sources["manifests"][side]),
                parents=(parent,))
        for kind, payload in (("manifest-diff", sources["manifests"]["diff"]), ("events", sources["events"]),
                              ("ioc", sources["ioc"]["result"]), ("inventory", sources["inventory"]),
                              ("snapshot", sources["snapshot"]["comparison"])):
            add(kind, kind + "-report", kind + ".json", json_bytes(payload), parents=(context,))
        for result in sources["detections"]:
            engine = result["result"]["engine"]
            add("detection", engine + "-report", engine + ".json", json_bytes(result["result"]), parents=(context,))
        correlation = add("correlation", "part07-result", "correlation.json",
                          (prior / "C01-C02-C03-correlation.json").read_bytes(), parents=(context,))
        add("attack", "part07-attack", "attack.json", (prior / "C02-attack-mapping.json").read_bytes(),
            parents=(correlation,))
        re_bytes = (ROOT / "evidence/re/worksheet-release.json").read_bytes()
        re_result = json.loads(re_bytes)
        manifest = json.loads((ROOT / "tests/fixtures/pe/manifest.json").read_bytes())
        artifact = next(row for row in manifest["artifacts"] if row["artifact_id"] == re_result["artifact_id"])
        if artifact["relative_path"] != "build/part08/sample/Release/benign-sample.exe":
            raise ValueError("UNEXPECTED_BINARY_REFERENCE")
        binary_path = ROOT / artifact["relative_path"]
        if binary_path.resolve() != binary_path:
            raise ValueError("UNSAFE_BINARY_REFERENCE")
        binary = binary_path.read_bytes()
        if sha256(binary).hexdigest() != artifact["sha256"] or len(binary) != artifact["size_bytes"]:
            raise ValueError("SOURCE_DIGEST_MISMATCH")
        executable = add("artifact", artifact["artifact_id"], "benign-sample.exe", binary, input_type="self_compiled")
        add("re-analysis", "part08-release", "re-analysis.json", re_bytes, parents=(executable,))
        cli = ROOT / "build/part04/native/Release/defensive-lab-native.exe"
        for kind, command, file, source in (("native-metadata", "metadata", "current/classroom.txt", primary),
                                             ("pe-metadata", "pe-metadata", "benign-sample.exe", executable)):
            proc = subprocess.run([str(cli), command, "--fixture-root", str(root), "--file", file],
                                  capture_output=True, timeout=12, check=True)
            add(kind, kind + "-report", kind + ".json", proc.stdout, parents=(source,))
    else:
        raw = b"Classroom benign note.\n"
        add("artifact", "artifact-" + sha256(raw).hexdigest(), "note.txt", raw, input_type="authored_fixture")
        if variant == "incomplete":
            add("snapshot", "later-snapshot", None, None)
            sys.path.insert(0, str(ROOT / "src"))
            from defensive_lab.process_inventory import compare_snapshot, inventory
            from defensive_lab.telemetry import normalize

            def start(index):
                return {"schema_version": "0.2.0", "event_id": f"incomplete-start-{index}",
                        "timestamp_utc": f"2026-01-02T00:0{index}:00Z", **SCOPE[0],
                        "event_type": "process_start", "process_id": 23, "parent_id": None,
                        "artifact_id": None, "source": "lab-synthetic", "synthetic": True,
                        "provenance": {"kind": "synthetic_fixture", "fixture_id": "incomplete-events"},
                        "label": None}

            collection = normalize(b"\n".join(json_bytes(start(index)).replace(b"\n", b"")
                                              for index in (1, 2)), "jsonl")
            snapshot = {"schema_version": "0.2.0", "snapshot_id": "incomplete-independent", **SCOPE[0],
                        "timestamp_utc": STAMP, "processes": [], "source": "lab-synthetic", "synthetic": True,
                        "provenance": {"kind": "synthetic_fixture", "fixture_id": "independent-incomplete-table"}}
            context = {"schema_version": "0.1.0", "case_id": "classroom-incomplete", "synthetic": True,
                       "provenance": {"kind": "synthetic_fixture", "fixture_id": "incomplete-context"},
                       "scope": SCOPE, "limitations": ["Two classroom process starts overlap."],
                       "sources": {"events": collection, "manifests": None, "ioc": None, "detections": None,
                                   "inventory": inventory(collection),
                                   "snapshot": {"observation": snapshot, "comparison": compare_snapshot(collection, snapshot)}}}
            add("correlation-input", "incomplete-context", "incomplete-context.json", json_bytes(context))
    case = {"schema_version": "0.1.0", "case_id": CASE_ID if variant == "complete" else "classroom-" + variant,
            "title": "Worksheet review" if variant != "markup" else "<img src=x onerror=alert(1)>",
            "description": "This case covers original classroom evidence.", "analyst": "ANALYST-LAB-001",
            "synthetic": True, "provenance": {"kind": "synthetic_fixture", "fixture_id": "part09-" + variant},
            "timestamp_utc": STAMP, "scope": SCOPE, "evidence": records, "operation_history": [],
            "limitations": ["Classroom exercise with bounded source observations."]}
    with (root / "case.json").open("xb") as stream:
        stream.write(json_bytes(case))
    return case


if __name__ == "__main__":
    arg = argparse.ArgumentParser()
    arg.add_argument("root", type=Path)
    arg.add_argument("variant", choices=("complete", "normal", "incomplete", "markup"), nargs="?", default="complete")
    args = arg.parse_args()
    stage(args.root, args.variant)
