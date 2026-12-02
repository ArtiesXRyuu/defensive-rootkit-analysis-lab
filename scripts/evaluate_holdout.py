"""Freeze and evaluate original benign examples with the existing engines."""

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "build/part10"
FROZEN = ROOT / "fixtures/holdout/protocol.json"
GOLDEN = ROOT / "fixtures/detection"
CASE_DIR = ROOT / "fixtures/cases"
MARKER_ROOT = "LAB SYNTHETIC FIXTURE\n"
RULES = {"single": "lab_marker_single", "pair": "lab_marker_pair", "small": "lab_marker_small"}
SIGMA = {leaf: "018ed985-6f6a-4adc-9fbf-1c3cd48da00" + str(index)
         for index, leaf in enumerate(("process", "artifact", "branch"), 1)}
HERE = (
    ("inventory-rack-card", "single", "match", "Rack C inventory\nTray AMBER: LAB_TRAINING_AMBER\nCount 12; checked by classroom group C."),
    ("origami-agenda", "single", "match", "Paper folding workshop\n09:20 LAB_TRAINING_AMBER / compare crane and boat folds.\nFinish with a group photo."),
    ("painting-receipt", "single", "no_match", "ACRYLIC STUDY\nAmber-colored paint, two brushes, and a rinse cup.\nTotal items: 4."),
    ("workbook-page", "single", "no_match", "Question 4. Define a marker and list one reason to label a training notebook.\nAnswer: identify the lesson."),
    ("river-gauge-exercise", "pair", "match", "Gauge readings\nLAB_TRAINING_RIVER 24cm\nObservation point LAB_TRAINING_BRIDGE, 14:00.\nCheck the arithmetic."),
    ("bridge-poem-index", "pair", "match", "Index to the poetry packet\nA: LAB_TRAINING_BRIDGE.\nB: Cypress grove.\nC: LAB_TRAINING_RIVER beside the field."),
    ("wooden-model-parts", "pair", "no_match", "Kit: LAB_TRAINING_BRIDGE\nInventory: six dowels, one deck and a paper template.\nUse a ruler to check lengths."),
    ("river-roundtable", "pair", "no_match", "Discussion prompt: LAB_TRAINING_RIVER\nExplain why rainfall measurements differ between two fictional towns."),
    ("short-bin-sticker", "small", "match", "Bin 3: LAB_TRAINING_SIZE\nReturn to desk."),
    ("stamp-transcript", "small", "match", "STAMP\nLAB_TRAINING_SIZE\nGroup B owns the sample tray."),
    ("large-paper-ledger", "small", "no_match", "Paper ledger LAB_TRAINING_SIZE\n07:52 Folded sample accepted. 07:59 Sample returned for a different weighing station. 08:30 Results entered."),
    ("compact-drawing-label", "small", "no_match", "Drawing A3\nSample width: 6cm.\nCheck with a ruler."),
)
PHASES = {
    "process": (("a-peer-review", "host-training-a", "desk-a", 42, "match"),
                ("b-reading-group", "host-training-b", "desk-b", 42, "match"),
                ("same-lab-older-parent", "host-training-a", "desk-c", 84, "no_match"),
                ("different-host", "lab-library", "desk-d", 42, "no_match"),
                ("a-partial-roster", "host-training-a", "desk-e", None, "indeterminate"),
                ("b-missing-parent", "host-training-b", "desk-f", None, "indeterminate")),
    "branch": (("session-branch", "training-satellite", "session-training", 51, "match"),
               ("host-branch", "host-training-c", "session-other", 52, "match"),
               ("excluded-parent", "host-training-c", "session-training", 99, "no_match"),
               ("no-selection", "other", "other", 58, "no_match"),
               ("session-unresolved", "training-satellite", "session-training", None, "indeterminate"),
               ("host-unresolved", "host-training-c", "session-other", None, "indeterminate")),
}
ARTIFACTS = (("reviewed-header", "file_modified", "1", "match"),
             ("second-room-note", "file_modified", "1", "match"),
             ("unrelated-text", "file_modified", "2", "no_match"),
             ("creation-only", "file_created", "1", "no_match"),
             ("missing-report-link", "file_modified", None, "indeterminate"),
             ("missing-audit-link", "file_modified", None, "indeterminate"))


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()


def digest(data):
    return sha256(data).hexdigest()


def write(path, data):
    with path.open("xb") as stream:
        stream.write(data)


def event(identifier, index, host, session, event_type, parent=None, artifact=None):
    return {"schema_version": "0.2.0", "event_id": identifier,
            "timestamp_utc": f"2026-02-{index + 1:02d}T10:15:00Z", "host_id": host,
            "session_id": session, "event_type": event_type, "process_id": 1870 + 3 * index,
            "parent_id": parent, "artifact_id": artifact, "source": "lab-synthetic", "synthetic": True,
            "provenance": {"kind": "synthetic_fixture", "fixture_id": "part10-" + identifier}, "label": None}


def freeze():
    rows = []
    fixture_dir = FROZEN.parent
    files = fixture_dir / "files"
    files.mkdir(parents=True, exist_ok=True)
    golden_hash = {digest(path.read_bytes()) for path in GOLDEN.rglob("*") if path.is_file()}
    for name, rule, status, content in HERE:
        raw = (MARKER_ROOT + content + "\n").encode()
        assert digest(raw) not in golden_hash
        target = files / (name + ".txt")
        write(target, raw)
        rows.append({"unit": "file", "path": target.relative_to(ROOT).as_posix(), "id": name,
                     "rule": rule, "rule_id": RULES[rule], "expected": status, "sha256": digest(raw),
                     "family": name, "provenance": "original-authored-classroom-document", "role": "evaluation"})
    collection = []
    for rule, entries in PHASES.items():
        for identifier, host, session, parent, status in entries:
            collection.append((rule, status, event(identifier, len(collection), host, session, "process_start", parent)))
    for identifier, event_type, hash_character, status in ARTIFACTS:
        artifact = "artifact-" + hash_character * 64 if hash_character else None
        collection.append(("artifact", status, event(identifier, len(collection), "classroom-annex", identifier,
                                                    event_type, artifact=artifact)))
    target = fixture_dir / "events.jsonl"
    write(target, b"".join((json.dumps(record, sort_keys=True) + "\n").encode() for _, _, record in collection))
    for rule, status, record in collection:
        rows.append({"unit": "event", "path": target.relative_to(ROOT).as_posix(), "id": record["event_id"],
                     "rule": rule, "rule_id": SIGMA[rule], "expected": status, "sha256": digest(canonical(record)),
                     "family": record["event_id"], "provenance": "original-fictional-classroom-event", "role": "evaluation"})
    split_file = CASE_DIR / "split.json"
    split = json.loads(split_file.read_bytes())
    for case in split["cases"]:
        if case["dataset_role"] != "reserved":
            continue
        path = CASE_DIR / case["case_path"]
        rows.append({"unit": "correlation", "path": path.relative_to(ROOT).as_posix(), "id": case["case_id"],
                     "rule": None, "rule_id": None, "expected": case["expected"], "sha256": digest(path.read_bytes()),
                     "family": case["scenario_family"], "provenance": "part07-reserved-original", "role": "evaluation"})
    code = [*ROOT.glob("src/defensive_lab/*.py"), *ROOT.glob("src/defensive_lab/detection/*.py"),
            *(item for item in (ROOT / "rules").rglob("*") if item.is_file()), split_file]
    fingerprints = {p.relative_to(ROOT).as_posix(): digest(p.read_bytes()) for p in sorted(set(code))}
    write(FROZEN, canonical({"version": "1.0.0", "author_independence": "separate from golden, same project",
                             "rule_version": "1.0.0", "frozen_utc": datetime.now(timezone.utc).isoformat(),
                             "fingerprints": fingerprints, "cases": rows}))
    print(f"Frozen {len(rows)} holdout rows before engine execution.")


def metrics(pairs):
    counts = Counter()
    for expected, observed in pairs:
        if observed in ("error", "timeout"):
            counts[observed] += 1
        elif expected == "indeterminate":
            counts["expected_ambiguous" if observed == expected else "ambiguous_mismatch"] += 1
        elif observed == "indeterminate":
            counts["unexpected_ambiguous"] += 1
        elif expected == "match":
            counts["tp" if observed == "match" else "fn"] += 1
        else:
            counts["fp" if observed == "match" else "tn"] += 1
    tp, tn, fp, fn = (counts[key] for key in ("tp", "tn", "fp", "fn"))
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = 2 * precision * recall / (precision + recall) if precision is not None and recall is not None and precision + recall else None
    return {"cases": len(pairs), "binary_eligible": sum(row[0] != "indeterminate" for row in pairs),
            **{key: counts[key] for key in ("tp", "tn", "fp", "fn", "expected_ambiguous", "ambiguous_mismatch",
                                           "unexpected_ambiguous", "timeout", "error")},
            "precision": precision, "recall": recall, "f1": f1}


def stable(protocol):
    for name, expected in protocol["fingerprints"].items():
        if digest((ROOT / name).read_bytes()) != expected:
            raise ValueError(f"Frozen fingerprint differs: {name}")


def evaluate():
    protocol = json.loads(FROZEN.read_bytes())
    stable(protocol)
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    observations, timings = [], defaultdict(list)

    def invoke(*args):
        start = perf_counter()
        try:
            proc = subprocess.run([sys.executable, "-B", "-m", "defensive_lab", *map(str, args)],
                                  cwd=ROOT, env=env, capture_output=True, timeout=40, check=False)
        except subprocess.TimeoutExpired:
            timings[args[0]].append(perf_counter() - start)
            return None, "timeout"
        timings[args[0]].append(perf_counter() - start)
        if proc.returncode:
            return None, "timeout" if b"TIMEOUT" in proc.stderr else "error"
        return json.loads(proc.stdout), None

    with tempfile.TemporaryDirectory(prefix="defensive-lab-part04-holdout-") as folder:
        temp = Path(folder)
        shutil.copytree(ROOT / "rules", temp / "rules")
        shutil.copyfile(FROZEN.parent / "events.jsonl", temp / "events.jsonl")
        normalized, problem = invoke("events-normalize", "--fixture-root", temp, "--file", "events.jsonl", "--format", "jsonl")
        if normalized:
            write(temp / "events.json", canonical(normalized))
        sigma_rows = {}
        if normalized:
            sigma_args = [value for name in SIGMA for value in ("--rule", name + ".yml")]
            sigma, problem = invoke("sigma-evaluate", "--fixture-root", temp, "--events", "events.json",
                                    "--rule-root", temp / "rules/sigma", "--rule-metadata", "metadata.json", *sigma_args)
            if sigma:
                sigma_rows = {(row["rule_id"], row["event_id"]): row["match_status"] for row in sigma["evaluations"]}
        event_records = {row["event_id"]: row for row in
                         (json.loads(line) for line in (temp / "events.jsonl").read_bytes().splitlines())}
        for row in protocol["cases"]:
            raw = canonical(event_records[row["id"]]) if row["unit"] == "event" else (ROOT / row["path"]).read_bytes()
            assert digest(raw) == row["sha256"], row["id"]
            if row["unit"] == "event":
                observed = sigma_rows.get((row["rule_id"], row["id"]), problem or "error")
            else:
                path = Path(row["path"]).name
                write(temp / path, raw)
                if row["unit"] == "file":
                    measured, failure = invoke("yara-scan", "--fixture-root", temp, "--file", path,
                                               "--rule-root", temp / "rules/yara-x",
                                               "--rule-metadata", "metadata.json", "--rule", row["rule"] + ".yar")
                    observed = measured["evaluations"][0]["match_status"] if measured else failure
                else:
                    measured, failure = invoke("correlate", "--fixture-root", temp, "--case", path)
                    observed = {item["rule_id"]: item["match_status"] for item in measured["evaluations"]} if measured else failure
            observations.append({"unit": row["unit"], "case": row["id"], "rule_id": row["rule_id"],
                                 "expected": row["expected"], "observed": observed, "match": observed == row["expected"]})
    groups = defaultdict(list)
    for row in observations:
        expected, observed = row["expected"], row["observed"]
        if row["unit"] == "correlation":
            for key, expectation in expected.items():
                groups["correlation-rule:" + key].append((expectation,
                    observed.get(key, "error") if isinstance(observed, dict) else observed))
            def case_status(states):
                if not isinstance(states, dict):
                    return states
                if "indeterminate" in states.values():
                    return "indeterminate"
                return "match" if "match" in states.values() else "no_match"
            groups["correlation-case"].append((case_status(expected), case_status(observed)))
        else:
            groups[row["unit"]].append((expected, observed))
            groups[row["unit"] + "-rule:" + row["rule_id"]].append((expected, observed))
    stable(protocol)
    report = {"protocol_sha256": digest(FROZEN.read_bytes()), "version": protocol["version"],
              "metrics": {group: metrics(pairs) for group, pairs in groups.items()},
              "differences": [row for row in observations if not row["match"]],
              "measurements_seconds": timings, "results": observations}
    write(OUTPUT / "holdout-results.json", canonical(report))
    print(json.dumps({"cases": len(observations), "differences": report["differences"],
                      "metrics": {key: report["metrics"][key] for key in ("file", "event", "correlation-case")}}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("step", choices=("freeze", "evaluate"))
    arguments = parser.parse_args()
    (freeze if arguments.step == "freeze" else evaluate)()
