"""Verify the frozen holdout and the downloaded dependency bytes without network access."""

from hashlib import sha256
import json
from pathlib import Path

from evaluate_holdout import FROZEN, stable

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/part10"


def load(path):
    return json.loads(path.read_bytes())


def archive(folder, row):
    name = row["wheel"]
    if Path(name).name != name:
        raise ValueError("Unexpected archive path in verification record")
    path = folder / name
    if sha256(path.read_bytes()).hexdigest() != row["sha256"]:
        raise ValueError(f"Archive digest mismatch: {name}")


def main():
    raw = FROZEN.read_bytes()
    protocol = json.loads(raw)
    stable(protocol)
    holdout = load(BUILD / "holdout-results.json")
    if holdout["protocol_sha256"] != sha256(raw).hexdigest() or holdout["differences"]:
        raise ValueError("Frozen evaluation evidence does not match")
    official = load(BUILD / "wheel-evidence.json")
    linux_validation = load(BUILD / "linux-validation-evidence.json")
    for row in official:
        archive(BUILD / row["scope"], row)
    for row in linux_validation:
        archive(BUILD / "linux-validation", row)
    evidence = {"status": "PASS", "holdout_fingerprints": len(protocol["fingerprints"]),
                "protocol_sha256": holdout["protocol_sha256"],
                "wheel_archives": len(official) + len(linux_validation)}
    (BUILD / "local-artifacts.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print(f"Verified {len(protocol['fingerprints'])} holdout fingerprints and "
          f"{len(official) + len(linux_validation)} dependency archives.")


if __name__ == "__main__":
    main()

