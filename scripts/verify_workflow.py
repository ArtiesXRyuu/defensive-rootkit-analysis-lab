"""Check the local CI workflow against its verified action pin manifest."""

import json
from pathlib import Path
import re

import yaml

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/part10"


def main():
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_bytes())
    assert set(workflow["on"]) == {"push", "pull_request"}
    assert workflow["permissions"] == {"contents": "read"}
    job = workflow["jobs"]["native-python"]
    assert "permissions" not in job
    expected = {(row["repo"], row["commit"]) for row in json.loads((BUILD / "action-pins.json").read_bytes())}
    actual = set()
    for step in job["steps"]:
        if "uses" not in step:
            continue
        repo, sha = step["uses"].split("@")
        assert re.fullmatch("[0-9a-f]{40}", sha)
        actual.add((repo, sha))
        if repo == "actions/checkout":
            assert step["with"]["persist-credentials"] is False
        if repo == "actions/upload-artifact":
            files = step["with"]["path"].splitlines()
            assert set(files) == {f"build/part10/{name}" for name in (
                "ci-summary.json", "ci-coverage.json", "schemas-core.json", "content-audit-ci.json",
                "ci-sbom-validation.json", "ci-advisories.json", "s02-report-links.json",
                "ci-network-isolation.json")}
    assert actual == expected
    matrix = job["strategy"]["matrix"]["include"]
    assert {(m["runner"], m["compiler"], m["configuration"]) for m in matrix} == {
        ("windows-2025-vs2026", "msvc", "Debug"), ("windows-2025-vs2026", "msvc", "Release"),
        ("ubuntu-24.04", "g++", "Debug"), ("ubuntu-24.04", "g++", "Release"),
        ("ubuntu-24.04", "clang++", "Debug"), ("ubuntu-24.04", "clang++", "Release"),
        ("ubuntu-24.04", "clang++", "Sanitized"),
    }
    output = {"static_status": "PASS", "hosted_status": "NOT RUN", "matrix": matrix,
              "pins": [{"action": repo, "sha": sha} for repo, sha in sorted(actual)],
              "permissions": workflow["permissions"], "upload": "sanitized JSON only"}
    (BUILD / "workflow-static.json").write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print("Workflow syntax, seven matrix entries, action pins and artifact allowlist verified.")


if __name__ == "__main__":
    main()

