"""Verify the local Part 10 baseline and audit the publication candidate allowlist."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import sys

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/part10"
TOP = (".github", "docs", "education", "evidence", "examples", "fixtures", "native",
       "requirements", "rules", "schemas", "scripts", "src", "tests")
ROOT_FILES = (".gitattributes", "CHANGELOG.md", ".gitignore", "AGENTS.md", "CMakeLists.txt", "README.md", "SECURITY.md", "pyproject.toml", "LICENSE", "LICENSE-SCOPE.md")
FORMATS = frozenset((".cmake", ".cpp", ".csv", ".hpp", ".html", ".java", ".json", ".jsonl", ".lock",
                      ".md", ".ps1", ".py", ".sh", ".svg", ".txt", ".xml", ".yar", ".yml"))
PUBLICATION_EXPORTS = {
    "education/presentation/defensive-rootkit-lab.pptx": b"PK\x03\x04",
    "evidence/demo/screenshots/report-overview.png": b"\x89PNG\r\n\x1a\n",
}
PUBLICATION_SOURCE = {"education/presentation/build.mjs"}
CHANGES = frozenset(("pyproject.toml", "README.md", "SECURITY.md", "docs/test-plan.md",
                     "docs/test-report.md", "docs/dependencies.md", "docs/content-policy.md",
                     "docs/toolchain-compatibility.md", "docs/architecture.md", "docs/threat-model.md",
                     "docs/source-provenance.md", "src/defensive_lab/__main__.py",
                     "src/defensive_lab/cli.py", "src/defensive_lab/contracts.py",
                     "src/defensive_lab/fixture_io.py", "src/defensive_lab/detection/service.py",
                     "src/defensive_lab/forensic_schema.py", "src/defensive_lab/correlation.py",
                     "src/defensive_lab/evidence.py"))
PATTERNS = {
    "private-key": rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----",
    "github-token": rb"\b(?:gh[pousr]_[A-Za-z0-9]{35,}|github_pat_[A-Za-z0-9_]{40,})\b",
    "cloud-access-id": rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
    "service-token": rb"\b(?:xox[baprs]-[A-Za-z0-9-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{32,})\b",
    "hardcoded-secret": rb"(?i)\b(?:client_secret|api_key|access_token)\s*[=:]\s*['\x22][A-Za-z0-9_+/=-]{24,}['\x22]",
    "local-home-path": rb"(?i)(?:[a-z]:[/\\]+Users[/\\]+[^/\\\s\x22]+[/\\]+OneDrive[/\\]+|/home/[^/\s\x22]+/\.ssh/)",
}


def inspect(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("reparse-or-link")
    return info


def inventory(base, issues):
    for path in sorted(base.iterdir()):
        key = path.relative_to(ROOT).as_posix()
        if path.name == "__pycache__":
            continue
        if path.name in (".git", ".env", "local", "tmp", "secrets", "historical"):
            issues.append({"path": key, "check": "excluded-directory-or-file"})
            continue
        try:
            mode = inspect(path).st_mode
        except ValueError:
            issues.append({"path": key, "check": "reparse-or-link"})
            continue
        if stat.S_ISDIR(mode):
            yield from inventory(path, issues)
        else:
            yield path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--publication-only", action="store_true")
    parser.add_argument("--part11", action="store_true", help="Store a separate Part 11 publication record")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.part11 and not args.publication_only:
        parser.error("--part11 requires --publication-only")

    baseline = {} if args.publication_only else json.loads((BUILD / "initial-integrity.json").read_bytes())
    differences, failures, issues = [], [], []
    for key, reference in baseline.items():
        path = ROOT / key
        try:
            info = inspect(path)
            actual = [hashlib.sha256(path.read_bytes()).hexdigest(), info.st_size, info.st_mtime_ns, info.st_ino]
        except (OSError, ValueError):
            failures.append(key)
            continue
        if actual != reference:
            (differences if key in CHANGES else failures).append(key)
    excluded_root = {"build", "out", "dist", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".git"}
    allowed_root = set(TOP) | set(ROOT_FILES) | excluded_root
    for path in ROOT.iterdir():
        if path.name not in allowed_root:
            issues.append({"path": path.name, "check": "unexpected-root-entry"})
    paths = [ROOT / item for item in ROOT_FILES
             if item != "AGENTS.md" or (ROOT / item).exists() or (ROOT / item).is_symlink()]
    for item in TOP:
        paths.extend(inventory(ROOT / item, issues))
    for path in paths:
        key = path.relative_to(ROOT).as_posix()
        info = inspect(path)
        if (key not in (".gitignore", ".gitattributes", "LICENSE") and path.suffix not in FORMATS and key != "pyproject.toml"
                and key not in PUBLICATION_EXPORTS and key not in PUBLICATION_SOURCE) or (
                not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 2_097_152):
            issues.append({"path": key, "check": "file-type-link-count-or-size"})
            continue
        raw = path.read_bytes()
        if key in PUBLICATION_EXPORTS:
            if not raw.startswith(PUBLICATION_EXPORTS[key]):
                issues.append({"path": key, "check": "unexpected-export-signature"})
            continue
        try:
            raw.decode("utf-8-sig")
        except UnicodeError:
            issues.append({"path": key, "check": "text-encoding"})
            continue
        if b"\0" in raw:
            issues.append({"path": key, "check": "binary-content"})
        for label, pattern in PATTERNS.items():
            if re.search(pattern, raw):
                issues.append({"path": key, "check": label})
    result = {"status": "FAIL" if failures or issues else "PASS", "baseline_entries": len(baseline),
              "unchanged_entries": len(baseline) - len(differences) - len(failures),
              "reviewed_changes": sorted(differences), "unexpected_changes": sorted(failures),
              "publication_candidates": len(paths), "content_issues": issues,
              "scope": "Local text allowlist and selected secret patterns; no Git history or ignored build outputs."}
    name = "content-audit-ci.json" if args.publication_only else "content-audit.json"
    output = ROOT / "build/part11/publication-audit.json" if args.part11 else BUILD / name
    (args.output or output).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result))
    return int(bool(failures or issues))


if __name__ == "__main__":
    sys.exit(main())

