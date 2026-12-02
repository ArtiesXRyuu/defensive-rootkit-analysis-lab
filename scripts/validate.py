"""Run portable CI checks and assemble evidence from the full local validation run."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/part10"
EVIDENCE = ROOT / "evidence/test-reports"


def read(name):
    return json.loads((BUILD / name).read_bytes())


def write(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def run(*arguments):
    return subprocess.run([sys.executable, "-B", *arguments], cwd=ROOT, timeout=600).returncode


def test_counts(path):
    suite = ElementTree.parse(path).getroot()
    if suite.tag == "testsuites":
        suite = suite.find("testsuite")
    result = {key: int(suite.attrib.get(key, 0)) for key in ("tests", "errors", "failures", "skipped")}
    if result["errors"] == result["failures"] == 0:
        result["distinct_tests"] = len(suite.findall("testcase"))
        result["subtests"] = result["tests"] - result["distinct_tests"]
    return result


def core():
    os.environ["COVERAGE_FILE"] = str(BUILD / "ci-coverage-data")
    xml = BUILD / "ci-results.xml"
    coverage = BUILD / "ci-coverage-raw.json"
    checks = {
        "pip_check": run("-m", "pip", "check"),
        "content": run("scripts/audit_validation_content.py", "--publication-only"),
        "pytest": run("-m", "coverage", "run", "--branch", "--source=defensive_lab", "-m", "pytest",
                      "-q", f"--junitxml={xml}", "tests/unit", "tests/rules", "tests/security",
                      "tests/integration/test_correlation_cli.py"),
        "coverage": run("-m", "coverage", "json", "-o", str(coverage)),
        "schemas": run("scripts/verify_schemas.py", "--core"),
        "packaging": run("scripts/verify_package.py"),
    }
    if coverage.is_file() and checks["coverage"] == 0:
        measured = read(coverage.name)
        write(BUILD / "ci-coverage.json", measured["totals"])
    summary = {"exit_codes": checks, "pytest": test_counts(xml) if xml.is_file() else None}
    write(BUILD / "ci-summary.json", summary)
    return int(any(checks.values()))


def ctest(filename):
    path = BUILD / filename
    if not path.is_file():
        return {"status": "NOT RUN"}
    log = path.read_text(encoding="utf-8", errors="replace")
    if "\x00" in log:
        log = path.read_text(encoding="utf-16", errors="replace")
    passed = len(re.findall(r"\.\.\.\s+Passed\s", log))
    skipped = len(re.findall(r"\*\*\*Skipped", log))
    failed = re.search(r"(\d+) tests failed out of (\d+)", log)
    if not failed:
        return {"status": "BLOCKED", "passed": passed, "skipped": skipped}
    count = int(failed[1])
    return {"status": "FAIL" if count else "PASS", "passed": passed, "skipped": skipped, "failed": count}


def native_coverage():
    root = ElementTree.parse(BUILD / "native-coverage-final.xml").getroot()
    paths = {}
    for item in root.findall("./packages/package/classes/class"):
        name = item.attrib["filename"].replace(chr(92), "/")
        marker = name.rfind("/native/")
        if marker < 0:
            continue
        name = name[marker + 1:]
        if not name.startswith(("native/src/", "native/include/")):
            continue
        lines = paths.setdefault(name, {})
        for line in item.findall("./lines/line"):
            number = int(line.attrib["number"])
            lines[number] = lines.get(number, False) or int(line.attrib["hits"]) > 0
    modules = {name: {"covered_lines": sum(lines.values()), "measured_lines": len(lines)}
               for name, lines in paths.items()}
    return {"status": "PASS" if modules else "BLOCKED", "tool": "Microsoft.CodeCoverage.Console 18.12.0.0",
            "scope": "Windows C++ sources and headers; line IDs merged across instrumented binaries",
            "line_hits": sum(row["covered_lines"] for row in modules.values()),
            "line_total": sum(row["measured_lines"] for row in modules.values()),
            "branch_coverage": None, "modules": modules}


def record():
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    pytest = test_counts(BUILD / "pytest-results.xml")
    coverage = read("coverage.json")
    write(EVIDENCE / "python-coverage.json", {
        "scope": "Application modules in the pytest process; supervised child processes measured separately by behavior.",
        "totals": coverage["totals"],
        "modules": {Path(name).as_posix().replace(chr(92), "/"): row["summary"]
                    for name, row in coverage["files"].items()},
    })
    coverage = coverage["totals"]

    holdout = read("holdout-results.json")
    audit = read("content-audit.json")
    schemas = read("schemas.json")
    package = (BUILD / "package.log").read_text(encoding="utf-8", errors="replace")
    minimum = ctest("minimum-final-ctest.log")
    reports = read("s02-report-links.json")
    native = native_coverage()
    write(EVIDENCE / "native-coverage.json", native)
    independent = json.loads((BUILD / "python-independent/provenance.json").read_bytes())
    independent_log = (BUILD / "python-independent/tests.log").read_text(encoding="utf-8")
    match = re.search(r"(\d+) passed, (\d+) subtests passed", independent_log)
    independent.update(status="PASS" if match else "BLOCKED")
    if match:
        independent.update(passed=int(match[1]), subtests=int(match[2]))
    write(EVIDENCE / "independent-python.json", independent)

    matrix = {
        "implementation": "COMPLETE",
        "validation": "BLOCKED",
        "release_gate": "CLOSED",
        "V01": {"status": "BLOCKED", "windows_debug": ctest("native-ctest-Debug.log"),
                "windows_release": ctest("native-ctest-Release.log"),
                "cmake_minimum": minimum, "msvc_asan": ctest("asan-vs-ctest.log"),
                "linux_gcc_clang": "BLOCKED", "ubsan": "BLOCKED", "independent_python": independent["status"],
                "pytest": pytest, "coverage": coverage, "native_coverage": native["status"],
                "schemas": {"meta": len(schemas), "active_examples": sum(
                    row["result"] == "positive_negative_pass" for row in schemas)},
                "packaging": "PASS" if "portable rules and schema resources verified" in package else "BLOCKED"},
        "V02": {"status": "BLOCKED", "s02": "BLOCKED", "native_junction": "PASS", "native_hardlink": "PASS",
                "native_symlink": {"status": "BLOCKED", "os_code": 1314}, "report_links": reports,
                "network_isolation": "BLOCKED", "content_and_integrity": audit["status"]},
        "V03": {"status": "FAIL" if holdout["differences"] else "PASS", "metrics": holdout["metrics"]},
        "hosted_ci": "NOT RUN",
    }
    write(EVIDENCE / "validation-matrix.json", matrix)
    for filename in ("holdout-results.json", "schemas.json", "performance.json", "pip-audit.json",
                     "dependency-inventory.json", "sbom.cdx.json", "content-audit.json",
                     "workflow-static.json", "local-artifacts.json", "ci-summary.json"):
        shutil.copyfile(BUILD / filename, EVIDENCE / filename)
    artifacts = {}
    for path in sorted(EVIDENCE.iterdir()):
        if path.name != "evidence-sha256.json" and path.is_file():
            artifacts[path.name] = sha256(path.read_bytes()).hexdigest()
    write(EVIDENCE / "evidence-sha256.json", artifacts)
    return int(bool(pytest["failures"] or pytest["errors"] or audit["status"] != "PASS" or holdout["differences"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("core", "record"))
    sys.exit(core() if parser.parse_args().mode == "core" else record())

