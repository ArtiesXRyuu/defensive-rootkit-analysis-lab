"""Exercise the installed defensive CLI with the project-owned classroom fixture generator."""

import argparse
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from uuid import uuid4

from defensive_lab import report_store
from defensive_lab.report_html import render

ROOT = Path(__file__).resolve().parents[1]
SCOPE = {"host_id": "classroom-host", "session_id": "classroom-session"}


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def digest(raw):
    return sha256(raw).hexdigest()


def dump(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def run(cli, outside, evidence):
    if cli.parent.parent != Path(sys.prefix):
        raise ValueError("Run the demo with the same isolated environment as the installed CLI")
    if ROOT == outside or ROOT / "src" == outside:
        raise ValueError("Use a separate working directory")
    evidence.mkdir(parents=True, exist_ok=False)
    integration = load_module("demo_fixture", ROOT / "tests/integration/test_correlation_cli.py")
    integration.CASE_ID = "part11-worksheet"
    pe = load_module("demo_pe", ROOT / "tests/fixtures/pe/synthetic.py")
    recorded, fingerprints, snippets = [], {}, []
    with tempfile.TemporaryDirectory(prefix="defensive-lab-part04-forensic-demo-") as folder:
        root = Path(folder)
        output = report_store.OUTPUT
        output.mkdir(parents=True, exist_ok=True)
        package = "part11-demo-" + uuid4().hex[:12]

        def snapshot():
            signatures = {p.relative_to(root).as_posix(): digest(p.read_bytes()) for p in root.rglob("*") if p.is_file()}
            for key, value in signatures.items():
                if key in fingerprints and fingerprints[key] != value:
                    raise ValueError(f"Input changed: {key}")
                fingerprints[key] = value
            if signatures.keys() != fingerprints.keys():
                raise ValueError("Input missing")
            return signatures

        def invoke(*args, expected=0, scratch=False):
            if not scratch:
                snapshot()
            clean = {key: value for key, value in os.environ.items() if key not in ("PYTHONPATH", "PYTHONHOME")}
            process = subprocess.run([str(cli), *map(str, args)], cwd=outside, env=clean, capture_output=True, timeout=40)
            normalized = [str(arg).replace(str(root), "$FIXTURE").replace(str(output), "$OUTPUT")
                          .replace(package, "$PACKAGE") for arg in args]
            if process.returncode != expected:
                raise RuntimeError(f"{normalized}: exit {process.returncode}: {process.stderr.decode(errors='replace')}")
            stdout, stderr = (stream.decode("utf-8") for stream in (process.stdout, process.stderr))
            if not scratch:
                snapshot()
            if re.search(r"(?i)[a-z]:[/\\]+Users[/\\]", stdout + stderr):
                raise ValueError("Unexpected personal path in CLI evidence")
            recorded.append({"arguments": normalized, "exit_code": process.returncode,
                             "stdout_sha256": digest(process.stdout), "stderr": stderr.strip()})
            command = " ".join(normalized)
            snippets.append(f"$ defensive-lab {command}\nexit {process.returncode}\n"
                            f"{stderr.strip() or stdout[:700].rstrip() or '(empty output)'}"
                            + ("\n[output excerpted]" if len(stdout) > 700 else ""))
            return json.loads(stdout) if stdout.startswith("{") and len(stdout) else stdout.strip()

        class DemoFixture(integration.CorrelationCLI):
            @classmethod
            def successful(cls, *args, **kwargs):
                return invoke(*args, **kwargs)

        DemoFixture.root = root
        assert invoke("--version") == "0.1.0"
        help_output = invoke("--help")
        DemoFixture.generate()
        shutil.copyfile(ROOT / "fixtures/cases/attack-t1014.json", root / "mapping.json")
        shutil.copyfile(ROOT / "fixtures/forensics/memory/observations.json", root / "memory.json")
        pe.materialize(root, ["synthetic64.bin"])
        invoke("native-metadata", "--fixture-root", root, "--file", "current/classroom.txt")
        checked_hash = invoke("hash", "--fixture-root", root, "--file", "current/classroom.txt")
        assert checked_hash["sha256"] == digest((root / "current/classroom.txt").read_bytes())
        invoke("native-pe-metadata", "--fixture-root", root, "--file", "synthetic64.bin")
        invoke("ioc-validate", "--record-root", root, "--catalog", "catalog.json")
        invoke("yara-validate", "--fixture-root", root / "current", "--file", "classroom.txt", "--rule-root",
               root / "yara", "--rule", "single.yar", "--rule-metadata", "metadata.json")
        invoke("sigma-validate", "--rule-root", root, "--rule", "part07.yml", "--rule-metadata", "sigma-metadata.json")
        invoke("memory-education", "--fixture-root", root, "--file", "memory.json")
        result = invoke("correlate", "--fixture-root", root, "--case", "case.json")
        dump(root / "correlation.json", result)
        attack = invoke("attack-map", "--fixture-root", root, "--case", "case.json", "--result", "correlation.json",
                        "--mapping", "mapping.json", "--technique", "T1014")
        dump(root / "attack.json", attack)

        records = []
        def add(kind, name, path, *parents):
            raw = (root / path).read_bytes()
            sha = digest(raw)
            source = name
            ref = f"{kind}:{source}"
            records.append({"evidence_id": ref, "kind": kind, "source_id": source, "relative_path": path,
                            "size_bytes": len(raw), "sha256": sha, "availability": "available",
                            "source_evidence_ids": list(parents), "timestamp_utc": None,
                            "acquisition_context": "Fresh classroom fixture or installed CLI result.",
                            "provenance": "authored_fixture" if kind == "artifact" else "imported_analysis",
                            "limitations": ["Synthetic classroom scope."]})
            return ref

        original = add("artifact", "artifact-" + digest((root / "baseline/classroom.txt").read_bytes()),
                       "baseline/classroom.txt")
        revised = add("artifact", json.loads((root / "current.json").read_bytes())["artifacts"][0]["artifact_id"],
                      "current/classroom.txt")
        context = add("correlation-input", "demo-context", "case.json", original, revised)
        add("manifest", "baseline-report", "baseline.json", original)
        add("manifest", "current-report", "current.json", revised)
        for kind, path in (("manifest-diff", "diff"), ("events", "events"), ("ioc", "ioc"),
                           ("inventory", "inventory"), ("snapshot", "comparison"),
                           ("detection", "yara"), ("detection", "sigma")):
            add(kind, path, path + ".json", context)
        correlation = add("correlation", "demo-result", "correlation.json", context)
        add("attack", "demo-mapping", "attack.json", correlation)
        case = {"schema_version": "0.1.0", "case_id": "part11-worksheet",
                "title": "Classroom worksheet <review>", "description": "Offline defensive classroom exercise.",
                "analyst": "ANALYST-LAB-011", "synthetic": True,
                "provenance": {"kind": "synthetic_fixture", "fixture_id": "part11-worksheet"},
                "timestamp_utc": "2026-01-02T00:06:30Z", "scope": [SCOPE],
                "evidence": records, "operation_history": [],
                "limitations": ["Synthetic events and explicitly staged files only."]}
        dump(root / "forensic.json", case)
        options = ("--fixture-root", root, "--case", "forensic.json")
        destination = ("--output-root", output, "--package")
        invoke("case-validate", *options)
        checked = invoke("evidence-verify", *options)
        timeline = invoke("timeline-build", *options)
        invoke("case-report", *options, *destination, package)
        verified = invoke("report-verify", *destination, package)
        invoke("case-report", *options, *destination, package, expected=3)
        invoke("hash", "--fixture-root", root, "--file", "../outside.txt", expected=3)
        invoke("native-pe-metadata", "--fixture-root", root, "--file", "current/classroom.txt", expected=3)
        original_files = snapshot()
        report_dir = output / package
        another = package + "-repeat"
        invoke("case-report", *options, *destination, another)
        again = output / another
        report = json.loads((report_dir / "report.json").read_bytes())
        second = json.loads((again / "report.json").read_bytes())
        html = (report_dir / "report.html").read_bytes()
        assert report["canonical"] == second["canonical"] and report["execution"] != second["execution"]
        assert json.loads((report_dir / "timeline.json").read_bytes()) == timeline
        assert render(report, 4 * 1024**2) == html
        assert b"worksheet &lt;review&gt;" in html and b"worksheet <review>" not in html
        assert not re.search(rb'(?i)<(?:script|iframe|link|img)\b|(?:src|href)=["\x27]https?://', html)
        (again / "report.html").write_bytes(b"Controlled copy changed.\n")
        invoke("report-verify", *destination, another, expected=3)
        assert "REPORT_HASH_MISMATCH" in recorded[-1]["stderr"]
        corrupt = dict(case)
        corrupt["case_id"] = "part11-integrity-negative"
        corrupt["evidence"] = [{**records[0], "sha256": "0" * 64}, *records[1:]]
        dump(root / "integrity-negative.json", corrupt)
        invoke("evidence-verify", "--fixture-root", root, "--case", "integrity-negative.json", expected=3)
        assert all(snapshot()[name] == value for name, value in original_files.items())
        assert checked["case_id"] == verified["case_id"] and verified["status"] == "verified"
        for item in sorted(report_dir.iterdir()):
            shutil.copyfile(item, evidence / item.name)
        canonical = report["canonical"]
        dump(evidence / "demo-validation.json", {"status": "PASS", "python": sys.version.split()[0],
             "platform": sys.platform, "case_id": report["case_id"], "metrics": canonical["metrics"],
             "commands": recorded, "input_signatures": fingerprints, "canonical_repeat_equal": True,
             "runtime_metadata_varies": True, "html_regenerated_identically": True,
             "html_escaped": True, "external_resources": False, "verified_report": verified["status"],
             "findings": len(canonical["findings"]), "attack": len(canonical["attack"]),
             "cli_commands": re.findall(r"(?m)^ +([a-z][a-z-]+) +[A-Z]", help_output)})
        (evidence / "cli-transcript.txt").write_text("\n\n".join(snippets) + "\n", encoding="utf-8")
        dump(evidence / "demo-manifest.json", {file.name: digest(file.read_bytes()) for file in evidence.iterdir()})
    print(f"Verified {len(recorded)} actual CLI invocations and the canonical JSON/HTML pair.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--outside", required=True, type=Path)
    parser.add_argument("--evidence", required=True, type=Path)
    args = parser.parse_args()
    run(args.cli.resolve(), args.outside.resolve(), args.evidence.resolve())
