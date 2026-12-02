"""Measure isolated benign CLI workloads without treating timings as scale claims."""

import json
import os
from pathlib import Path
import platform
import shutil
from statistics import median
import subprocess
import sys
import tempfile
from time import perf_counter
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/part10"
sys.path.insert(0, str(ROOT / "education/forensics"))
from stage_case import stage


def main():
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    samples = []
    with tempfile.TemporaryDirectory(prefix="defensive-lab-part04-forensic-benchmark-") as folder:
        fixture = Path(folder)
        stage(fixture)
        (fixture / "medium.txt").write_bytes(b"CLASSROOM ROW\n" * 18500)
        shutil.copytree(ROOT / "rules", fixture / "rules")
        golden = next((ROOT / "fixtures/detection/files").glob("*.txt"))
        shutil.copyfile(golden, fixture / "marker.txt")
        events = json.loads((fixture / "events.json").read_bytes())["events"]
        (fixture / "events.jsonl").write_text("\n".join(json.dumps({k: v for k, v in row.items() if k != "limitations"})
                                                       for row in events) + "\n", encoding="utf-8")
        output = ROOT / "build/part09/cases"
        output.mkdir(parents=True, exist_ok=True)

        def measure(label, filename, count, make_arguments):
            durations = []
            for _ in range(3):
                begin = perf_counter()
                result = subprocess.run([sys.executable, "-B", "-m", "defensive_lab",
                                         *map(str, make_arguments())], cwd=ROOT, env=env,
                                        check=True, capture_output=True, timeout=40)
                durations.append(perf_counter() - begin)
                json.loads(result.stdout)
            samples.append({"operation": label, "fixture": filename, "fixture_bytes": (fixture / filename).stat().st_size,
                            "record_count": count, "iterations": len(durations), "minimum_s": min(durations),
                            "median_s": median(durations), "maximum_s": max(durations),
                            "peak_memory_bytes": None})

        def filed(label, command, filename, *args):
            measure(label, filename, 1, lambda: (command, "--fixture-root", fixture, "--file", filename, *args))

        filed("metadata-small", "native-metadata", "current/classroom.txt")
        filed("metadata-medium", "native-metadata", "medium.txt")
        filed("pe-metadata", "native-pe-metadata", "benign-sample.exe")
        filed("sha256-small", "hash", "current/classroom.txt")
        filed("sha256-medium", "hash", "medium.txt")
        measure("manifest-diff", "current-manifest.json", 1,
                lambda: ("manifest-diff", "--record-root", fixture, "--baseline", "baseline-manifest.json",
                         "--current", "current-manifest.json"))
        measure("events-normalize", "events.jsonl", len(events),
                lambda: ("events-normalize", "--fixture-root", fixture, "--file", "events.jsonl", "--format", "jsonl"))
        filed("yara-scan", "yara-scan", "marker.txt", "--rule-root", fixture / "rules/yara-x",
              "--rule", "single.yar", "--rule-metadata", "metadata.json")
        measure("sigma-evaluate", "events.json", len(events),
                lambda: ("sigma-evaluate", "--fixture-root", fixture, "--events", "events.json",
                         "--rule-root", fixture / "rules/sigma", "--rule", "process.yml",
                         "--rule-metadata", "metadata.json"))
        measure("correlate", "correlation-input.json", len(events),
                lambda: ("correlate", "--fixture-root", fixture, "--case", "correlation-input.json"))
        measure("timeline-build", "case.json", 18,
                lambda: ("timeline-build", "--fixture-root", fixture, "--case", "case.json"))
        measure("case-report-json-html", "case.json", 18,
                lambda: ("case-report", "--fixture-root", fixture, "--case", "case.json",
                         "--output-root", output, "--package", "benchmark-" + uuid4().hex[:16]))
    result = {"platform": platform.platform(), "architecture": platform.machine(), "python": platform.python_version(),
              "cpu": os.environ.get("PROCESSOR_IDENTIFIER"), "memory_bytes": None,
              "scope": "End-to-end wall time including startup and engine initialization", "samples": samples}
    (BUILD / "performance.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"Recorded {len(samples)} measured operations.")


if __name__ == "__main__":
    main()
