"""Probe an unprivileged Linux network namespace using a benign hash workload."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
from time import monotonic, sleep

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "build/part10/ci-network-isolation.json"
MARKER = "NAMESPACE_ENTERED"


def isolated(parent):
    if os.readlink("/proc/self/ns/net") == parent:
        return 3
    print(MARKER, flush=True)
    # TEST-NET-1 is reserved for documentation. This socket runs only after
    # checking that the process is in a distinct network namespace.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(2)
        try:
            probe.connect(("192.0.2.1", 443))
        except OSError as exc:
            if exc.errno not in (101, 113):
                return 3
        else:
            return 3
    with tempfile.TemporaryDirectory(prefix="defensive-lab-part04-network-") as folder:
        data = b"Benign classroom input.\n"
        Path(folder, "note.txt").write_bytes(data)
        run = subprocess.run([sys.executable, "-B", "-m", "defensive_lab", "hash",
                              "--fixture-root", folder, "--file", "note.txt"],
                             cwd=ROOT, capture_output=True, timeout=35)
        if run.returncode or json.loads(run.stdout)["sha256"] != sha256(data).hexdigest():
            return 3
    return 0


def verify_process_group():
    from defensive_lab.contracts import LabError
    from defensive_lab.supervisor import run_command

    with tempfile.TemporaryDirectory(prefix="defensive-lab-process-") as folder:
        pidfile = Path(folder, "child.pid")
        worker = Path(folder, "worker.py")
        worker.write_text(
            "from pathlib import Path\nimport subprocess, sys, time\n"
            "sys.stdin.buffer.read(1)\n"
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(20)'])\n"
            "Path(sys.argv[1]).write_text(str(child.pid))\n"
            "time.sleep(20)\n",
            encoding="utf-8",
        )
        try:
            run_command([str(pidfile)], seconds=2, worker=worker)
        except LabError as exc:
            if (exc.code, exc.exit_code) != ("COMMAND_TIMEOUT", 4) or not pidfile.is_file():
                return False
        else:
            return False
        status = Path("/proc", pidfile.read_text(encoding="utf-8"), "stat")
        end = monotonic() + 4
        while monotonic() < end:
            try:
                if status.read_text().rsplit(")", 1)[-1].split()[0] == "Z":
                    break
            except FileNotFoundError:
                break
            sleep(0.05)
        else:
            return False
        return True

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--parent-namespace")
    args = parser.parse_args()
    if args.parent_namespace:
        return isolated(args.parent_namespace)
    linux = sys.platform.startswith("linux")
    cleanup = ("PASS" if verify_process_group() else "FAIL") if linux else "NOT RUN"
    utility = shutil.which("unshare") if linux else None
    status, reason = "BLOCKED", "An unprivileged Linux network namespace is unavailable."
    if utility:
        parent = os.readlink("/proc/self/ns/net")
        process = subprocess.run([utility, "--user", "--map-root-user", "--net", "--", sys.executable,
                                  "-B", __file__, "--parent-namespace", parent],
                                 cwd=ROOT, capture_output=True, timeout=50)
        if process.returncode == 0 and MARKER.encode() in process.stdout:
            status, reason = "PASS", "A distinct namespace rejected outbound routing and the CLI hash succeeded."
        elif MARKER.encode() in process.stdout or process.returncode != 1:
            status, reason = "FAIL", "Namespace or isolated hash verification failed."
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps({"status": status, "detail": reason, "posix_process_group_cleanup": cleanup, "scope": "Linux hosted validation"},
                                 indent=2) + "\n", encoding="utf-8")
    print(status, reason)
    # Isolation is a mandatory release control. Preserve the JSON evidence, but
    # make both an observed failure and an unavailable isolation mechanism
    # visible as a failed CI step instead of silently passing the matrix job.
    return int(status != "PASS" or cleanup != "PASS")


if __name__ == "__main__":
    sys.exit(main())

