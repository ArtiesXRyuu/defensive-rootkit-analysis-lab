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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--parent-namespace")
    args = parser.parse_args()
    if args.parent_namespace:
        return isolated(args.parent_namespace)
    utility = shutil.which("unshare") if sys.platform.startswith("linux") else None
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
    OUTPUT.write_text(json.dumps({"status": status, "detail": reason, "scope": "Linux hosted validation"},
                                 indent=2) + "\n", encoding="utf-8")
    print(status, reason)
    return int(status == "FAIL")


if __name__ == "__main__":
    sys.exit(main())

