"""Test real links against the report writer using only disposable classroom files."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
from uuid import uuid4

from defensive_lab.contracts import LabError
from defensive_lab.report_store import OUTPUT, output_directory, read_output

ROOT = Path(__file__).resolve().parents[1]


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    suffix = uuid4().hex[:12]
    target = OUTPUT / ("s02-target-" + suffix)
    target.mkdir()
    source = target / "note.txt"
    source.write_bytes(b"CLASSROOM LINK POLICY\n")
    marker = target / "report-manifest.json"
    marker.write_bytes(b"CLASSROOM DIRECTORY SENTINEL\n")
    results = {}

    def probe(kind, action):
        name = "s02-" + kind + "-" + suffix
        link = OUTPUT / name
        try:
            action(link)
        except (OSError, subprocess.CalledProcessError) as error:
            results[kind] = {"status": "BLOCKED", "os_code": getattr(error, "winerror", None) or
                              getattr(error, "errno", None) or getattr(error, "returncode", None)}
            return
        assert link.exists()
        if kind == "hardlink":
            file = link / "report-manifest.json"
            assert file.stat().st_nlink >= 2 and os.path.samefile(source, file)
        else:
            attributes = getattr(link.lstat(), "st_file_attributes", 0)
            assert link.is_symlink() or attributes & 0x400
        try:
            with output_directory(str(OUTPUT), name) as current:
                read_output(current, "report-manifest.json", 1024)
            raise AssertionError("Report store admitted linked input")
        except LabError as error:
            assert error.code == ("INVALID_REPORT_PACKAGE" if kind == "hardlink" else "UNSAFE_REPORT_PATH")
            try:
                with output_directory(str(OUTPUT), name, create=True):
                    raise AssertionError("Report store admitted an existing destination")
            except LabError as creation:
                assert creation.code == "REPORT_ALREADY_EXISTS"
            results[kind] = {"status": "PASS", "diagnostic": error.code}
        finally:
            if kind == "hardlink":
                (link / "report-manifest.json").unlink()
                link.rmdir()
            elif kind == "junction":
                link.rmdir()
            else:
                link.unlink()

    def hardlink(path):
        path.mkdir()
        os.link(source, path / "report-manifest.json")

    probe("hardlink", hardlink)
    probe("symlink", lambda path: os.symlink(target, path, target_is_directory=True))
    if os.name == "nt":
        with tempfile.TemporaryDirectory(prefix="defensive-lab-part10-link-") as folder:
            destination = Path(folder)
            (destination / "report-manifest.json").write_bytes(marker.read_bytes())

            def junction(path):
                env = {**os.environ, "LAB_LINK": str(path), "LAB_LINK_TARGET": str(destination)}
                subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                                "$ErrorActionPreference='Stop'; New-Item -ItemType Junction "
                                "-Path $env:LAB_LINK -Target $env:LAB_LINK_TARGET | Out-Null"],
                               check=True, capture_output=True, timeout=10, env=env)
                assert path.is_dir() and os.path.samefile(path, destination)

            probe("junction", junction)
    marker.unlink()
    source.unlink()
    target.rmdir()
    output = ROOT / "build/part10/s02-report-links.json"
    output.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results))


if __name__ == "__main__":
    main()
