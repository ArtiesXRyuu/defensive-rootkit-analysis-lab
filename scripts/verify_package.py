"""Build and smoke-test a wheel outside the repository cwd using pinned local tools."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build/part10"


def checked(args, cwd=ROOT):
    result = subprocess.run([str(item) for item in args], cwd=cwd, check=True,
                            capture_output=True, timeout=100)
    return result.stdout.decode("utf-8", errors="replace").strip()


def main():
    run = Path(tempfile.mkdtemp(prefix="package-", dir=BUILD))
    source = run / "source"
    source.mkdir()
    for name in ("pyproject.toml", "README.md"):
        shutil.copyfile(ROOT / name, source / name)
    for name in ("src", "rules", "schemas"):
        shutil.copytree(ROOT / name, source / name, ignore=shutil.ignore_patterns("__pycache__", "*.egg-info"))
    dist = run / "dist"
    checked([sys.executable, "-B", "-m", "build", "--no-isolation", "--outdir", dist, source])
    wheel, = dist.glob("*.whl")
    archive, = dist.glob("*.tar.gz")
    forbidden = {".exe", ".sys", ".dll", ".pdb", ".log", ".obj", ".zip"}
    with ZipFile(wheel) as package:
        members = package.namelist()
        assert not any(Path(name).suffix.lower() in forbidden for name in members)
        assert any(name.endswith("/schemas/report.schema.json") for name in members)
        assert any(name.endswith("/rules/sigma/process.yml") for name in members)
        metadata = package.read(next(name for name in members if name.endswith("/METADATA"))).decode()
        assert "Version: 0.1.0" in metadata and "Provides-Extra: analysis" in metadata
    with tarfile.open(archive) as package:
        assert not any(Path(item.name).suffix.lower() in forbidden for item in package.getmembers())
    target = run / "installed"
    checked([sys.executable, "-m", "venv", target])
    python = target / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    cli = target / ("Scripts/defensive-lab.exe" if os.name == "nt" else "bin/defensive-lab")
    checked([python, "-m", "pip", "--disable-pip-version-check", "install", "--no-index", "--no-deps", wheel])
    outside = run / "outside"
    outside.mkdir()
    assert checked([cli, "--version"], outside) == "0.1.0"
    found = checked([python, "-I", "-B", "-c",
                     "from defensive_lab.forensic_schema import FOLDER; print((FOLDER/'report.schema.json').is_file())"], outside)
    assert found == "True"
    from hashlib import sha256
    import json
    native_name = "defensive-lab-native.exe" if os.name == "nt" else "defensive-lab-native"
    native_dir = ROOT / "build/part04/native"
    source_native = (native_dir / "Release" if os.name == "nt" else native_dir) / native_name
    helper = target / "libexec/defensive-lab" / native_name
    helper.parent.mkdir(parents=True)
    shutil.copyfile(source_native, helper)
    if os.name != "nt":
        helper.chmod(0o755)
    with tempfile.TemporaryDirectory(prefix="defensive-lab-part04-wheel-") as folder:
        payload = b"Wheel smoke test.\n"
        (Path(folder) / "note.txt").write_bytes(payload)
        checked_hash = json.loads(checked([cli, "hash", "--fixture-root", folder, "--file", "note.txt"], outside))
        assert checked_hash["sha256"] == sha256(payload).hexdigest()
    for path in (wheel, archive):
        print(path.name, sha256(path.read_bytes()).hexdigest())
    print(f"Installed CLI, portable rules and schema resources verified outside source cwd. Wheel files: {len(members)}.")


if __name__ == "__main__":
    main()
