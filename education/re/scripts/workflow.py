"""Build and statically analyze only the locally built classroom PE files."""

import argparse
from datetime import UTC, datetime
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

from windows_job import run_tree

ROOT = Path(__file__).resolve().parents[3]
AREA = ROOT / "build/part08"
SAMPLE = ROOT / "education/re/benign_sample"
SCRIPTS = ROOT / "education/re/scripts"
TOOLS = AREA / "tools"
SOURCE_NAMES = ("CMakeLists.txt", "include/worksheet.hpp", "src/worksheet.cpp", "src/main.cpp",
                "tests/worksheet_test.cpp", "tests/expectations.md")
CONFIGURATIONS = ("Debug", "Release")
CAP = 2 * 1024**2
VISUAL_STUDIO = Path("C:/Program Files/Microsoft Visual Studio/18/Community")
CMAKE = VISUAL_STUDIO / "Common7/IDE/CommonExtensions/Microsoft/CMake/CMake/bin/cmake.exe"
CTEST = CMAKE.with_name("ctest.exe")
TOOLSET = VISUAL_STUDIO / "VC/Tools/MSVC/14.52.37025/bin/Hostx64/x64"
DUMPBIN = TOOLSET / "dumpbin.exe"


class LabFailure(Exception):
    pass


def require(condition, code):
    if not condition:
        raise LabFailure(code)


def local_file(path, root):
    require(path.is_file() and path.resolve() == path and path.is_relative_to(root), "UNSAFE_PART08_INPUT")
    for item in (path, *path.parents):
        if item == root.parent:
            break
        require(not getattr(item.lstat(), "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT,
                "UNSAFE_PART08_INPUT")
    return path


def signature(path):
    info = path.stat()
    with path.open("rb") as stream:
        digest = file_digest(stream, "sha256").hexdigest()
    return {"sha256": digest, "size_bytes": info.st_size,
            "mtime_ns": info.st_mtime_ns, "device": info.st_dev, "object_id": info.st_ino}


def sources():
    return {name: signature(local_file(SAMPLE / name, SAMPLE)) for name in SOURCE_NAMES}


def write_json(path, value):
    payload = json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    with path.open("x", encoding="utf-8", newline="\n") as output:
        output.write(payload)


def read_json(path, limit=CAP):
    require(path.is_file() and path.stat().st_size <= limit, "MISSING_OR_OVERSIZED_EVIDENCE")
    return json.loads(path.read_bytes())


def invoke(command, *, cwd=ROOT, timeout=20):
    proc = subprocess.run([str(arg) for arg in command], cwd=cwd, timeout=timeout,
                          capture_output=True, shell=False, check=False)
    require(proc.returncode == 0, "TOOL_COMMAND_FAILED")
    return proc.stdout + proc.stderr


def build():
    require(CMAKE.is_file() and CTEST.is_file() and DUMPBIN.is_file(), "MSVC_TOOLCHAIN_MISSING")
    AREA.mkdir(exist_ok=True)
    require(not (AREA / "source-build-signatures.json").exists(), "BUILD_PROVENANCE_ALREADY_EXISTS")
    baseline = sources()
    build_path = AREA / "sample"
    configure = [CMAKE, "-S", SAMPLE, "-B", build_path, "-G", "Visual Studio 18 2026", "-A", "x64"]
    with (AREA / "verified-configure.log").open("xb") as log:
        require(subprocess.call(configure, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                                timeout=90) == 0, "SAMPLE_CONFIGURE_FAILED")
    for config in CONFIGURATIONS:
        # A fresh verified build emits actual compiler and linker commands.
        with (AREA / f"verified-build-{config}.log").open("xb") as log:
            require(subprocess.call([CMAKE, "--build", build_path, "--config", config, "--clean-first", "--", "/v:diag"],
                                    cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, timeout=120) == 0,
                    "SAMPLE_BUILD_FAILED")
        with (AREA / f"verified-test-{config}.log").open("xb") as log:
            require(subprocess.call([CTEST, "--test-dir", build_path, "-C", config, "--output-on-failure"],
                                    cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, timeout=60) == 0,
                    "SAMPLE_SOURCE_TEST_FAILED")
    require(baseline == sources(), "SOURCE_BUILD_INTEGRITY_FAILED")
    binaries = {}
    for config in CONFIGURATIONS:
        path = local_file(build_path / config / "benign-sample.exe", AREA)
        binaries[config] = signature(path)
    write_json(AREA / "source-build-signatures.json", {"sources": baseline, "binaries": binaries})


def build_commands(config):
    raw = AREA / f"verified-build-{config}.log"
    require(raw.is_file() and raw.stat().st_size < 16 * 1024**2, "BUILD_LOG_MISSING_OR_OVERSIZED")
    text = raw.read_text(encoding="utf-8", errors="replace")
    found = {}
    for line in text.splitlines():
        line = line.strip()
        for source in ("worksheet.cpp", "main.cpp"):
            if source not in found and re.match(r"^.*?\\CL\.exe /c\b", line, re.I) and f'{source}"' in line:
                found[source] = line
        if "link" not in found and re.match(r"^.*?\\link\.exe /OUT:", line, re.I) and 'benign-sample.exe"' in line:
            found["link"] = line
    require(found.keys() == {"worksheet.cpp", "main.cpp", "link"}, "ACTUAL_BUILD_COMMANDS_MISSING")
    flags = ("/Od", "/Ob0", "/Zi") if config == "Debug" else ("/O2", "/Ob2")
    require(all(flag in found["worksheet.cpp"].split() and flag in found["main.cpp"].split() for flag in flags),
            "UNEXPECTED_COMPILER_FLAGS")
    require(("/DEBUG" in found["link"].split()) == (config == "Debug"), "UNEXPECTED_LINKER_FLAGS")

    def clean(line):
        for prefix, label in ((ROOT, "<project>"), (VISUAL_STUDIO, "<msvc>")):
            for spelling in (str(prefix), prefix.as_posix()):
                line = re.sub(re.escape(spelling), lambda _: label, line, flags=re.I)
        return re.sub(r" \(TaskId:[0-9]+\)$", "", line)
    return {key: clean(value) for key, value in found.items()}


def pe_record(path, config, run):
    sys.path.insert(0, str(ROOT / "src"))
    sys.path.insert(0, str(ROOT / "native/tests"))
    from defensive_lab.integrity import hash_file
    from defensive_lab.fixture_io import native_path
    from pe_integration import compare, parse_dumpbin

    staged_name = f"worksheet-{config.lower()}.exe"
    before = signature(path)
    with tempfile.TemporaryDirectory(prefix="defensive-lab-part04-re-pe-") as directory:
        stage = Path(directory) / staged_name
        shutil.copyfile(path, stage)
        first = signature(stage)
        secure = hash_file(directory, staged_name)
        require(secure["sha256"] == first["sha256"] == before["sha256"], "PE_HASH_MISMATCH")
        native = invoke([native_path(), "pe-metadata", "--fixture-root", directory, "--file", staged_name])
        raw = invoke([DUMPBIN, "/HEADERS", stage])
        require(len(native) <= 32768 and len(raw) <= CAP, "PE_OUTPUT_LIMIT")
        metadata = json.loads(native)
        decoded = raw.decode("ascii", errors="replace")
        independent = parse_dumpbin(decoded)
        compare(metadata, independent)
        require(metadata["size_bytes"] == before["size_bytes"] and signature(stage) == first
                and signature(path) == before, "PE_INPUT_CHANGED")
        (run / f"dumpbin-{config}.txt").write_bytes(raw)
    version = re.search(r"COFF/PE Dumper Version ([0-9.]+)", decoded)
    require(version is not None and metadata["architecture"] == "x86_64", "UNEXPECTED_PE_TOOL_OR_ARCH")
    return {"native": metadata, "independent": independent, "dumpbin_version": version.group(1),
            "secure_reader_sha256": secure["sha256"], "original_and_pe_staging_unchanged": True,
            "native_exit_code": 0, "dumpbin_exit_code": 0}


def java_env(run):
    profile = run / "profile"
    profile.mkdir(exist_ok=True)
    env = dict(os.environ)
    for key in ("JDK_HOME", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "JAVA_TOOL_OPTIONS", "GHIDRA_JAVA_HOME"):
        env.pop(key, None)
    env["JAVA_HOME"] = str(TOOLS / "j")
    env["GHIDRA_HEADLESS_MAXMEM"] = "4G"
    env["Path"] = str(TOOLS / "j/bin") + os.pathsep + env.get("Path", "")
    env["USERPROFILE"] = str(profile)
    env["APPDATA"] = str(profile)
    env["LOCALAPPDATA"] = str(profile)
    return env


def runtime(run):
    ghidra = TOOLS / "g"
    java = TOOLS / "j/bin/java.exe"
    javac = java.with_name("javac.exe")
    headless = ghidra / "support/analyzeHeadless.bat"
    require(headless.is_file() and (ghidra / "ghidraRun.bat").is_file(), "GHIDRA_MISSING")
    require(java.is_file() and javac.is_file(), "JDK_MISSING")
    for key, name in (("ghidra", "ghidra"), ("jdk", "jdk")):
        extracted = read_json(AREA / f"install-{name}.json")
        require(extracted["actual_sha256"] == read_json(SCRIPTS / "tool-releases.json")[key]["sha256"],
                "TOOL_PROVENANCE_MISMATCH")
    env = java_env(run)
    info = subprocess.run([java, "-version"], env=env, capture_output=True, timeout=10, check=False)
    compiler = subprocess.run([javac, "-version"], env=env, capture_output=True, timeout=10, check=False)
    observed = info.stderr.decode(errors="replace")
    version = compiler.stdout.decode(errors="replace").strip()
    require(info.returncode == compiler.returncode == 0 and 'version "25.0.5.1"' in observed
            and "Temurin-25.0.5.1+2" in observed and "64-Bit" in observed
            and version == "javac 25.0.5.1", "JDK_NOT_VERIFIED")
    properties = (ghidra / "Ghidra/application.properties").read_text()
    require("application.version=12.2" in properties and "application.java.min=25" in properties,
            "GHIDRA_NOT_VERIFIED")
    launcher = ghidra / "Ghidra/Framework/Utility/lib/Utility.jar"
    support = ghidra / "support/LaunchSupport.jar"
    require(launcher.is_file() and support.is_file(), "GHIDRA_LAUNCH_CLASSES_MISSING")
    profile = run / "profile"
    options = {"user.home": profile, "java.io.tmpdir": profile, "application.settingsdir": profile / "settings",
               "application.cachedir": profile / "cache", "application.tempdir": profile / "tmp"}
    local = [f"-D{key}={value}" for key, value in options.items()]
    config = [java, "-Dstdout.encoding=UTF-8", *local, "-cp", support, "LaunchSupport", ghidra]
    vm_args = invoke([*config, "-vmargs"], cwd=ghidra).decode("utf-8").splitlines()
    require(all(line.startswith(("-D", "--", "-X", "-XX")) for line in vm_args), "UNEXPECTED_GHIDRA_VM_OPTIONS")
    command = [str(java), *vm_args, *local, f"-Dlog4j.configurationFile={SCRIPTS / 'analysis-log.xml'}",
               "-Dfile.encoding=UTF-8", "-Dstdout.encoding=UTF-8", "-Xmx4G",
               "-XX:ParallelGCThreads=2", "-XX:CICompilerCount=2", "-cp", str(launcher),
               "ghidra.Ghidra", "ghidra.app.util.headless.AnalyzeHeadless"]
    return ghidra, command, env

def headless_job(run, runtime_config, target, sha, output):
    ghidra, command, env = runtime_config
    projects = run / "projects"
    projects.mkdir(exist_ok=True)
    arguments = [projects, target.stem, "-import", target, "-loader", "PeLoader",
                 "-scriptPath", SCRIPTS, "-preScript", "WorksheetEvidence.java", "prepare",
                 "-postScript", "WorksheetEvidence.java", "export", output, sha,
                 "-max-cpu", "4", "-analysisTimeoutPerFile", "120",
                 "-log", run / f"{target.stem}-application.log", "-scriptlog", run / f"{target.stem}-script.log"]
    log = run / (target.stem + ".log")
    exit_code = run_tree([*command, *map(str, arguments)], cwd=ghidra, env=env, log=log, timeout=300)
    require(exit_code == 0 and log.stat().st_size <= CAP and output.is_file(), "GHIDRA_EXECUTION_FAILED")
    text = log.read_text(errors="replace")
    require("WORKSHEET_PREPARE" in text and "WORKSHEET_EXPORT_COMPLETE" in text
            and "REPORT: Analysis succeeded" in text,
            "GHIDRA_ANALYSIS_NOT_CONFIRMED")
    require(not re.search(r"(?im)^.*\bERROR\b.*(?:script|analysis)", text),
            "GHIDRA_REPORTED_ERROR")
    return exit_code


def analyze(name):
    require(re.fullmatch(r"[a-z0-9-]{1,32}", name) is not None, "INVALID_RUN_ID")
    parent = AREA / "runs"
    parent.mkdir(exist_ok=True)
    require(parent.resolve() == parent, "UNSAFE_RUN_DIRECTORY")
    run = parent / name
    run.mkdir()
    (run / "input").mkdir()
    recorded = read_json(AREA / "source-build-signatures.json")
    original_sources = sources()
    require(original_sources == recorded["sources"], "SOURCE_BUILD_MISMATCH")
    result = {"schema_version": "0.1.0", "verified_utc": datetime.now(UTC).date().isoformat(),
              "synthetic": True, "variants": []}
    versions = {"compiler": "MSVC 19.52.37029.0", "cmake": "4.3.1-msvc1",
                "ctest": "4.3.1-msvc1", "ghidra": "12.2", "jdk": "Temurin 25.0.5.1+2"}
    for config in CONFIGURATIONS:
        original = local_file(AREA / "sample" / config / "benign-sample.exe", AREA)
        original_record = signature(original)
        require(original_record == recorded["binaries"][config], "BINARY_BUILD_MISMATCH")
        pe = pe_record(original, config, run)
        target = run / "input" / f"worksheet-{config.lower()}.exe"
        shutil.copyfile(original, target)
        staged_record = signature(target)
        require(staged_record["sha256"] == original_record["sha256"], "STAGING_HASH_MISMATCH")
        pdb = original.with_suffix(".pdb")
        pdb_before = signature(local_file(pdb, AREA)) if pdb.is_file() else None
        artifact = {"artifact_id": "artifact-" + sha256(
                    ("part08-worksheet\0" + config + "\0" + original_record["sha256"]).encode()).hexdigest(),
                    "sample_id": "classroom-worksheet", "relative_path": original.relative_to(ROOT).as_posix(),
                    "provenance": "self-compiled", "synthetic": True, "kind": "pe-executable",
                    "configuration": config, "size_bytes": original_record["size_bytes"],
                    "sha256": original_record["sha256"], "architecture": "x86_64", "analysis_eligible": True,
                    "source_files": [{"path": (SAMPLE / source).relative_to(ROOT).as_posix(), "sha256": info["sha256"]}
                                     for source, info in original_sources.items()],
                    "build_command": f"cmake --build build/part08/sample --config {config} --clean-first -- /v:diag",
                    "build_exit_code": 0, "tool_versions": {**versions, "dumpbin": pe["dumpbin_version"]},
                    "actual_commands": build_commands(config),
                    "pdb": {"available": pdb_before is not None,
                            "sha256": None if pdb_before is None else pdb_before["sha256"], "used_by_ghidra": False},
                    "limitations": ["Use only for static analysis of this classroom build.",
                                    "Rebuilds can change PE metadata and the binary SHA-256."]}
        write_json(run / f"provenance-{config}.json", {"artifact": artifact, "pe_comparison": pe})
        result["variants"].append({"artifact": artifact, "pe_comparison": pe, "original": original_record,
                                   "staging": staged_record, "pdb": pdb_before, "status": "prepared"})
    write_json(run / "prepared.json", result)
    configuration = runtime(run)
    for entry in result["variants"]:
        artifact = entry["artifact"]
        config = artifact["configuration"]
        binary = ROOT / artifact["relative_path"]
        target = run / "input" / f"worksheet-{config.lower()}.exe"
        export = run / f"ghidra-{config}.json"
        entry["ghidra_exit_code"] = headless_job(run, configuration, target, artifact["sha256"], export)
        original_ok = signature(binary) == entry["original"]
        staging_ok = signature(target) == entry["staging"]
        pdb = binary.with_suffix(".pdb")
        pdb_ok = (signature(pdb) if pdb.is_file() else None) == entry["pdb"]
        require(original_ok and staging_ok and pdb_ok and sources() == original_sources, "ANALYSIS_INPUT_CHANGED")
        output = read_json(export)
        observed = entry["pe_comparison"]["native"]
        require(output["binary_sha256"] == artifact["sha256"] and output["ghidra_version"] == versions["ghidra"]
                and "Portable Executable" in output["format"]
                and output["language"] == "x86:LE:64:default"
                and int(output["image_base"], 16) == int(observed["image_base"], 16), "GHIDRA_PE_MISMATCH")
        entry["status"] = "complete"
        entry["integrity"] = {"original": original_ok, "staging": staging_ok, "pdb": pdb_ok, "sources": True}
    write_json(run / "completed.json", result)
    print(f"Headless analysis complete for {len(result['variants'])} scoped artifacts.")


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="step", required=True)
    sub.add_parser("build")
    sub.add_parser("analyze").add_argument("run_id")
    args = parser.parse_args()
    try:
        if args.step == "build":
            build()
        else:
            analyze(args.run_id)
    except (LabFailure, OSError, ValueError, AssertionError, subprocess.SubprocessError) as problem:
        detail = str(problem) if isinstance(problem, LabFailure) else type(problem).__name__
        print(f"Part 08 failed: {detail}", file=sys.stderr)
        return 4
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
