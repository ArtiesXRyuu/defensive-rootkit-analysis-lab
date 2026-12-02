"""CLI, static tool, and integrity tests for newly generated PE fixtures."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests/fixtures/pe"))
from synthetic import LIMIT, cases, materialize


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def invoke(program, *args):
    return subprocess.run([str(program), *map(str, args)], capture_output=True, timeout=8, check=False)


def pe(args, root, name):
    return invoke(args.cli, "pe-metadata", "--fixture-root", root, "--file", name)


def read_result(result, path, schema):
    require(result.returncode == 0 and not result.stderr, (path, result.returncode, result.stderr))
    require(len(result.stdout) <= 32768, "PE JSON byte limit exceeded")
    parsed = json.loads(result.stdout.decode("utf-8", errors="strict"))
    require(set(parsed) == set(schema["required"]), "Unexpected result shape")
    for key, value in {"relative_path": path, "schema_version": "0.1.0", "analysis_status": "completed",
                       "file_type": "regular", "errors": []}.items():
        require(parsed[key] == value, (key, parsed[key]))
    require(re.fullmatch(schema["properties"]["image_base"]["pattern"], parsed["image_base"]), "Image base format")
    sections = parsed["sections"]
    require(len(sections) == parsed["number_of_sections"] and 1 <= len(sections) <= 96, "Section count")
    for section in sections:
        require(set(section) == set(schema["properties"]["sections"]["items"]["required"]), "Section keys")
        require(re.fullmatch(r"[0-9a-f]{16}", section["name_bytes_hex"]), "Section bytes")
    require(type(parsed["size_bytes"]) is int and 0 <= parsed["size_bytes"] <= LIMIT, "File size")
    return parsed


def reject(result, code, diagnostic, root):
    require(result.returncode == code and not result.stdout and
            result.stderr.startswith(f"Error: {diagnostic}:".encode("ascii")),
            (code, diagnostic, result.returncode, result.stdout, result.stderr))
    normalized = result.stderr.decode("utf-8").casefold()
    require(str(root).casefold() not in normalized, "Absolute fixture path leaked")


def record(path):
    stat = path.stat()
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return digest, stat.st_size, stat.st_mtime_ns, stat.st_dev, stat.st_ino


def parse_dumpbin(text):
    def value(block, label):
        match = re.search(r"^\s*([0-9a-f]+)[ \t]+" + label + r"(?:[ \t]|\r?$)", block, re.M | re.I)
        require(match is not None, f"DUMPBIN did not report {label}")
        return int(match.group(1), 16)

    blocks = re.split(r"^\s*SECTION HEADER #[0-9A-F]+\s*$", text, flags=re.M | re.I)
    header = blocks[0]
    machine = value(header, "machine")
    magic = value(header, "magic #")
    require(machine in {0x14C, 0x8664} and magic in {0x10B, 0x20B}, "Unexpected compiled fixture")
    fields = {
        "machine": "machine", "number_of_sections": "number of sections",
        "timestamp_raw": "time date stamp", "optional_header_size": "size of optional header",
        "characteristics": "characteristics", "entry_point_rva": "entry point",
        "section_alignment": "section alignment", "file_alignment": "file alignment",
        "size_of_image": "size of image", "size_of_headers": "size of headers", "subsystem": "subsystem",
    }
    result = {field: value(header, label) for field, label in fields.items()}
    result["pe_format"] = {0x10B: "PE32", 0x20B: "PE32+"}[magic]
    result["architecture"] = {0x14C: "x86", 0x8664: "x86_64"}[machine]
    result["image_base"] = f"0x{value(header, 'image base'):016x}"
    result["sections"] = []
    section_fields = {
        "virtual_size": "virtual size", "virtual_address": "virtual address",
        "raw_size": "size of raw data", "raw_offset": "file pointer to raw data", "characteristics": "flags",
    }
    for block in blocks[1:]:
        match = re.search(r"^[ \t]+(\S{1,8})[ \t]+name[ \t]*\r?$", block, re.M)
        require(match is not None, "DUMPBIN section name missing")
        name = match.group(1)
        normalized = {field: value(block, label) for field, label in section_fields.items()}
        result["sections"].append({"name": name, "name_bytes_hex": name.encode("ascii").ljust(8, b"\0").hex(),
                                   **normalized})
    require(len(result["sections"]) == result["number_of_sections"], "DUMPBIN section count")
    return result


def independent(args, root, schema):
    if any(path is None or not path.is_file() for path in (args.dumpbin, args.x86, args.x64)):
        if sys.platform == "win32":
            raise AssertionError("Compiled PE32/PE32+ and DUMPBIN are required on this Windows run")
        print("Independent comparison NOT RUN: no configured DUMPBIN/compiled fixtures")
        return 77
    evidence = {}
    for name, source, machine, format_ in (
        ("compiled-x86.exe", args.x86, 0x14C, "PE32"), ("compiled-x64.exe", args.x64, 0x8664, "PE32+")
    ):
        target = root / name
        shutil.copyfile(source, target)
        before = record(target)
        observed = read_result(pe(args, root, name), name, schema)
        require(before == record(target), f"{name} changed after native parse")
        dump = invoke(args.dumpbin, "/HEADERS", target)
        require(dump.returncode == 0 and not dump.stderr, (name, dump.returncode, dump.stderr))
        text = dump.stdout.decode("ascii", errors="replace")
        expected = parse_dumpbin(text)
        require(expected["machine"] == machine and expected["pe_format"] == format_, name)
        compare(observed, expected)
        require(observed["size_bytes"] == before[1] and before == record(target), f"{name} changed after DUMPBIN")
        version = re.search(r"COFF/PE Dumper Version ([\d.]+)", text)
        require(version is not None, "DUMPBIN version not found")
        evidence[name] = {"tool": "DUMPBIN /HEADERS", "tool_version": version.group(1),
                          "exit": dump.returncode, "sha256": before[0], "size_bytes": before[1],
                          "normalized": expected}
        print(f"{name}: {format_} sections={len(expected['sections'])}, dumpbin={dump.returncode}, SHA-256={before[0]}")
    if args.evidence is not None:
        args.evidence.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    return 0


def compare(actual, expected):
    for field, value in expected.items():
        require(actual[field] == value, (field, value, actual[field]))


def run(args, root, schema, golden):
    fixtures = cases()
    group = args.group
    if group == "independent":
        return independent(args, root, schema)
    if group in {"pe32", "pe32plus"}:
        name = "synthetic32.bin" if group == "pe32" else "synthetic64.bin"
        materialize(root, [name])
        compare(read_result(pe(args, root, name), name, schema), golden[name])
    elif group in {"headers", "sections", "malformed"}:
        if group == "headers":
            selected = [name for name in fixtures if name.startswith(
                ("empty", "dos-", "mz-", "offset-", "signature-", "coff-", "optional-", "headers-"))]
        elif group == "sections":
            selected = [name for name in fixtures if name.startswith(("section", "raw-"))]
        else:
            selected = [name for name in fixtures if name.startswith(("machine-", "magic-", "mismatch-"))]
        materialize(root, selected)
        for name in selected:
            reject(pe(args, root, name), 6, fixtures[name][1], root)
        print(f"{group}: {len(selected)} rejected")
    elif group == "limits":
        materialize(root, ["max-sections.bin", "oversize.bin"])
        result = read_result(pe(args, root, "max-sections.bin"), "max-sections.bin", schema)
        require(len(result["sections"]) == 96 and result["sections"][-1]["name"] == r"\xff" * 8, "Maximum sections")
        reject(pe(args, root, "oversize.bin"), 3, "FILE_TOO_LARGE", root)
    elif group == "cli":
        name = "header-only \u00e7.bin"
        (root / name).write_bytes(fixtures["synthetic32.bin"][0])
        first = pe(args, root, name)
        compare(read_result(first, name, schema), golden["synthetic32.bin"])
        second = invoke(args.cli, "pe-metadata", "--file", name, "--fixture-root", root)
        require(first.stdout == second.stdout and second.returncode == 0 and not second.stderr, "Nondeterministic JSON")
        help_ = invoke(args.cli, "--help")
        require(help_.returncode == 0 and b"pe-metadata" in help_.stdout and not help_.stderr, "Help regression")
        for request in [("pe-metadata",), ("pe-metadata", "--file", name, "--file", name),
                        ("pe-metadata", "--fixture-root", root, "--unknown", name)]:
            reject(invoke(args.cli, *request), 2, "INVALID_ARGUMENTS", root)
        reject(pe(args, root, "../outside.bin"), 3, "PATH_OUTSIDE_ROOT", root)
        reject(pe(args, root, "missing.bin"), 3, "FILE_NOT_FOUND", root)
    elif group == "integrity":
        selected = [*fixtures, "oversize.bin"]
        materialize(root, selected)
        before = {name: record(root / name) for name in selected}
        for name in fixtures:
            error = fixtures[name][1]
            if error:
                reject(pe(args, root, name), 6, error, root)
            else:
                read_result(pe(args, root, name), name, schema)
        reject(pe(args, root, "oversize.bin"), 3, "FILE_TOO_LARGE", root)
        after = {name: record(root / name) for name in selected}
        require(before == after, "Fixture digest or identity changed")
        require(all(item[4] for item in before.values()), "Fixture identity unavailable")
        print(f"{len(before)}/{len(before)} unchanged after successful and rejected PE calls")
    else:
        raise AssertionError("Unknown test group")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("cli", "schema", "golden", "dumpbin", "x86", "x64", "evidence"):
        parser.add_argument(f"--{name}", type=Path, required=name in {"cli", "schema", "golden"})
    parser.add_argument("--group", required=True)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="defensive-lab-part03-") as scratch:
        fixture_root = Path(scratch).resolve(strict=True)
        schema = json.loads(options.schema.read_text(encoding="utf-8"))
        golden = json.loads(options.golden.read_text(encoding="utf-8"))
        raise SystemExit(run(options, fixture_root, schema, golden))
