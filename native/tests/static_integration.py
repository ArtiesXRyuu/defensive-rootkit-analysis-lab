"""Generate disposable benign fixtures and exercise the actual Part 02 CLI."""

from contextlib import contextmanager
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


MAX_SIZE = 16 * 1024 * 1024
UNICODE_PATH = "sub/space \u0131 \u96ea \U0001f642.bin"
CLI, CORE, SCHEMA = map(Path, sys.argv[1:4])
VERSION, GROUP = sys.argv[4:6]


def require(condition, context):
    if not condition:
        raise AssertionError(context)


def generate(root):
    root.mkdir()
    (root / "sub").mkdir()
    contents = {
        "empty.bin": b"",
        "single.bin": b"*",
        "sub/short.bin": b"\0A\x7f\xff",
        "normal.txt": "laboratory fixture: \u00e9\n".encode("utf-8"),
        "synthetic.bin": bytes(range(256)) * 4,
        UNICODE_PATH: b"benign",
    }
    sizes = {name: len(data) for name, data in contents.items()}
    for name, data in contents.items():
        (root / name).write_bytes(data)
    sizes.update({"limit.bin": MAX_SIZE, "oversized.bin": MAX_SIZE + 1})
    for name in ("limit.bin", "oversized.bin"):
        with (root / name).open("xb") as handle:
            handle.truncate(sizes[name])
    return sizes


def invoke(*args):
    return subprocess.run([str(CLI), *map(str, args)], capture_output=True, timeout=8, check=False)


def metadata(root, name):
    return invoke("metadata", "--fixture-root", root, "--file", name)


def success(result, relative, size):
    require(result.returncode == 0 and not result.stderr, (relative, result.returncode, result.stderr))
    require(len(result.stdout) <= 8192, "Output limit")
    text = result.stdout.decode("utf-8", errors="strict")
    actual = json.loads(text)
    require(actual == {
        "schema_version": "0.1.0",
        "relative_path": relative,
        "size_bytes": size,
        "file_type": "regular",
        "analysis_status": "completed",
        "tool_version": VERSION,
        "errors": [],
        "limitations": ["Content was not inspected."],
    }, (relative, actual))
    require(type(actual["size_bytes"]) is int, "Expected integer")


def failed(result, code, error, base):
    expected = f"Error: {error}:".encode("ascii")
    require(result.returncode == code and not result.stdout and result.stderr.startswith(expected),
            (result.returncode, error, result.stdout, result.stderr))
    text = result.stderr.decode("utf-8", errors="strict").lower()
    require(str(base).lower() not in text, "Private fixture root in error output")


def check_cli(root, sizes):
    help_result = invoke("--help")
    require(help_result.returncode == 0 and b"metadata" in help_result.stdout and not help_result.stderr, "help")
    version_result = invoke("--version")
    require(version_result.returncode == 0 and version_result.stdout.strip().decode() == VERSION
            and not version_result.stderr, "version")
    for name, size in sizes.items():
        if name == "oversized.bin":
            failed(metadata(root, name), 3, "FILE_TOO_LARGE", root)
        else:
            result = metadata(root, name)
            success(result, name, size)
            require(result.stdout == metadata(root, name).stdout, "Nondeterministic metadata")
    success(invoke("metadata", "--file", "single.bin", "--fixture-root", root), "single.bin", 1)
    for args in [
        ("metadata",), ("metadata", "--fixture-root", root),
        ("metadata", "--fixture-root", root, "--file", ""),
        ("metadata", "--fixture-root", root, "--unknown", "single.bin"),
        ("metadata", "--file", "single.bin", "--file", "single.bin"),
        ("metadata", "--fixture-root", root, "--fixture-root", root),
        ("metadata", "--fixture-root", root, "--file", "single.bin", "--help"),
    ]:
        failed(invoke(*args), 2, "INVALID_ARGUMENTS", root)
    for invalid_root in ("relative", root / "missing", root / "normal.txt", root.anchor, "//example.invalid/share"):
        failed(metadata(invalid_root, "single.bin"), 3, "INVALID_FIXTURE_ROOT", root)
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    contract = json.loads(metadata(root, "single.bin").stdout)
    require(set(schema["required"]) == set(contract) == set(schema["properties"]), "Schema keys")
    require(schema["properties"]["size_bytes"]["maximum"] == MAX_SIZE, "Schema size limit")
    require(schema["properties"]["schema_version"]["const"] == contract["schema_version"], "Schema version")
    pattern = schema["properties"]["relative_path"]["pattern"]
    for value in (UNICODE_PATH, "single.bin", ".ordinary"):
        require(re.fullmatch(pattern, value) is not None, "Schema excludes valid path")
    for value in ("../x", "x/../y", "./x", "x//y", "/a", "a:b", "x\\y", "x\n"):
        require(re.fullmatch(pattern, value) is None, "Schema admits unsafe path")
    print("CLI: 7 accepted files, 1 oversized file, usage errors, deterministic UTF-8 and draft contract checks")


@contextmanager
def junction(base, target):
    path = base / "fixture" / "junction"
    # The local temp path and generated names are constrained before use with cmd.exe.
    if not re.fullmatch(r"[\w .:\\#!{}-]+", str(path)) or not re.fullmatch(r"[\w .:\\#!{}-]+", str(target)):
        print("JUNCTION NOT RUN: unsupported temporary path")
        yield None
        return
    result = subprocess.run(["cmd.exe", "/d", "/v:off", "/c", "mklink", "/J", str(path), str(target)],
                            capture_output=True, timeout=8, check=False)
    if result.returncode:
        print(f"JUNCTION NOT RUN: creation exit={result.returncode}")
        yield None
        return
    try:
        yield path
    finally:
        os.rmdir(path)


def check_path(root, base):
    sibling = base / "fixture-extra"
    sibling.mkdir()
    (sibling / "outside.bin").write_bytes(b"benign sibling")
    for name, error in [
        ("../fixture-extra/outside.bin", "PATH_OUTSIDE_ROOT"),
        (str(sibling / "outside.bin"), "PATH_OUTSIDE_ROOT"),
        ("sub/../single.bin", "PATH_OUTSIDE_ROOT"),
        ("//example.invalid/share/name", "PATH_OUTSIDE_ROOT"),
        (r"\\?\C:\device", "PATH_OUTSIDE_ROOT"),
        (r"\\.\NUL", "PATH_OUTSIDE_ROOT"),
        ("normal.txt:stream", "UNSAFE_PATH"),
        ("sub//short.bin", "UNSAFE_PATH"),
        ("sub", "UNSUPPORTED_FILE_TYPE"),
        ("missing.bin", "FILE_NOT_FOUND"),
    ]:
        failed(metadata(root, name), 3, error, base)
    success(metadata(root, "sub/short.bin"), "sub/short.bin", 4)

    if os.name == "nt":
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        create = kernel.CreateFileW
        create.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
                           ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
        create.restype = ctypes.c_void_p
        close = kernel.CloseHandle
        close.argtypes = [ctypes.c_void_p]
        close.restype = ctypes.c_int
        locked = create(str(root / "single.bin"), 0x80000000, 0, None, 3, 0, None)
        require(locked not in (None, ctypes.c_void_p(-1).value), "Cannot create benign sharing denial")
        try:
            failed(metadata(root, "single.bin"), 3, "ACCESS_DENIED", base)
        finally:
            close(locked)
        print("ACCESS_DENIED PASS: exclusive sharing")
    else:
        fifo = root / "pipe"
        os.mkfifo(fifo)
        failed(metadata(root, "pipe"), 3, "UNSUPPORTED_FILE_TYPE", base)
        print("FIFO PASS")
    print("Path validation PASS")


def check_link(root, base, kind):
    sibling = base / "fixture-extra"
    sibling.mkdir()
    target = sibling / "outside.bin"
    target.write_bytes(b"benign sibling")
    if kind == "junction":
        if os.name != "nt":
            print("JUNCTION NOT RUN: Windows-specific")
            return 77
        with junction(base, sibling) as linked:
            if linked is None:
                return 77
            failed(metadata(root, "junction/outside.bin"), 3, "UNSAFE_PATH", base)
            failed(metadata(linked, "outside.bin"), 3, "UNSAFE_PATH", base)
            failed(metadata(linked / "missing", "single.bin"), 3, "UNSAFE_PATH", base)
        print("JUNCTION PASS: fixture child and root")
        return 0
    link = root / "linked.bin"
    directory_link = root / "linked-directory"
    try:
        if kind == "symlink":
            link.symlink_to(target)
            directory_link.symlink_to(sibling, target_is_directory=True)
        else:
            os.link(target, link)
    except OSError as error:
        if isinstance(error, PermissionError) or getattr(error, "winerror", None) == 1314:
            print(f"{kind.upper()} NOT RUN: OS error {error.winerror if os.name == 'nt' else error.errno}")
            return 77
        raise
    if kind == "symlink":
        require(link.is_symlink() and directory_link.is_symlink(), "Expected actual symlink objects")
        failed(metadata(root, "linked-directory/outside.bin"), 3, "UNSAFE_PATH", base)
        failed(metadata(directory_link, "outside.bin"), 3, "UNSAFE_PATH", base)
    else:
        require(link.stat().st_nlink >= 2 and os.path.samefile(target, link), "Expected an actual hardlink")
    failed(metadata(root, link.name), 3, "UNSAFE_PATH", base)
    print(f"{kind.upper()} PASS")
    return 0



def signature(path):
    stat = path.stat()
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    return digest, stat.st_size, stat.st_mtime_ns, stat.st_dev, stat.st_ino


def check_integrity(root, sizes):
    before = {name: signature(root / name) for name in sizes}
    for name, size in sizes.items():
        result = metadata(root, name)
        if name == "oversized.bin":
            failed(result, 3, "FILE_TOO_LARGE", root)
        else:
            success(result, name, size)
    failed(metadata(root, "../fixture/single.bin"), 3, "PATH_OUTSIDE_ROOT", root)
    failed(metadata(root, root / "single.bin"), 3, "PATH_OUTSIDE_ROOT", root)
    failed(metadata(root, "single.bin:stream"), 3, "UNSAFE_PATH", root)
    after = {name: signature(root / name) for name in sizes}
    require(before == after, "Input content, size, write time or identity changed")
    require(all(values[4] for values in before.values()), "Missing file identity")
    print(f"INTEGRITY PASS: {len(before)}/{len(after)} SHA-256, size, mtime and file identities matched")


with tempfile.TemporaryDirectory(prefix="defensive-lab-part02-") as scratch:
    base = Path(scratch).resolve(strict=True)
    root = base / "fixture"
    sizes = generate(root)
    if GROUP == "reader":
        subprocess.run([str(CORE), "reader", str(root)], check=True, timeout=8)
    elif GROUP == "path":
        check_path(root, base)
    elif GROUP in ("symlink", "junction", "hardlink"):
        raise SystemExit(check_link(root, base, GROUP))
    elif GROUP == "cli":
        check_cli(root, sizes)
    elif GROUP == "integrity":
        check_integrity(root, sizes)
    else:
        raise SystemExit("Unknown test group")
