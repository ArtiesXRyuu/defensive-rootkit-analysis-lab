"""Use the project's handle-based reader for bounded binary fixture transfer."""

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from threading import Event, Timer

from .deadline import remaining
from .contracts import CHUNK_SIZE, FILE_LIMIT, LabError, relative_path

ROOT_PREFIX = "defensive-lab-part04-"
READ_SECONDS = 8
_NATIVE_ERRORS = {
    b"INVALID_FIXTURE_ROOT": ("INVALID_FIXTURE_ROOT", 3),
    b"PATH_OUTSIDE_ROOT": ("UNSAFE_PATH", 3),
    b"UNSAFE_PATH": ("UNSAFE_PATH", 3),
    b"UNSUPPORTED_FILE_TYPE": ("UNSAFE_PATH", 3),
    b"INVALID_ENCODING": ("UNSAFE_PATH", 3),
    b"FILE_NOT_FOUND": ("FILE_NOT_FOUND", 3),
    b"ACCESS_DENIED": ("ACCESS_DENIED", 3),
    b"FILE_TOO_LARGE": ("FILE_TOO_LARGE", 3),
    b"INPUT_CHANGED": ("INPUT_CHANGED", 4),
    b"SHORT_READ": ("SHORT_READ", 4),
    b"IO_ERROR": ("IO_ERROR", 4),
    b"INTERNAL_ERROR": ("INTERNAL_ERROR", 5),
}


def approved_root(value):
    if type(value) is not str or "\0" in value or any(
        part in {".", ".."} for part in re.split(r"[/\\]", value)
    ):
        raise LabError("INVALID_FIXTURE_ROOT")
    try:
        if len(value.encode("utf-8")) > 1024:
            raise LabError("INVALID_FIXTURE_ROOT")
        candidate = Path(value)
        if not candidate.is_absolute():
            raise LabError("INVALID_FIXTURE_ROOT")
        base = Path(tempfile.gettempdir()).resolve(strict=True)
        relative = candidate.relative_to(base)
    except (OSError, ValueError):
        raise LabError("INVALID_FIXTURE_ROOT") from None
    if not relative.parts or not re.fullmatch(re.escape(ROOT_PREFIX) + r"[A-Za-z0-9_-]{1,64}", relative.parts[0]):
        raise LabError("INVALID_FIXTURE_ROOT")
    return str(candidate)


def native_path(configuration="Release"):
    if configuration not in {"Debug", "Release"}:
        raise ValueError("Unknown native build configuration")
    workspace = Path(__file__).resolve().parents[2]
    name = "defensive-lab-native.exe" if os.name == "nt" else "defensive-lab-native"
    directory = workspace / "build" / "part04" / "native"
    default = (directory / configuration if os.name == "nt" else directory) / name
    if (workspace / "native" / "CMakeLists.txt").is_file():
        return default
    return Path(sys.prefix) / "libexec" / "defensive-lab" / name


def consume(stream, sink, limit):
    header = stream.readline(32)
    if not header:
        raise LabError("SHORT_READ", 4)
    match = re.fullmatch(rb"DFL1 (0|[1-9][0-9]{0,7})\n", header)
    if not match:
        raise LabError("READER_PROTOCOL", 4)
    size = int(match[1])
    if size > limit:
        raise LabError("FILE_TOO_LARGE")
    remaining = size
    while remaining:
        chunk = stream.read(min(CHUNK_SIZE, remaining))
        if not chunk:
            raise LabError("SHORT_READ", 4)
        sink(chunk)
        remaining -= len(chunk)
    if stream.read(1):
        raise LabError("INPUT_CHANGED", 4)
    return size


def transfer(root, filename, sink, *, limit=FILE_LIMIT, configuration="Release", timeout=READ_SECONDS):
    root = approved_root(root)
    filename = relative_path(filename)
    if type(limit) is not int or not 0 <= limit <= FILE_LIMIT:
        raise LabError("RESOURCE_LIMIT")
    argv = [str(native_path(configuration)), "integrity-read", "--fixture-root", root, "--file", filename]
    try:
        proc = subprocess.Popen(argv, shell=False, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError:
        raise LabError("READER_UNAVAILABLE", 4) from None
    with proc:
        expired = Event()

        def expire():
            if proc.poll() is None:
                expired.set()
                proc.kill()

        timer = Timer(remaining(timeout), expire)
        timer.daemon = True
        timer.start()
        problem = None
        try:
            try:
                size = consume(proc.stdout, sink, limit)
            except LabError as error:
                problem = error
                if error.code != "SHORT_READ" and proc.poll() is None:
                    proc.kill()
            except OSError:
                if proc.poll() is None:
                    proc.kill()
                problem = LabError("IO_ERROR", 4)
            status = proc.wait()
            message = proc.stderr.read(512)
            if expired.is_set():
                raise LabError("READ_TIMEOUT", 4)
            if problem is not None and problem.code != "SHORT_READ":
                raise problem
            if status:
                match = re.match(rb"Error: ([A-Z_]+):", message)
                code = _NATIVE_ERRORS.get(match[1] if match else b"", ("IO_ERROR", 4))
                raise LabError(*code)
            if problem is not None:
                raise problem
            if message:
                raise LabError("READER_PROTOCOL", 4)
            return size
        finally:
            timer.cancel()
            if proc.poll() is None:
                proc.kill()
            timer.join()


def read_record(root, filename, byte_limit):
    data = bytearray()
    transfer(root, filename, data.extend, limit=byte_limit)
    return bytes(data)
