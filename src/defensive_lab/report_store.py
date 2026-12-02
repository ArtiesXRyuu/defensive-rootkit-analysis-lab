"""Confine report files to a pinned, separate project output directory."""

from contextlib import ExitStack, contextmanager
from pathlib import Path
import os
import re
import stat

from .contracts import LabError, relative_path

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "build" / "part09" / "cases"
FILES = ("case-manifest.json", "timeline.json", "report.json", "report.html", "report-manifest.json")


def package_id(value):
    if type(value) is not str or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,47}", value):
        raise LabError("UNSAFE_REPORT_PATH")
    return relative_path(value, "UNSAFE_REPORT_PATH")


if os.name == "nt":
    import ctypes as ct
    from ctypes import wintypes as wt
    import msvcrt

    kernel = ct.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = (wt.LPCWSTR, wt.DWORD, wt.DWORD, ct.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE)
    kernel.CreateFileW.restype = wt.HANDLE
    kernel.CloseHandle.argtypes = (wt.HANDLE,)
    kernel.GetFileAttributesW.argtypes = (wt.LPCWSTR,)
    kernel.GetFileAttributesW.restype = wt.DWORD
    INVALID = ct.c_void_p(-1).value

    @contextmanager
    def pinned_directory(path):
        handle = kernel.CreateFileW(str(path), 0x80, 1, None, 3, 0x02200000, None)
        if handle == INVALID:
            raise LabError("UNSAFE_REPORT_PATH")
        try:
            attributes = kernel.GetFileAttributesW(str(path))
            if attributes == 0xffffffff or attributes & 0x400 or not attributes & 0x10:
                raise LabError("UNSAFE_REPORT_PATH")
            yield path
        finally:
            kernel.CloseHandle(handle)

    def read_handle(directory, name):
        path = directory / name
        handle = kernel.CreateFileW(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
        if handle == INVALID:
            raise LabError("INVALID_REPORT_PACKAGE")
        try:
            attributes = kernel.GetFileAttributesW(str(path))
            if attributes == 0xffffffff or attributes & (0x10 | 0x400):
                raise LabError("INVALID_REPORT_PACKAGE")
            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            kernel.CloseHandle(handle)
            raise
        return fd

    def create_dir(parent, name):
        os.mkdir(parent / name)

    def create_handle(parent, name):
        return os.open(parent / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_BINARY, 0o600)

else:
    @contextmanager
    def pinned_directory(path, parent=None):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            yield fd
        finally:
            os.close(fd)

    def read_handle(directory, name):
        return os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)

    def create_dir(parent, name):
        os.mkdir(name, 0o700, dir_fd=parent)

    def create_handle(parent, name):
        return os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)


@contextmanager
def output_directory(requested, package, *, create=False):
    name = package_id(package)
    specified = Path(requested)
    if not specified.is_absolute() or specified != OUTPUT or ".." in specified.parts:
        raise LabError("UNSAFE_REPORT_PATH")
    with ExitStack() as guards:
        try:
            current = guards.enter_context(pinned_directory(ROOT))
            for component in ("build", "part09", "cases"):
                if os.name == "nt":
                    current = guards.enter_context(pinned_directory(current / component))
                else:
                    current = guards.enter_context(pinned_directory(component, current))
            if create:
                try:
                    create_dir(current, name)
                except FileExistsError:
                    raise LabError("REPORT_ALREADY_EXISTS") from None
            if os.name == "nt":
                target = guards.enter_context(pinned_directory(current / name))
            else:
                target = guards.enter_context(pinned_directory(name, current))
        except OSError:
            raise LabError("UNSAFE_REPORT_PATH") from None
        yield target


def write_output(directory, name, payload):
    if name not in FILES:
        raise LabError("UNSAFE_REPORT_PATH")
    try:
        with os.fdopen(create_handle(directory, name), "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        raise LabError("REPORT_ALREADY_EXISTS") from None
    except OSError:
        raise LabError("IO_ERROR", 4) from None


def read_output(directory, name, limit):
    if name not in FILES:
        raise LabError("INVALID_REPORT_PACKAGE")
    try:
        with os.fdopen(read_handle(directory, name), "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > limit:
                raise LabError("INVALID_REPORT_PACKAGE")
            raw = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
            if len(raw) != before.st_size or (before.st_size, before.st_mtime_ns, before.st_ino) != (
                    after.st_size, after.st_mtime_ns, after.st_ino):
                raise LabError("INVALID_REPORT_PACKAGE")
            return raw
    except OSError:
        raise LabError("INVALID_REPORT_PACKAGE") from None
