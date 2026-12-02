"""Run the local CLI within a bounded process tree and bounded streams."""

import os
from pathlib import Path
import signal
import subprocess
import sys
from threading import Lock, Thread
from time import monotonic

from .contracts import LabError, OUTPUT_LIMIT
from .deadline import ENV

BUDGET = 30.0
ERROR_LIMIT = 64 * 1024
WORKER = Path(__file__).resolve().with_name("cli_worker.py")


if os.name == "nt":
    import ctypes as ct
    from ctypes import wintypes as wt

    class Basic(ct.Structure):
        _fields_ = [("process", ct.c_longlong), ("job", ct.c_longlong), ("flags", wt.DWORD),
                    ("min", ct.c_size_t), ("max", ct.c_size_t), ("active", wt.DWORD),
                    ("affinity", ct.c_size_t), ("priority", wt.DWORD), ("scheduling", wt.DWORD)]

    class Limits(ct.Structure):
        _fields_ = [("basic", Basic), ("io", ct.c_ulonglong * 6), ("memory", ct.c_size_t * 4)]

    class Tree:
        options = {"creationflags": subprocess.CREATE_NO_WINDOW}

        def __init__(self):
            self.lock = Lock()
            kernel = self.kernel = ct.WinDLL("kernel32", use_last_error=True)
            kernel.CreateJobObjectW.argtypes = (ct.c_void_p, wt.LPCWSTR)
            kernel.CreateJobObjectW.restype = wt.HANDLE
            kernel.CloseHandle.argtypes = (wt.HANDLE,)
            kernel.SetInformationJobObject.argtypes = (wt.HANDLE, ct.c_int, ct.c_void_p, wt.DWORD)
            kernel.AssignProcessToJobObject.argtypes = (wt.HANDLE, wt.HANDLE)
            self.handle = kernel.CreateJobObjectW(None, None)
            params = Limits()
            params.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if not self.handle or not kernel.SetInformationJobObject(self.handle, 9, ct.byref(params), ct.sizeof(params)):
                self.stop()
                raise OSError("Job object unavailable")

        def bind(self, process):
            if not self.kernel.AssignProcessToJobObject(self.handle, int(process._handle)):
                process.kill()
                raise OSError("Job enrollment failed")

        def stop(self):
            with self.lock:
                if self.handle:
                    self.kernel.CloseHandle(self.handle)
                    self.handle = None
else:
    class Tree:
        options = {"start_new_session": True}

        def __init__(self):
            self.pid = None
            self.lock = Lock()

        def bind(self, process):
            self.pid = process.pid

        def stop(self):
            with self.lock:
                if self.pid is not None:
                    try:
                        os.killpg(self.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    self.pid = None


def run_command(args, seconds=BUDGET, *, worker=WORKER):
    if not 0 < seconds <= BUDGET:
        raise LabError("INVALID_ARGUMENTS", 2)
    expires = monotonic() + seconds
    try:
        tree = Tree()
        try:
            with subprocess.Popen([sys.executable, "-I", "-B", str(worker), *args],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  shell=False, env={**os.environ, ENV: str(expires)}, **tree.options) as proc:
                tree.bind(proc)
                streams = (bytearray(), bytearray())

                def drain(source, target, limit):
                    try:
                        with source:
                            while len(target) <= limit:
                                chunk = source.read(min(65536, limit + 1 - len(target)))
                                if not chunk:
                                    return
                                target.extend(chunk)
                            tree.stop()
                    except OSError:
                        pass

                readers = [Thread(target=drain, args=(source, output, limit), daemon=True)
                           for source, output, limit in zip(
                               (proc.stdout, proc.stderr), streams, (OUTPUT_LIMIT, ERROR_LIMIT), strict=True)]
                for reader in readers:
                    reader.start()
                try:
                    with proc.stdin:
                        proc.stdin.write(b"1")
                    status = proc.wait(timeout=max(0.0, expires - monotonic()))
                except subprocess.TimeoutExpired:
                    tree.stop()
                    proc.wait(timeout=5)
                    raise LabError("COMMAND_TIMEOUT", 4) from None
                finally:
                    tree.stop()
                    for reader in readers:
                        reader.join()
                if len(streams[0]) > OUTPUT_LIMIT or len(streams[1]) > ERROR_LIMIT:
                    raise LabError("RESOURCE_LIMIT")
                if status not in {0, 2, 3, 4, 5}:
                    raise LabError("COMMAND_WORKER_ERROR", 4)
                if (status == 0 and streams[1]) or (status != 0 and streams[0]):
                    raise LabError("COMMAND_WORKER_ERROR", 4)
                return status, bytes(streams[0]), bytes(streams[1])
        finally:
            tree.stop()
    except (OSError, subprocess.SubprocessError):
        raise LabError("COMMAND_WORKER_ERROR", 4) from None


def main():
    try:
        status, stdout, stderr = run_command(sys.argv[1:])
    except LabError as error:
        print(f"error: {error.code}: {error}", file=sys.stderr)
        return error.exit_code
    sys.stdout.buffer.write(stdout)
    sys.stderr.buffer.write(stderr)
    return status
