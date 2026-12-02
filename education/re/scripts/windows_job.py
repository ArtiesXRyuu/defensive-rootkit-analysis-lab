"""Wait on a Windows child process tree inside a kill-on-close job."""

import ctypes as ct
from ctypes import wintypes as wt
import json
import subprocess
import sys


class BasicLimit(ct.Structure):
    _fields_ = [
        ("process_time", ct.c_longlong), ("job_time", ct.c_longlong), ("flags", wt.DWORD),
        ("min_working_set", ct.c_size_t), ("max_working_set", ct.c_size_t),
        ("active_processes", wt.DWORD), ("affinity", ct.c_size_t),
        ("priority", wt.DWORD), ("scheduling", wt.DWORD),
    ]


class ExtendedLimit(ct.Structure):
    _fields_ = [
        ("basic", BasicLimit), ("io_counters", ct.c_ulonglong * 6),
        ("process_memory", ct.c_size_t), ("job_memory", ct.c_size_t),
        ("peak_process", ct.c_size_t), ("peak_job", ct.c_size_t),
    ]


def run_tree(command, *, cwd, env, log, timeout):
    kernel = ct.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.argtypes = (ct.c_void_p, wt.LPCWSTR)
    kernel.CreateJobObjectW.restype = wt.HANDLE
    kernel.SetInformationJobObject.argtypes = (wt.HANDLE, ct.c_int, ct.c_void_p, wt.DWORD)
    kernel.AssignProcessToJobObject.argtypes = (wt.HANDLE, wt.HANDLE)
    kernel.CloseHandle.argtypes = (wt.HANDLE,)
    job = kernel.CreateJobObjectW(None, None)
    if not job:
        raise OSError("JOB_UNAVAILABLE")
    try:
        options = ExtendedLimit()
        options.basic.flags = 0x00002000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel.SetInformationJobObject(job, 9, ct.byref(options), ct.sizeof(options)):
            raise OSError("JOB_LIMIT_UNAVAILABLE")
        gate = [sys.executable, "-I", "-B", __file__]
        with log.open("xb") as output, subprocess.Popen(
            gate, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=output,
            stderr=subprocess.STDOUT, shell=False, creationflags=subprocess.CREATE_NO_WINDOW,
        ) as process:
            if not kernel.AssignProcessToJobObject(job, int(process._handle)):
                process.kill()
                raise OSError("JOB_ASSIGNMENT_FAILED")
            try:
                process.communicate(json.dumps(command).encode(), timeout=timeout)
            except subprocess.TimeoutExpired:
                kernel.CloseHandle(job)
                job = None
                process.wait(timeout=5)
                raise TimeoutError("LAUNCHER_DEADLINE") from None
            return process.returncode
    finally:
        if job:
            kernel.CloseHandle(job)


if __name__ == "__main__":
    # The parent assigns the gate to the job before allowing it to launch.
    payload = sys.stdin.buffer.read(16385)
    if len(payload) > 16384:
        raise SystemExit(2)
    raise SystemExit(subprocess.call(json.loads(payload), stdin=subprocess.DEVNULL, shell=False))
