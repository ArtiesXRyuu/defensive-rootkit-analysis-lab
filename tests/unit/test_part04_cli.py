"""End-to-end CLI, native size agreement, and unchanged fixture evidence."""

import ctypes
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from defensive_lab.contracts import OUTPUT_LIMIT
from defensive_lab.fixture_io import ROOT_PREFIX, native_path
from defensive_lab.integrity import hash_file
from test_integrity import ABC, signature
from test_ioc import ACTIVE, FIXTURES

WORKSPACE = Path(__file__).resolve().parents[2]


class Part04CliTests(unittest.TestCase):
    def setUp(self):
        context = tempfile.TemporaryDirectory(prefix=ROOT_PREFIX)
        self.addCleanup(context.cleanup)
        self.root = Path(context.name).resolve(strict=True)
        self.records = self.root / "records"
        self.records.mkdir()

    def invoke(self, *arguments):
        env = {**os.environ, "PYTHONPATH": str(WORKSPACE / "src")}
        return subprocess.run([sys.executable, "-B", "-m", "defensive_lab", *map(str, arguments)],
                              cwd=WORKSPACE, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              shell=False, timeout=30, check=False)

    def success(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertLessEqual(len(result.stdout), OUTPUT_LIMIT)
        return json.loads(result.stdout.decode("utf-8", errors="strict"))

    def rejected(self, result, exit_code, code):
        self.assertEqual(result.returncode, exit_code, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertTrue(result.stderr.startswith(f"error: {code}:".encode()), result.stderr)
        self.assertNotIn(str(self.root).casefold(), result.stderr.decode("utf-8").casefold())

    def test_cli_creation_comparison_and_ioc_immutability(self):
        inputs = []
        for label, data in {
            "baseline": {"known.txt": b"abc", "remove.txt": b"old", "modify.txt": b"before"},
            "current": {"known.txt": b"abc", "added.txt": b"new", "modify.txt": b"after"},
        }.items():
            root = self.root / label
            root.mkdir()
            for name, content in data.items():
                target = root / name
                target.write_bytes(content)
                inputs.append(target)
            originals = [signature(path) for path in inputs]
            opts = ["manifest-create", "--fixture-root", root, "--manifest-id", label, "--scope-id",
                    "exercise", "--source", "project-test", "--fixture-label", label]
            for path in reversed(list(data)):
                opts.extend(("--file", path))
            result = self.invoke(*opts)
            manifest = self.success(result)
            self.assertEqual(manifest["fixture_label"], label)
            self.assertEqual([item["relative_path"] for item in manifest["artifacts"]], sorted(data))
            self.assertEqual([signature(path) for path in inputs], originals)
            (self.records / (label + ".json")).write_bytes(result.stdout)

        for name in ("valid", "invalid", "expired", "duplicate"):
            target = self.records / f"ioc-{name}.json"
            target.write_bytes((FIXTURES / target.name).read_bytes())
        records = ["baseline.json", "current.json", "ioc-valid.json", "ioc-invalid.json",
                   "ioc-expired.json", "ioc-duplicate.json"]
        before = [signature(self.records / item) for item in records]

        options = ["manifest-diff", "--record-root", self.records, "--baseline", "baseline.json",
                   "--current", "current.json"]
        diff = self.invoke(*options)
        self.assertEqual(self.success(diff)["summary"], dict(added=1, modified=1, removed=1, unchanged=1))
        self.assertEqual(diff.stdout, self.invoke(*options).stdout)
        opts = ["ioc-validate", "--record-root", self.records, "--catalog"]
        self.assertEqual(self.success(self.invoke(*opts, "ioc-valid.json"))["indicators"][0]["value"], ABC)
        self.rejected(self.invoke(*opts, "ioc-invalid.json"), 3, "INVALID_IOC")
        self.rejected(self.invoke(*opts, "ioc-duplicate.json"), 3, "DUPLICATE_INDICATOR")
        for label, matches in [("valid", 1), ("expired", 0)]:
            rows = self.success(self.invoke("ioc-match", "--record-root", self.records,
                                            "--manifest", "current.json", "--catalog",
                                            f"ioc-{label}.json", "--as-of", ACTIVE))
            self.assertEqual(rows["summary"], {"matched": matches, "unmatched": 3 - matches})
        self.assertEqual([signature(self.records / item) for item in records], before)

    def test_cli_usage_and_path_errors_do_not_leak(self):
        opts = ("hash", "--fixture-root", self.root, "--file")
        self.rejected(self.invoke(*opts, str(self.root / "private.txt")), 3, "UNSAFE_PATH")
        self.rejected(self.invoke(*opts, "missing.txt"), 3, "FILE_NOT_FOUND")
        self.rejected(self.invoke(*opts, "a.txt", "--file", "b.txt"), 2, "INVALID_ARGUMENTS")
        self.rejected(self.invoke(*opts, "a.txt", "--unknown", str(self.root)), 2, "INVALID_ARGUMENTS")
        self.rejected(self.invoke("ioc-match", "--record-root", self.root), 2, "INVALID_ARGUMENTS")
        self.rejected(self.invoke("manifest-diff", "--record-root", self.root, "--baseline",
                                  "../x.json", "--current", "b.json"), 3, "UNSAFE_PATH")

    def test_native_and_python_sizes_match(self):
        path = self.root / "education.bin"
        path.write_bytes(bytes(range(256)) * 300)
        original = signature(path)
        for config in (("Debug", "Release") if os.name == "nt" else ("Release",)):
            with self.subTest(config=config):
                # The native metadata command enforces its own 8 KiB output ceiling.
                result = subprocess.run([str(native_path(config)), "metadata", "--fixture-root",
                                         str(self.root), "--file", path.name], shell=False, cwd=WORKSPACE,
                                        capture_output=True, timeout=8, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, b"")
                self.assertLessEqual(len(result.stdout), 8192)
                native = json.loads(result.stdout)
                python = hash_file(str(self.root), path.name, configuration=config)
                self.assertEqual((python["sha256"], python["size_bytes"]), original[:2])
                self.assertEqual(native["size_bytes"], python["size_bytes"])
                self.assertEqual(native["relative_path"], python["relative_path"])
        self.assertEqual(signature(path), original)

    @unittest.skipUnless(os.name == "nt", "Windows sharing denial test")
    def test_windows_access_denied(self):
        path = self.root / "locked.bin"
        path.write_bytes(b"benign")
        before = signature(path)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        create = kernel.CreateFileW
        create.restype = ctypes.c_void_p
        create.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
                           ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
        close = kernel.CloseHandle
        close.argtypes = [ctypes.c_void_p]
        close.restype = ctypes.c_int
        handle = create(str(path), 0x80000000, 0, None, 3, 0, None)
        self.assertNotIn(handle, (None, ctypes.c_void_p(-1).value))
        try:
            self.rejected(self.invoke("hash", "--fixture-root", self.root, "--file", path.name), 3, "ACCESS_DENIED")
        finally:
            close(handle)
        self.assertEqual(signature(path), before)

    def test_known_hash_through_cli_and_schema_syntax(self):
        path = self.root / "known.txt"
        path.write_bytes(b"abc")
        result = self.success(self.invoke("hash", "--fixture-root", self.root, "--file", path.name))
        self.assertEqual(result["sha256"], ABC)
        self.assertEqual(result["size_bytes"], 3)
        for name in ("manifest", "manifest-diff", "ioc", "ioc-match"):
            schema = json.loads((WORKSPACE / "schemas" / f"{name}.schema.json").read_text(encoding="utf-8"))
            self.assertTrue(schema["$schema"].endswith("/draft/2020-12/schema"))
            self.assertFalse(schema["additionalProperties"])
            self.assertEqual(set(schema["required"]), set(schema["properties"]))
