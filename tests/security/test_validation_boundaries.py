"""Exercise defensive boundaries with small authored inputs and controlled failures."""

from pathlib import Path
from subprocess import CompletedProcess, TimeoutExpired
import tempfile
import unittest
from unittest.mock import patch

from defensive_lab.contracts import LabError, relative_path, strict_json
from defensive_lab.native_metadata import decode_metadata, read_metadata
from defensive_lab.supervisor import run_command


class ValidationBoundaries(unittest.TestCase):
    def test_path_validation(self):
        for bad in ("../note.txt", "C:/note.txt", "//server/share/a", "a:stream", "CON.txt",
                    "bad. ", "a/" + "x" * 256, "e\u0301.txt"):
            with self.subTest(path=bad), self.assertRaises(LabError):
                relative_path(bad)

    def test_strict_json_rejections(self):
        for data in (b"\xff", b"{}", b'{"x":NaN}', b'{"x":Infinity}',
                     b'{"x":1,"x":2}', b"{}{}", b"[" * 1200 + b"]" * 1200):
            if data == b"{}":
                self.assertEqual(strict_json(data), {})
                continue
            with self.subTest(size=len(data)), self.assertRaises(LabError):
                strict_json(data)

    def test_native_transport_rejects_unexpected_outputs(self):
        for status, stdout, stderr in ((0, b"{}", b""), (0, b"\xff", b""), (0, b"{}{}", b""),
                                       (0, b'{"relative_path":"sample.txt","schema_version":"9.9.9"}', b""),
                                       (0, b"", b"unexpected stderr"), (6, b"{}", b"error")):
            with self.subTest(status=status), self.assertRaises(LabError):
                decode_metadata(CompletedProcess([], status, stdout, stderr), "sample.txt", True)
        with self.assertRaises(LabError) as oversize:
            decode_metadata(CompletedProcess([], 0, b"x" * 65537, b""), "sample.txt", False)
        self.assertEqual(oversize.exception.code, "RESOURCE_LIMIT")

    def test_native_actual_metadata_and_invalid_pe(self):
        with tempfile.TemporaryDirectory(prefix="defensive-lab-part04-validation-") as folder:
            path = Path(folder) / "note.txt"
            path.write_bytes(b"AUTHORED CLASSROOM NOTE\n")
            self.assertEqual(read_metadata(folder, path.name)["size_bytes"], path.stat().st_size)
            with self.assertRaises(LabError) as failure:
                read_metadata(folder, path.name, pe=True)
            self.assertEqual((failure.exception.code, failure.exception.exit_code), ("PE_FORMAT_REJECTED", 3))
            with self.assertRaises(LabError) as missing:
                read_metadata(folder, "absent.txt")
            self.assertEqual(missing.exception.code, "FILE_NOT_FOUND")

    def test_controlled_missing_helper_and_timeout(self):
        with tempfile.TemporaryDirectory(prefix="defensive-lab-part04-validation-") as folder:
            for injected, code in ((OSError("missing"), "READER_UNAVAILABLE"),
                                   (TimeoutExpired([], 1), "READ_TIMEOUT")):
                with patch("defensive_lab.native_metadata.capture", side_effect=injected):
                    with self.assertRaises(LabError) as failure:
                        read_metadata(folder, "note.txt")
                self.assertEqual((failure.exception.code, failure.exception.exit_code), (code, 4))

    def test_supervisor_deadline_and_bounded_stderr(self):
        with tempfile.TemporaryDirectory() as folder:
            script = Path(folder) / "controlled.py"
            script.write_text("import sys,time\nsys.stdin.buffer.read(1)\ntime.sleep(5)\n")
            with self.assertRaises(LabError) as failure:
                run_command([], seconds=0.6, worker=script)
            self.assertEqual((failure.exception.code, failure.exception.exit_code), ("COMMAND_TIMEOUT", 4))
            script.write_text("import sys\nsys.stdin.buffer.read(1)\nsys.stderr.write('x' * 70000)\n")
            with self.assertRaises(LabError) as failure:
                run_command([], seconds=5, worker=script)
            self.assertEqual(failure.exception.code, "RESOURCE_LIMIT")

    def test_supervisor_preserves_normal_entry_and_diagnostic(self):
        status, stdout, stderr = run_command(["--version"])
        self.assertEqual((status, stdout.strip(), stderr), (0, b"0.1.0", b""))
        status, stdout, stderr = run_command(["unrecognized-command"])
        self.assertEqual((status, stdout), (2, b""))
        self.assertTrue(stderr.startswith(b"error: INVALID_ARGUMENTS:"))
