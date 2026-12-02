"""Exercise the Python module CLI in a fresh interpreter."""

import os
from pathlib import Path
import re
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]


class CliTests(unittest.TestCase):
    def invoke(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
        return subprocess.run(
            [sys.executable, "-B", "-m", "defensive_lab", *args],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=10,
        )

    def test_help(self):
        result = self.invoke("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("usage: defensive-lab", result.stdout)
        self.assertEqual(result.stderr, "")

    def test_version(self):
        result = self.invoke("--version")
        version_source = ROOT / "src/defensive_lab/__init__.py"
        match = re.search(r'^__version__ = "([0-9]+\.[0-9]+\.[0-9]+)"$',
                          version_source.read_text(encoding="utf-8"), re.MULTILINE)
        self.assertIsNotNone(match)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), match.group(1))
        self.assertEqual(result.stderr, "")

    def test_invalid_invocations(self):
        for args in [(), ("--unknown",), ("--ver",), ("--version", "--help")]:
            with self.subTest(args=args):
                result = self.invoke(*args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertIn("error:", result.stderr)
