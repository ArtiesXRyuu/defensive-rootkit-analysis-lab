"""Validate real Part 08 evidence and exercise bounded failure paths."""

from copy import deepcopy
from io import BytesIO
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile, ZipInfo

from jsonschema import Draft202012Validator, ValidationError

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "education/re/scripts"))

import install_archives
import publish_evidence as publication
import workflow
from windows_job import run_tree


class ActualEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.artifacts, cls.first = publication.analyses(workflow.AREA / "runs/canonical-a")
        _, cls.repeated = publication.analyses(workflow.AREA / "runs/canonical-b")
        cls.schema = Draft202012Validator(workflow.read_json(publication.SCHEMA))

    def test_manifest_provenance_and_binary_signature(self):
        manifest = workflow.read_json(publication.MANIFEST)
        self.assertEqual(manifest["artifacts"], self.artifacts)
        self.assertEqual({item["kind"] for item in manifest["earlier_fixture_indexes"]},
                         {"synthetic-header", "self-compiled"})
        for ref in manifest["earlier_fixture_indexes"]:
            self.assertTrue((ROOT / ref["reference"]).is_file())
        for item in self.artifacts:
            self.assertEqual(workflow.signature(ROOT / item["relative_path"])["sha256"], item["sha256"])
            self.assertEqual(item["provenance"], "self-compiled")
            self.assertEqual(item["build_exit_code"], 0)
            for source in item["source_files"]:
                self.assertEqual(workflow.signature(ROOT / source["path"])["sha256"], source["sha256"])
            args = item["actual_commands"]["worksheet.cpp"]
            self.assertIn("/Od" if item["configuration"] == "Debug" else "/O2", args)
        self.assertNotEqual(self.artifacts[0]["sha256"], self.artifacts[1]["sha256"])
        self.assertEqual(self.artifacts[0]["source_files"], self.artifacts[1]["source_files"])

    def test_pe_and_real_ghidra_evidence_matches_replay(self):
        self.assertEqual(self.first, self.repeated)
        for config, (actual, pe) in self.first.items():
            published = workflow.read_json(publication.PUBLISH / f"worksheet-{config.lower()}.json")
            self.assertEqual(actual, published)
            self.schema.validate(published)
            self.assertTrue(all(actual["integrity"].values()))
            self.assertEqual(pe["independent"]["sections"], pe["native"]["sections"])
            self.assertEqual(pe["independent"]["entry_point_rva"], pe["native"]["entry_point_rva"])

    def test_missing_artifact_and_wrong_hash(self):
        actual, pe = self.first["Debug"]
        with self.assertRaisesRegex(workflow.LabFailure, "UNRESOLVED_ANALYSIS_ARTIFACT"):
            publication.validate_analysis(actual, None, pe)
        wrong = dict(actual, binary_sha256="0" * 64)
        with self.assertRaisesRegex(workflow.LabFailure, "ANALYSIS_ARTIFACT_MISMATCH"):
            publication.validate_analysis(wrong, self.artifacts[0], pe)

    def test_cfg_semantics_and_decompiler_status(self):
        for config, (actual, pe) in self.first.items():
            functions = {row["source_name"]: row for row in actual["ghidra"]["functions"]}
            loop = functions["lab_sum"]
            self.assertTrue(any(edge["internal"] and int(edge["to"], 16) < int(edge["from"], 16)
                                for edge in loop["cfg"]["edges"]))
            self.assertTrue(any(edge["conditional"] for edge in functions["lab_grade"]["cfg"]["edges"]))
            code = functions["lab_grade"]["decompiler"]["c"]
            self.assertTrue(all(text in code for text in ("CLASSROOM INVALID", "CLASSROOM START",
                                                          "CLASSROOM PRACTICE", "CLASSROOM READY")))
            self.assertTrue(re.search(r"lab_valid_tag\(", functions["lab_evaluate"]["decompiler"]["c"]))
            broken = deepcopy(actual)
            broken["ghidra"]["functions"][0]["cfg"]["edges"][0]["from"] = "140000000"
            with self.assertRaisesRegex(workflow.LabFailure, "INVALID_CFG_EDGE"):
                publication.validate_analysis(broken, self.artifacts[config == "Release"], pe)
            broken["ghidra"]["functions"][0]["decompiler"]["status"] = "timeout"
            with self.assertRaises(ValidationError):
                self.schema.validate(broken)


class BoundedFailures(unittest.TestCase):
    def test_missing_and_incompatible_tools(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(workflow, "TOOLS", Path(folder)):
            root = Path(folder)
            (root / "g/support").mkdir(parents=True)
            with self.assertRaisesRegex(workflow.LabFailure, "GHIDRA_MISSING"):
                workflow.runtime(root)
            (root / "g/support/analyzeHeadless.bat").touch()
            (root / "g/ghidraRun.bat").touch()
            with self.assertRaisesRegex(workflow.LabFailure, "JDK_MISSING"):
                workflow.runtime(root)
            (root / "j/bin").mkdir(parents=True)
            for leaf in ("java.exe", "javac.exe"):
                (root / "j/bin" / leaf).touch()
            version21 = subprocess.CompletedProcess([], 0, stdout=b"javac 21\n",
                                                    stderr=b'openjdk version "21"\n')
            with patch.object(workflow.subprocess, "run", return_value=version21):
                with self.assertRaisesRegex(workflow.LabFailure, "JDK_NOT_VERIFIED"):
                    workflow.runtime(root)

    def test_job_deadline_terminates_descendant(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            script = root / "descendant.py"
            pid_file = root / "descendant.pid"
            script.write_text("from pathlib import Path\nimport os,time\n"
                              "Path('descendant.pid').write_text(str(os.getpid()))\n"
                              "time.sleep(30)\n")
            parent = "import subprocess,sys,time;subprocess.Popen([sys.executable,'-B','descendant.py']);time.sleep(30)"
            with self.assertRaisesRegex(TimeoutError, "LAUNCHER_DEADLINE"):
                run_tree([sys.executable, "-B", "-c", parent], cwd=root, env=None,
                         log=root / "deadline.log", timeout=3)
            pid = int(pid_file.read_text())
            import ctypes as ct
            from ctypes import wintypes as wt
            kernel = ct.WinDLL("kernel32", use_last_error=True)
            kernel.OpenProcess.argtypes = (wt.DWORD, wt.BOOL, wt.DWORD)
            kernel.OpenProcess.restype = wt.HANDLE
            kernel.WaitForSingleObject.argtypes = (wt.HANDLE, wt.DWORD)
            kernel.CloseHandle.argtypes = (wt.HANDLE,)
            handle = kernel.OpenProcess(0x00100000, False, pid)
            if handle:
                try:
                    self.assertEqual(kernel.WaitForSingleObject(handle, 2000), 0)
                finally:
                    kernel.CloseHandle(handle)
            else:
                self.assertEqual(ct.get_last_error(), 87)

    def test_unsafe_path_and_oversized_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with self.assertRaisesRegex(workflow.LabFailure, "UNSAFE_PART08_INPUT"):
                workflow.local_file(ROOT / "README.md", root)
            output = root / "oversized.json"
            output.write_bytes(b" " * (workflow.CAP + 1))
            with self.assertRaisesRegex(workflow.LabFailure, "MISSING_OR_OVERSIZED_EVIDENCE"):
                workflow.read_json(output)
            with self.assertRaisesRegex(workflow.LabFailure, "UNSAFE_PUBLIC_EVIDENCE"):
                publication.verify_safe({"payload": "C:/private/sample.exe"})

    def test_zip_entry_validation(self):
        def check(names):
            data = BytesIO()
            with ZipFile(data, "w") as archive:
                for name in names:
                    archive.writestr(name, "a")
            with ZipFile(data) as archive:
                return install_archives.inventory(archive)

        members, expanded = check(["root/app.exe", "root/lib/resource.txt"])
        self.assertEqual((len(members), expanded), (2, 2))
        for names in (["root/../file"], ["root/COM1.txt"], ["root/a/child", "root/A/another"]):
            with self.assertRaises(ValueError):
                check(names)
        data = BytesIO()
        link = ZipInfo("root/link")
        link.create_system = 3
        link.external_attr = 0o120777 << 16
        with ZipFile(data, "w") as archive:
            archive.writestr(link, "target")
        with ZipFile(data) as archive, self.assertRaisesRegex(ValueError, "UNSAFE_ARCHIVE_ENTRY"):
            install_archives.inventory(archive)
