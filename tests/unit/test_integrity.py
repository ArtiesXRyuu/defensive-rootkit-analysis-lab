"""Exercise actual fixture access and manifest contracts."""

import copy
import hashlib
from io import BytesIO
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from defensive_lab.contracts import FILE_LIMIT, JSON_LIMIT, LabError, json_bytes, strict_json
from defensive_lab.fixture_io import ROOT_PREFIX, consume
from defensive_lab.integrity import create_manifest, diff_manifests, hash_file, load_manifest, validate_manifest

EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def signature(path):
    with path.open("rb") as stream:
        status = os.fstat(stream.fileno())
        return (hashlib.file_digest(stream, "sha256").hexdigest(), status.st_size,
                status.st_mtime_ns, status.st_dev, status.st_ino)


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        context = tempfile.TemporaryDirectory(prefix=ROOT_PREFIX)
        self.addCleanup(context.cleanup)
        self.root = Path(context.name).resolve(strict=True)

    def rejects(self, code, function, *args, **kwargs):
        with self.assertRaises(LabError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def fixture(self, relative, data):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def manifest(self, snapshot, paths, *, scope="unit-scope"):
        return create_manifest(str(self.root / snapshot), paths, manifest_id=snapshot, scope_id=scope,
                               source="project-tests", fixture_label=snapshot)

    def inventories(self):
        before = {"keep.txt": b"abc", "change.txt": b"before", "gone.bin": bytes(range(256))}
        after = {"keep.txt": b"abc", "change.txt": b"after", "add.txt": "new \u96ea\n".encode()}
        files = [self.fixture(f"{label}/{name}", data)
                 for label, rows in (("baseline", before), ("current", after)) for name, data in rows.items()]
        baseline = self.manifest("baseline", list(before))
        current = self.manifest("current", list(after))
        return baseline, current, files

    def test_known_vectors_and_single_byte(self):
        for name, data, expected in [("empty.bin", b"", EMPTY), ("abc.txt", b"abc", ABC),
                                     ("byte.bin", b"a", "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb")]:
            with self.subTest(name=name):
                fixture = self.fixture(name, data)
                before = signature(fixture)
                result = hash_file(str(self.root), name)
                self.assertEqual((result["sha256"], result["size_bytes"]), (expected, len(data)))
                self.assertEqual(signature(fixture), before)

    def test_utf8_binary_and_multiple_chunks(self):
        data = bytes(range(256)) * 600 + b"\r\n\x1a"
        for name, content in [("text-\u00e7.txt", "plain\n\u96ea".encode()), ("multiple.bin", data)]:
            path = self.fixture(name, content)
            expected = signature(path)
            result = hash_file(str(self.root), name)
            self.assertEqual((result["sha256"], result["size_bytes"]), expected[:2])
            self.assertEqual(signature(path), expected)

    def test_exact_file_limit_and_oversize(self):
        path = self.root / "limit.bin"
        with path.open("xb") as stream:
            stream.truncate(FILE_LIMIT)
        oversized = self.root / "oversize.bin"
        with oversized.open("xb") as stream:
            stream.truncate(FILE_LIMIT + 1)
        self.assertEqual(hash_file(str(self.root), path.name)["sha256"], signature(path)[0])
        self.rejects("FILE_TOO_LARGE", hash_file, str(self.root), oversized.name)

    def test_path_policy_and_missing(self):
        self.fixture("in/file.txt", b"fixture")
        for name in ("../x", "/x", "a//b", "file.txt:stream", "C:\\x", "\\\\host\\share",
                     "cafe\u0301.txt", "a. ", "NUL.txt", "x\0", "a" * 256):
            with self.subTest(name=name):
                self.rejects("UNSAFE_PATH", hash_file, str(self.root), name)
        self.rejects("FILE_NOT_FOUND", hash_file, str(self.root), "missing.txt")
        self.rejects("UNSAFE_PATH", hash_file, str(self.root), "in")
        self.rejects("INVALID_FIXTURE_ROOT", hash_file, str(self.root.parent), "file.txt")
        self.rejects("INVALID_FIXTURE_ROOT", hash_file, str(self.root.anchor), "file.txt")
        self.rejects("INVALID_FIXTURE_ROOT", hash_file, str(self.root / "in") + "/../in", "file.txt")

    def test_stream_short_long_and_limit(self):
        for payload, limit, code in [(b"DFL1 2\nx", 2, "SHORT_READ"), (b"DFL1 1\nxy", 2, "INPUT_CHANGED"),
                                     (b"DFL1 2\nxy", 1, "FILE_TOO_LARGE"), (b"DFL1 -1\n", 2, "READER_PROTOCOL")]:
            self.rejects(code, consume, BytesIO(payload), lambda _data: None, limit)

    def test_unavailable_reader(self):
        self.fixture("a", b"a")
        with patch("defensive_lab.fixture_io.subprocess.Popen", side_effect=OSError("private value")):
            self.rejects("READER_UNAVAILABLE", hash_file, str(self.root), "a")

    def test_stream_completion_rejects_native_change_or_io_error(self):
        self.fixture("single", b"x")
        for diagnostic in ("INPUT_CHANGED", "IO_ERROR"):
            proc = MagicMock()
            proc.stdout = BytesIO(b"DFL1 1\nx")
            proc.stderr = BytesIO(f"Error: {diagnostic}: fixed message\n".encode())
            proc.wait.return_value = 4
            proc.poll.return_value = 4
            with patch("defensive_lab.fixture_io.subprocess.Popen", return_value=proc):
                self.rejects(diagnostic, hash_file, str(self.root), "single")

    def test_separate_roots_and_deterministic_changes(self):
        baseline, current, files = self.inventories()
        before = [signature(path) for path in files]
        self.assertNotEqual((self.root / "baseline").stat().st_ino, (self.root / "current").stat().st_ino)
        self.assertEqual(json_bytes(baseline), json_bytes(self.manifest(
            "baseline", ["gone.bin", "keep.txt", "change.txt"])))
        diff = diff_manifests(baseline, current)
        expected = dict(added="add.txt", removed="gone.bin", modified="change.txt", unchanged="keep.txt")
        for key, name in expected.items():
            self.assertEqual([item["relative_path"] for item in diff[key]], [name])
        self.assertEqual(diff["summary"], {key: 1 for key in expected})
        self.assertIsNone(diff["added"][0]["previous"])
        self.assertIsNone(diff["removed"][0]["current"])
        self.assertEqual(diff["modified"][0]["previous"]["size_bytes"], 6)
        self.assertEqual(diff["modified"][0]["current"]["size_bytes"], 5)
        current["artifacts"].reverse()
        self.assertEqual(json_bytes(diff), json_bytes(diff_manifests(baseline, current)))
        self.assertEqual([signature(path) for path in files], before)

    def test_case_policy_and_scope(self):
        baseline, current, _ = self.inventories()
        changed = copy.deepcopy(current)
        changed["scope_id"] = "other-scope"
        changed["artifacts"] = []
        self.rejects("INCOMPARABLE_MANIFESTS", diff_manifests, baseline, changed)
        empty = {**baseline, "artifacts": []}
        self.assertEqual(diff_manifests(empty, empty)["summary"],
                         {"added": 0, "modified": 0, "removed": 0, "unchanged": 0})
        self.rejects("DUPLICATE_ARTIFACT", self.manifest, "baseline", ["keep.txt", "KEEP.TXT"])

    def test_manifest_invalid_artifacts(self):
        baseline, _, _ = self.inventories()
        for field, value in [("sha256", "f" * 63), ("size_bytes", True), ("size_bytes", -1),
                             ("provenance", {}), ("synthetic", 1), ("relative_path", "../outside")]:
            data = copy.deepcopy(baseline)
            data["artifacts"][0][field] = value
            self.rejects("INVALID_MANIFEST", validate_manifest, data)
        data = copy.deepcopy(baseline)
        data["artifacts"][1]["artifact_id"] = data["artifacts"][0]["artifact_id"]
        self.rejects("DUPLICATE_ARTIFACT", validate_manifest, data)
        data = copy.deepcopy(baseline)
        data["artifacts"][1]["relative_path"] = data["artifacts"][0]["relative_path"].upper()
        self.rejects("DUPLICATE_ARTIFACT", validate_manifest, data)
        data = copy.deepcopy(baseline)
        data["artifacts"][0]["sha256"] = data["artifacts"][1]["sha256"]
        self.rejects("INCONSISTENT_CONTENT", validate_manifest, data)

    def test_json_validation_and_record_limit(self):
        cases = [(b"{", "INVALID_JSON"), (b'{"a":1,"a":2}', "DUPLICATE_KEY"),
                 (b'"\xff"', "INVALID_JSON"), (b'{"n":NaN}', "INVALID_JSON"),
                 (b'{"n":Infinity}', "INVALID_JSON")]
        for index, (content, code) in enumerate(cases):
            name = f"invalid-{index}.json"
            self.fixture(name, content)
            self.rejects(code, load_manifest, str(self.root), name)
        self.fixture("large.json", b" " * (JSON_LIMIT + 1))
        self.rejects("FILE_TOO_LARGE", load_manifest, str(self.root), "large.json")
        self.rejects("RESOURCE_LIMIT", strict_json, b" " * (JSON_LIMIT + 1))

    def test_artifact_and_total_hash_limits(self):
        self.rejects("RESOURCE_LIMIT", create_manifest, str(self.root), ["x"] * 257,
                     manifest_id="x", scope_id="test", source="test", fixture_label="test")
        files = [self.root / f"large{i}.bin" for i in range(5)]
        for path in files:
            with path.open("xb") as stream:
                stream.truncate(FILE_LIMIT)
        kwargs = dict(manifest_id="full", scope_id="test", source="test", fixture_label="test")
        result = create_manifest(str(self.root), [path.name for path in files[:4]], **kwargs)
        self.assertEqual(sum(item["size_bytes"] for item in result["artifacts"]), 64 * 1024 * 1024)
        self.rejects("FILE_TOO_LARGE", create_manifest, str(self.root), [path.name for path in files], **kwargs)
