"""Audit publishable files or compare a Git index with the approved source tree."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
from xml.etree import ElementTree
from zipfile import ZipFile

from audit_validation_content import ROOT, ROOT_FILES, TOP, inspect, inventory, PUBLICATION_EXPORTS
from verify_docs import Tables, png

PRIVATE = re.compile(rb"(?i)(?:[a-z]:[/\\]+Users[/\\]+[\w.-]+[/\\]|/(?:home|Users)/[\w.-]+/)")
SELF = "evidence/release/final-source-inventory.json"
FORBIDDEN_MAGIC = (b"MZ", b"\x7fELF", b"PK\x03\x04", b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"MDMP")


def check_container(path, key, raw):
    if key.endswith(".png"):
        png(path)
    elif key.endswith(".pptx"):
        with ZipFile(path) as archive:
            assert archive.testzip() is None
            for name in archive.namelist():
                assert ".." not in Path(name).parts and not name.startswith("/")
                assert not re.search(r"(?i)macro|activex|vba|embeddings|oleobject", name)
                content = archive.read(name)
                assert len(content) < 2_097_152
                if name.endswith((".xml", ".rels")):
                    doc = ElementTree.fromstring(content)
                    assert not PRIVATE.search(content)
                    assert all(e.attrib.get("TargetMode") != "External" for e in doc.iter())
                else:
                    assert name.startswith("ppt/media/") and content.startswith(b"\x89PNG")
    elif key.endswith(".svg"):
        assert b"<!DOCTYPE" not in raw.upper()
        doc = ElementTree.fromstring(raw)
        for element in doc.iter():
            assert element.tag.split("}")[-1] not in {"script", "foreignObject", "iframe"}
            for name, value in element.attrib.items():
                name = name.split("}")[-1].lower()
                assert not name.startswith("on")
                if name in {"href", "src"}:
                    assert value.startswith("#")
                assert not re.search(r"(?i)url\(\s*['\x22]?(?:https?:|//|file:)", value)
    elif key.endswith(".html"):
        parser = Tables()
        parser.feed(raw.decode("utf-8"))
        assert not parser.resources
        assert b"default-src 'none'" in raw
    elif key.endswith(".json"):
        json.loads(raw)


def candidates():
    issues = []
    paths = [ROOT / item for item in ROOT_FILES]
    for item in TOP:
        paths.extend(inventory(ROOT / item, issues))
    if issues:
        raise ValueError("Publication tree contains excluded or unsafe paths")
    result = {}
    for path in sorted(paths):
        key = path.relative_to(ROOT).as_posix()
        if key == SELF and not path.exists():
            continue
        info = inspect(path)
        assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 2_097_152, key
        raw = path.read_bytes()
        if key not in PUBLICATION_EXPORTS:
            assert not raw.startswith(FORBIDDEN_MAGIC) and not PRIVATE.search(raw), key
        check_container(path, key, raw)
        category = key.split("/", 1)[0] if "/" in key else "project-root"
        provenance = ("sanitized laboratory evidence" if category == "evidence" else
                      "project-authored material or documented references" if category in {"docs", "education"} else
                      "active defensive project allowlist")
        result[key] = {"category": category, "size_bytes": len(raw), "sha256": sha256(raw).hexdigest(),
                       "provenance": provenance, "eligibility": "eligible"}
    return result


def require_root(path):
    for parent in (path, *path.parents):
        inspect(parent)
    assert path.is_dir()
    return path


def transfer(files, destination):
    require_root(destination)
    for key, row in files.items():
        source, target = ROOT / key, destination / key
        target.parent.mkdir(parents=True, exist_ok=True)
        require_root(target.parent)
        if target.exists():
            inspect(target)
        shutil.copyfile(source, target)
        assert sha256(target.read_bytes()).hexdigest() == row["sha256"], key


def git(repo, *args, input=None):
    return subprocess.run(["git", "-C", str(repo), *args], input=input, check=True, capture_output=True).stdout


def stage(files, repo, sealed_index):
    transfer(files, repo)
    git(repo, "add", "--pathspec-from-file=-", "--pathspec-file-nul",
        input=b"".join(key.encode("utf-8") + b"\0" for key in files))
    index = {}
    for record in git(repo, "ls-files", "-z", "--stage").split(b"\0"):
        if not record:
            continue
        metadata, key = record.split(b"\t", 1)
        mode, oid, stage_number = metadata.decode().split()
        assert mode in ("100644", "100755") and stage_number == "0"
        name = key.decode("utf-8")
        raw = git(repo, "cat-file", "blob", oid)
        assert sha256(raw).hexdigest() == files[name]["sha256"], name
        dest = sealed_index / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
        index[name] = oid
    assert files.keys() == index.keys()
    git(repo, "diff", "--cached", "--check")
    return index


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("snapshot", "stage", "verify"))
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--clone", type=Path)
    args = parser.parse_args()
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    require_root(work)
    files = candidates()
    receipt = work / "source-inventory.json"
    if args.operation == "snapshot":
        receipt.write_text(json.dumps(files, indent=2) + "\n", encoding="utf-8")
        snapshot = work / "publication-tree"
        snapshot.mkdir(exist_ok=False)
        transfer(files, snapshot)
    elif args.operation == "stage":
        expected = json.loads(receipt.read_bytes())
        assert files == expected, "Source changed after inventory"
        index = work / "staged-blobs"
        index.mkdir(exist_ok=False)
        result = stage(files, args.clone.resolve(), index)
        (work / "index-objects.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    else:
        assert files == json.loads(receipt.read_bytes()), "The reviewed source snapshot changed"
    print(f"{len(files)} explicit publication paths verified for {args.operation}.")


if __name__ == "__main__":
    main()

