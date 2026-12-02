"""Verify pinned project-local ZIP files and extract only regular contained entries."""

import argparse
from hashlib import file_digest
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[3]
AREA = ROOT / "build" / "part08" / "tools"
ENTRY_CAP = 512 * 1024**2
EXPANSION_CAP = 4 * 1024**3


def verify(path, record):
    if path.is_symlink() or not path.is_file() or path.stat().st_size != record["size"]:
        raise ValueError("ARCHIVE_SIZE_OR_TYPE")
    with path.open("rb") as stream:
        if file_digest(stream, "sha256").hexdigest() != record["sha256"]:
            raise ValueError("ARCHIVE_HASH_MISMATCH")


def inventory(archive):
    members, total, wrapper, seen = [], 0, None, {}
    if len(archive.infolist()) > 30000:
        raise ValueError("ARCHIVE_ENTRY_LIMIT")
    for item in archive.infolist():
        name = item.orig_filename
        parts = name.rstrip("/").split("/")
        kind = stat.S_IFMT(item.external_attr >> 16)
        if (not name or name.startswith("/") or any(
                part in {"", ".", ".."} or part.endswith((" ", ".")) or len(part) > 255
                or re.search(r'[<>:"\\|?*\x00-\x1f]', part)
                or re.fullmatch(r'(?i)(?:CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\..*)?', part)
                for part in parts)
                or kind not in (0, stat.S_IFDIR, stat.S_IFREG)
                or item.external_attr & 0x400
                or item.flag_bits & 1):
            raise ValueError("UNSAFE_ARCHIVE_ENTRY")
        if wrapper is None:
            wrapper = parts[0]
        if parts[0] != wrapper or (len(parts) == 1 and not item.is_dir()):
            raise ValueError("UNEXPECTED_ARCHIVE_ROOT")
        total += item.file_size
        if (item.file_size > ENTRY_CAP or total > EXPANSION_CAP
                or item.file_size > max(1, item.compress_size) * 2000):
            raise ValueError("ARCHIVE_EXPANSION_LIMIT")
        relative = PurePosixPath(*parts[1:])
        for index in range(1, len(parts)):
            original = "/".join(parts[1:index + 1])
            key = original.casefold()
            leaf = index == len(parts) - 1
            directory = not leaf or item.is_dir()
            if key in seen:
                spelling, previous_directory, explicit = seen[key]
                if spelling != original or previous_directory != directory or (leaf and explicit):
                    raise ValueError("ARCHIVE_PATH_COLLISION")
            seen[key] = original, directory, leaf or (key in seen and seen[key][2])
        if relative.parts:
            members.append((item, relative))
    return members, total


def install(kind):
    record = json.loads((ROOT / "education/re/scripts/tool-releases.json").read_bytes())[kind]
    path = AREA / record["name"]
    destination = AREA / {"ghidra": "g", "jdk": "j"}[kind]
    working = destination.with_suffix(".extracting")
    if destination.exists() or destination.is_symlink() or working.exists() or working.is_symlink():
        raise ValueError("TOOL_DESTINATION_EXISTS")
    if AREA.resolve() != AREA or not AREA.is_dir():
        raise ValueError("INVALID_TOOL_AREA")
    verify(path, record)
    with ZipFile(path) as archive:
        entries, expanded = inventory(archive)
        if shutil.disk_usage(AREA).free < expanded + 128 * 1024**2:
            raise ValueError("INSUFFICIENT_DISK_SPACE")
        working.mkdir()
        for entry, relative in entries:
            target = working.joinpath(*relative.parts)
            if not target.resolve().is_relative_to(working):
                raise ValueError("UNSAFE_ARCHIVE_ENTRY")
            if entry.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(entry) as source, target.open("xb") as result:
                    shutil.copyfileobj(source, result, length=256 * 1024)
    if working.resolve().parent != AREA or destination.resolve().parent != AREA:
        raise ValueError("INVALID_TOOL_AREA")
    working.rename(destination)
    print(json.dumps({"tool": kind, "archive": record["name"], "actual_sha256": record["sha256"],
                      "archive_size": record["size"], "entries": len(entries), "expanded_bytes": expanded}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("tool", choices=("jdk", "ghidra"))
    try:
        install(parser.parse_args().tool)
    except (OSError, ValueError, RuntimeError) as error:
        raise SystemExit(f"Tool extraction failed: {error.__class__.__name__} {error.args[0] if type(error) is ValueError else ''}") from None
