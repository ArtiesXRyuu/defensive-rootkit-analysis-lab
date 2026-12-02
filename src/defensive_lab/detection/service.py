"""Read only through the native bridge and run the fixed isolated worker."""

import base64
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from threading import Thread

from ..deadline import remaining
from ..contracts import FILE_LIMIT, OUTPUT_LIMIT, LabError, json_bytes, relative_path
from ..fixture_io import read_record
from ..integrity import artifact_id
from ..telemetry import load_collection
from .models import metadata, rule_sources

INPUT_LIMIT = 24 * 1024 * 1024
WORKER = Path(__file__).resolve().with_name("worker.py")
DEADLINES = {"yara-x": 10, "pysigma": 5}
WORKER_ERRORS = {
    "INVALID_RULE": 3, "DUPLICATE_RULE": 3, "UNSUPPORTED_RULE": 3, "INVALID_YAML": 3,
    "RULE_COMPILATION_FAILED": 3, "RULE_CONVERSION_FAILED": 3, "RESOURCE_LIMIT": 3,
    "INVALID_COLLECTION": 3, "INVALID_EVENT": 3, "INVALID_TIME": 3,
    "CONFLICTING_EVENT": 3, "DUPLICATE_EVENT": 3,
    "DEPENDENCY_UNAVAILABLE": 4, "DETECTION_FAILED": 4, "DETECTION_TIMEOUT": 4,
    "INTERNAL_ERROR": 5,
}


def run_worker(engine, request, *, deadline=None):
    payload = json_bytes(request, INPUT_LIMIT)
    try:
        process = subprocess.Popen([sys.executable, "-I", "-B", str(WORKER), engine], shell=False,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        raise LabError("DETECTION_FAILED", 4) from None
    with process:
        output = bytearray()

        def write_request():
            try:
                with process.stdin:
                    process.stdin.write(payload)
            except OSError:
                pass

        def read_response():
            try:
                with process.stdout:
                    while len(output) <= OUTPUT_LIMIT:
                        piece = process.stdout.read(min(65536, OUTPUT_LIMIT + 1 - len(output)))
                        if not piece:
                            return
                        output.extend(piece)
                process.kill()
            except OSError:
                pass

        writer = Thread(target=write_request)
        reader = Thread(target=read_response)
        writer.start()
        reader.start()
        try:
            status = process.wait(timeout=remaining(DEADLINES[engine] if deadline is None else deadline))
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise LabError("DETECTION_TIMEOUT", 4) from None
        finally:
            writer.join()
            reader.join()
    if len(output) > OUTPUT_LIMIT:
        raise LabError("RESOURCE_LIMIT")
    if status:
        raise LabError("DETECTION_FAILED", 4)
    try:
        response = json.loads(output)
    except (ValueError, RecursionError):
        raise LabError("DETECTION_FAILED", 4) from None
    if type(response) is not dict:
        raise LabError("DETECTION_FAILED", 4)
    if response.keys() == {"error"} and response["error"] in WORKER_ERRORS:
        code = response["error"]
        raise LabError(code, WORKER_ERRORS[code])
    if response.keys() != {"result"} or type(response["result"]) is not dict:
        raise LabError("DETECTION_FAILED", 4)
    return response["result"]


def run_command(args):
    is_yara = args.command.startswith("yara-")
    engine = "yara-x" if is_yara else "pysigma"
    registry = metadata(args.rule_root, args.rule_metadata)
    sources = rule_sources(args.rule_root, args.rule, ".yar" if is_yara else ".yml")
    request = {"registry": registry, "sources": sources, "evidence": None, "input": None}
    if is_yara:
        path = relative_path(args.file)
        if not path.lower().endswith(".txt"):
            raise LabError("INVALID_DETECTION_FIXTURE")
        data = read_record(args.fixture_root, path, FILE_LIMIT)
        if (not data.startswith((b"LAB SYNTHETIC FIXTURE\n", b"LAB SYNTHETIC FIXTURE\r\n")) or not data.isascii()
                or data.translate(None, b"\n\r\t" + bytes(range(32, 127)))):
            raise LabError("INVALID_DETECTION_FIXTURE")
        if args.command == "yara-scan":
            request["evidence"] = {"artifact_id": artifact_id("detection-fixture", path),
                                   "relative_path": path, "artifact_sha256": sha256(data).hexdigest()}
            request["input"] = base64.b64encode(data).decode("ascii")
    elif args.command == "sigma-evaluate":
        collection = load_collection(args.fixture_root, args.events)
        if type(collection) is not dict:
            raise LabError("INVALID_COLLECTION")
        request["input"] = collection
    return run_worker(engine, request)
