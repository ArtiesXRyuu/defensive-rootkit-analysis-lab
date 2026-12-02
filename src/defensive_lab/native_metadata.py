"""Read versioned native metadata using a fixed approved helper executable."""

import re
import subprocess
from threading import Thread

from .contracts import LabError, relative_path, strict_json
from .deadline import remaining
from .fixture_io import _NATIVE_ERRORS, approved_root, native_path
from .forensic_schema import validator

LIMIT = 65536


def decode_metadata(result, filename, pe):
    if len(result.stdout) > LIMIT or len(result.stderr) > LIMIT:
        raise LabError("RESOURCE_LIMIT")
    if result.returncode:
        if result.stdout:
            raise LabError("NATIVE_PROTOCOL", 4)
        if result.returncode == 6 and pe:
            raise LabError("PE_FORMAT_REJECTED")
        token = re.match(rb"Error: ([A-Z_]+):", result.stderr)
        if token and token[1] in _NATIVE_ERRORS:
            raise LabError(*_NATIVE_ERRORS[token[1]])
        raise LabError("NATIVE_PROTOCOL", 4)
    if result.stderr:
        raise LabError("NATIVE_PROTOCOL", 4)
    try:
        value = strict_json(result.stdout, limit=LIMIT)
    except LabError:
        raise LabError("NATIVE_PROTOCOL", 4) from None
    if type(value) is not dict or value.get("relative_path") != filename or value.get("schema_version") != "0.1.0":
        raise LabError("NATIVE_PROTOCOL", 4)
    schema = "pe-metadata.schema.json" if pe else "file-metadata.schema.json"
    if not validator(schema).is_valid(value):
        raise LabError("NATIVE_PROTOCOL", 4)
    if pe and value["number_of_sections"] != len(value["sections"]):
        raise LabError("NATIVE_PROTOCOL", 4)
    return value


def capture(args):
    streams = (bytearray(), bytearray())
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, shell=False) as child:
        def drain(source, target):
            try:
                with source:
                    while len(target) <= LIMIT:
                        chunk = source.read(min(8192, LIMIT + 1 - len(target)))
                        if not chunk:
                            return
                        target.extend(chunk)
                    child.kill()
            except OSError:
                pass

        readers = [Thread(target=drain, args=(pipe, target), daemon=True)
                   for pipe, target in zip((child.stdout, child.stderr), streams, strict=True)]
        for reader in readers:
            reader.start()
        try:
            status = child.wait(timeout=remaining(8))
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
            raise
        finally:
            for reader in readers:
                reader.join()
    return subprocess.CompletedProcess(args, status, bytes(streams[0]), bytes(streams[1]))

def read_metadata(root, filename, *, pe=False):
    filename = relative_path(filename)
    args = [str(native_path()), "pe-metadata" if pe else "metadata", "--fixture-root",
            approved_root(root), "--file", filename]
    try:
        result = capture(args)
    except subprocess.TimeoutExpired:
        raise LabError("READ_TIMEOUT", 4) from None
    except OSError:
        raise LabError("READER_UNAVAILABLE", 4) from None
    return decode_metadata(result, filename, pe)
