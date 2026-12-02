"""Bounded JSON and shared validation for the educational contracts."""

import json
import re
import unicodedata

SCHEMA_VERSION = "0.1.0"
FILE_LIMIT = 16 * 1024 * 1024
CHUNK_SIZE = 64 * 1024
JSON_LIMIT = 1024 * 1024
OUTPUT_LIMIT = 2 * JSON_LIMIT
PATH_LIMIT = 1024

MESSAGES = {
    "NATIVE_PROTOCOL": "The native metadata helper returned an invalid result.",
    "PE_FORMAT_REJECTED": "The native helper rejected the PE format.",
    "COMMAND_TIMEOUT": "The application command exceeded its deadline.",
    "COMMAND_WORKER_ERROR": "The isolated command could not finish safely.",
    "INVALID_FORENSIC_CASE": "The synthetic forensic case does not satisfy its contract.",
    "FORENSIC_REFERENCE_INVALID": "An evidence reference is unresolved, duplicated, or outside case scope.",
    "FORENSIC_SOURCE_INVALID": "An imported evidence record does not satisfy its source schema.",
    "FORENSIC_SOURCE_CONFLICT": "An imported evidence record conflicts with its verified sources.",
    "EVIDENCE_HASH_MISMATCH": "An evidence file differs from the declared or original digest and size.",
    "INVALID_OPERATION_HISTORY": "The declared educational operation history is invalid.",
    "DUPLICATE_TIMELINE_RECORD": "A timeline observation has a duplicate identity.",
    "FORENSIC_TIMEOUT": "Forensic processing exceeded the evaluation deadline.",
    "UNSAFE_REPORT_PATH": "Use the dedicated project output root and a safe package identifier.",
    "INVALID_REPORT_PACKAGE": "The report package is missing, malformed, or inconsistent.",
    "REPORT_ALREADY_EXISTS": "The report package or an output file already exists.",
    "REPORT_HASH_MISMATCH": "A report package file differs from its size or digest record.",
    "INVALID_MEMORY_TABLE": "The synthetic process and artifact tables are invalid.",

    "INVALID_CASE": "The synthetic correlation case does not satisfy its contract.",
    "INVALID_EVIDENCE_REFERENCE": "A reference does not resolve within the permitted case evidence.",
    "CONFLICTING_EVIDENCE": "The supplied evidence conflicts with its identity or sources.",
    "UNSUPPORTED_CORRELATION_RULE": "The requested correlation rule set is unsupported.",
    "CORRELATION_TIMEOUT": "Correlation evaluation exceeded its deadline.",
    "UNKNOWN_TECHNIQUE": "The requested ATT&CK technique is unavailable.",
    "INVALID_ATTACK_METADATA": "The ATT&CK metadata differs from the reviewed local reference.",

    "DEPENDENCY_UNAVAILABLE": "The pinned detection engine is unavailable.",
    "DUPLICATE_RULE": "A detection rule identity or path was repeated.",
    "INVALID_RULE": "The submitted rule metadata or structure is invalid.",
    "INVALID_YAML": "Expected a single supported safe YAML document.",
    "UNSUPPORTED_RULE": "The submitted rule uses a construct outside the supported subset.",
    "RULE_COMPILATION_FAILED": "YARA-X rejected a rule during compilation.",
    "RULE_CONVERSION_FAILED": "pySigma could not convert the submitted rule.",
    "DETECTION_FAILED": "The detection engine did not return a valid result.",
    "DETECTION_TIMEOUT": "The detection operation exceeded its deadline.",
    "INVALID_DETECTION_FIXTURE": "Expected an explicitly marked benign text fixture.",
    "INVALID_EVENT": "The event does not satisfy its synthetic contract.",
    "DUPLICATE_EVENT": "The event identifier was repeated.",
    "CONFLICTING_EVENT": "An event identifier refers to different observations.",
    "INVALID_CSV": "The CSV input does not satisfy the explicit event mapping.",
    "INVALID_COLLECTION": "The normalized event collection is invalid.",
    "INVALID_SNAPSHOT": "The synthetic process snapshot is invalid.",
    "DUPLICATE_SNAPSHOT_PROCESS": "The snapshot contains repeated process identities.",
    "INVALID_ARGUMENTS": "Check the command options.",
    "INVALID_FIXTURE_ROOT": "Use an explicit dedicated local laboratory fixture root.",
    "UNSAFE_PATH": "The fixture path or identity is unsafe.",
    "FILE_NOT_FOUND": "The requested fixture was not found.",
    "ACCESS_DENIED": "The fixture could not be opened safely.",
    "FILE_TOO_LARGE": "The fixture exceeds the supported byte budget.",
    "INVALID_JSON": "The input is not supported strict UTF-8 JSON.",
    "DUPLICATE_KEY": "The JSON input contains a duplicate member.",
    "INVALID_MANIFEST": "The manifest does not satisfy its contract.",
    "INVALID_IOC": "The IOC catalog does not satisfy its contract.",
    "INVALID_TIME": "Expected a valid UTC timestamp and a valid activity interval.",
    "DUPLICATE_ARTIFACT": "The manifest contains duplicate paths or artifact identities.",
    "DUPLICATE_INDICATOR": "The catalog contains duplicate or conflicting records.",
    "INCOMPARABLE_MANIFESTS": "The manifests have different scope or source.",
    "INCONSISTENT_CONTENT": "A content hash is associated with contradictory sizes.",
    "RESOURCE_LIMIT": "The request exceeds a resource limit.",
    "INPUT_CHANGED": "The opened fixture changed during the read.",
    "SHORT_READ": "The fixture stream ended before the declared size.",
    "IO_ERROR": "The fixture read could not be completed.",
    "READ_TIMEOUT": "The fixture reader exceeded its deadline.",
    "READER_UNAVAILABLE": "The local native fixture reader is unavailable.",
    "READER_PROTOCOL": "The local fixture reader returned an invalid stream.",
    "INTERNAL_ERROR": "The operation could not be completed.",
}


class LabError(Exception):
    def __init__(self, code, exit_code=3):
        self.code = code
        self.exit_code = exit_code
        super().__init__(MESSAGES[code])


def object_with(value, keys, code):
    if type(value) is not dict or value.keys() != set(keys):
        raise LabError(code)
    return value


def identifier(value, code):
    if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", value):
        raise LabError(code)
    return value


def digest(value, code, *, normalize=False):
    pattern = r"[0-9A-Fa-f]{64}" if normalize else r"[0-9a-f]{64}"
    if type(value) is not str or not re.fullmatch(pattern, value):
        raise LabError(code)
    return value.lower()


def relative_path(path, code="UNSAFE_PATH"):
    if type(path) is not str or unicodedata.normalize("NFC", path) != path:
        raise LabError(code)
    try:
        width = len(path.encode("utf-8"))
    except UnicodeEncodeError:
        raise LabError(code) from None
    if not 0 < width <= PATH_LIMIT or any(
        ch in '\\:"<>|?*' or unicodedata.category(ch).startswith("C") for ch in path
    ):
        raise LabError(code)
    for part in path.split("/"):
        if not part or part in (".", "..") or part.endswith((".", " ")) or len(part.encode()) > 255:
            raise LabError(code)
        stem = part.split(".", 1)[0].rstrip(" ").upper()
        if stem in {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} or re.fullmatch(
            r"(?:COM|LPT)[0-9¹²³]", stem
        ):
            raise LabError(code)
    return path


def path_key(path):
    return unicodedata.normalize("NFC", path.casefold())


def strict_json(data, *, limit=JSON_LIMIT):
    if len(data) > limit:
        raise LabError("RESOURCE_LIMIT")

    # Enforce a parser-independent depth limit before constructing JSON objects.
    if data.count(b"{") + data.count(b"[") > 128:
        depth = 0
        quoted = False
        escaped = False
        for byte in data:
            if quoted:
                if escaped:
                    escaped = False
                elif byte == 92:
                    escaped = True
                elif byte == 34:
                    quoted = False
            elif byte == 34:
                quoted = True
            elif byte in (91, 123):
                depth += 1
                if depth > 128:
                    raise LabError("INVALID_JSON")
            elif byte in (93, 125):
                depth -= 1

    def members(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise LabError("DUPLICATE_KEY")
            result[key] = value
        return result

    def reject(_value):
        raise LabError("INVALID_JSON")

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=members,
                          parse_constant=reject, parse_float=reject)
    except (ValueError, RecursionError):
        raise LabError("INVALID_JSON") from None


def json_bytes(value, limit=OUTPUT_LIMIT):
    output = (json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False,
                         separators=(",", ":")) + "\n").encode("utf-8")
    if len(output) > limit:
        raise LabError("RESOURCE_LIMIT")
    return output
