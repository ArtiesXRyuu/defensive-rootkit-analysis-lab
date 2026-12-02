"""Fixed execution entry point for bounded detection jobs."""

import base64
from pathlib import Path
import sys

# Isolated mode ignores PYTHONPATH and user site; import only from this checkout.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from defensive_lab.contracts import LabError, json_bytes, strict_json
from defensive_lab.detection.models import result
from defensive_lab.detection.service import INPUT_LIMIT


def execute(engine, request):
    sources, registry = request["sources"], request["registry"]
    content, evidence = request["input"], request["evidence"]
    if engine == "yara-x":
        from defensive_lab.detection.yara_engine import scan
        data = None if content is None else base64.b64decode(content, validate=True)
        version, rules, matches = scan(sources, data, registry, 5)
        outcomes = None if evidence is None else [
            (entry["rule_id"], "match" if entry["rule_id"] in matches else "no_match", evidence)
            for entry in rules
        ]
    elif engine == "pysigma":
        from defensive_lab.detection.sigma_engine import run
        version, rules, outcomes = run(sources, content, registry)
    else:
        raise LabError("INTERNAL_ERROR", 5)
    return result(engine, version, rules, registry, outcomes)


def deny_external_operations(event, _args):
    if event.startswith(("socket.", "subprocess.")):
        raise LabError("DETECTION_FAILED", 4)
    if event in {"os.system", "os.exec", "os.spawn", "os.startfile", "os.startfile/2"}:
        raise LabError("DETECTION_FAILED", 4)


def main():
    sys.addaudithook(deny_external_operations)
    try:
        request = strict_json(sys.stdin.buffer.read(INPUT_LIMIT + 1), limit=INPUT_LIMIT)
        output = json_bytes({"result": execute(sys.argv[1], request)})
    except LabError as error:
        output = json_bytes({"error": error.code})
    except Exception:
        output = json_bytes({"error": "INTERNAL_ERROR"})
    sys.stdout.buffer.write(output)


if __name__ == "__main__":
    main()
