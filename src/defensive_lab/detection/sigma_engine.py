"""Translate the pySigma condition tree and evaluate single synthetic events."""

from importlib.metadata import version
import re

from ..contracts import LabError, identifier
from ..telemetry import EVENT_TYPES, FILE_TYPES, PROCESS_TYPES, MAX_PID, validate_collection
from .models import MAX_RESULTS, registered

FIELD_TYPES = {"event_type": str, "host_id": str, "session_id": str, "process_id": int,
               "parent_id": int, "artifact_id": str, "source": str}
CATEGORIES = {"process_creation": PROCESS_TYPES[:1], "file_event": FILE_TYPES, "synthetic": EVENT_TYPES}


def safe_yaml(source, yaml):
    depth = nodes = documents = 0
    try:
        for event in yaml.parse(source, Loader=yaml.SafeLoader):
            kind = type(event).__name__
            if kind == "DocumentStartEvent":
                documents += 1
            if (getattr(event, "anchor", None) is not None or getattr(event, "tag", None) is not None
                    or kind == "AliasEvent"):
                raise LabError("INVALID_YAML")
            if kind in ("ScalarEvent", "SequenceStartEvent", "MappingStartEvent"):
                nodes += 1
            if kind in ("SequenceStartEvent", "MappingStartEvent"):
                depth += 1
            if depth > 8 or nodes > 256 or documents > 1:
                raise LabError("RESOURCE_LIMIT")
            if kind in ("SequenceEndEvent", "MappingEndEvent"):
                depth -= 1
        node = yaml.compose(source, Loader=yaml.SafeLoader)

        def check_keys(value):
            if isinstance(value, yaml.MappingNode):
                keys = set()
                for key, child in value.value:
                    if (not isinstance(key, yaml.ScalarNode) or key.tag != "tag:yaml.org,2002:str"
                            or key.value in keys):
                        raise LabError("INVALID_YAML")
                    keys.add(key.value)
                    check_keys(child)
            elif isinstance(value, yaml.SequenceNode):
                for child in value.value:
                    check_keys(child)
            elif value.tag not in {"tag:yaml.org,2002:str", "tag:yaml.org,2002:int"}:
                raise LabError("INVALID_YAML")

        if not isinstance(node, yaml.MappingNode) or documents != 1:
            raise LabError("INVALID_YAML")
        check_keys(node)
        return yaml.safe_load(source)
    except (yaml.YAMLError, ValueError, RecursionError):
        raise LabError("INVALID_YAML") from None


def check_rule(value):
    if value.keys() != {"title", "id", "status", "description", "author", "logsource", "detection", "level"}:
        raise LabError("UNSUPPORTED_RULE")
    for key in ("title", "description"):
        if type(value[key]) is not str or not re.fullmatch(r"[A-Za-z0-9 ,.'-]{1,160}", value[key]):
            raise LabError("INVALID_RULE")
    key = identifier(value["id"], "INVALID_RULE")
    if (not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", key)
            or value["status"] != "test" or value["author"] != "Defensive Lab Educational Project"
            or value["level"] not in ("informational", "low", "medium", "high", "critical")):
        raise LabError("INVALID_RULE")
    logsource = value["logsource"]
    if (type(logsource) is not dict or logsource.keys() != {"product", "category"}
            or logsource["product"] != "defensive_lab"
            or type(logsource["category"]) is not str or logsource["category"] not in CATEGORIES):
        raise LabError("UNSUPPORTED_RULE")

    detection = value["detection"]
    if type(detection) is not dict or not 2 <= len(detection) <= 9:
        raise LabError("UNSUPPORTED_RULE")
    condition = detection.get("condition")
    if type(condition) is not str or len(condition) > 256:
        raise LabError("UNSUPPORTED_RULE")
    tokens = re.findall(r"[a-z][a-z0-9_]*|[()]|\S", condition)
    if len(tokens) > 32 or tokens.count("(") > 4:
        raise LabError("RESOURCE_LIMIT")
    allowed = (detection.keys() - {"condition"}) | {"and", "or", "not", "(", ")"}
    if not tokens or not set(tokens) <= allowed:
        raise LabError("UNSUPPORTED_RULE")
    for name, selection in detection.items():
        if name == "condition":
            continue
        if (not re.fullmatch(r"sel_[a-z0-9_]{1,24}", name)
                or type(selection) is not dict or not 1 <= len(selection) <= len(FIELD_TYPES)):
            raise LabError("UNSUPPORTED_RULE")
        for field, possible in selection.items():
            if field not in FIELD_TYPES:
                raise LabError("UNSUPPORTED_RULE")
            values = possible if type(possible) is list else [possible]
            if not 1 <= len(values) <= 8:
                raise LabError("RESOURCE_LIMIT")
            for item in values:
                if type(item) is not FIELD_TYPES[field]:
                    raise LabError("INVALID_RULE")
                if type(item) is int and not 1 <= item <= MAX_PID:
                    raise LabError("INVALID_RULE")
                if type(item) is str:
                    if not re.fullmatch(r"[A-Za-z0-9._-]{1,73}", item):
                        raise LabError("UNSUPPORTED_RULE")
                    if field == "event_type" and item not in CATEGORIES[logsource["category"]]:
                        raise LabError("UNSUPPORTED_RULE")
    return key, logsource["category"]


def convert(source):
    try:
        import yaml
        from sigma.collection import SigmaCollection
        from sigma.conditions import ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR
        from sigma.exceptions import SigmaError
        from sigma.types import SigmaNumber, SigmaString
    except ImportError:
        raise LabError("DEPENDENCY_UNAVAILABLE", 4) from None

    value = safe_yaml(source, yaml)
    key, category = check_rule(value)
    count = 0

    def translate(node, depth=0):
        nonlocal count
        count += 1
        if count > 256 or depth > 12:
            raise LabError("RESOURCE_LIMIT")
        operators = {ConditionAND: "and", ConditionOR: "or", ConditionNOT: "not"}
        if type(node) in operators:
            return operators[type(node)], tuple(translate(item, depth + 1) for item in node.args)
        if type(node) is ConditionFieldEqualsValueExpression and node.field in FIELD_TYPES:
            expected = FIELD_TYPES[node.field]
            if type(node.value) is SigmaString and expected is str:
                return "eq", (node.field, str(node.value))
            if type(node.value) is SigmaNumber and expected is int and type(node.value.number) is int:
                return "eq", (node.field, node.value.number)
        raise LabError("RULE_CONVERSION_FAILED")

    try:
        parsed, = SigmaCollection.from_dicts([value]).rules
        if str(parsed.id) != key or parsed.logsource.product != "defensive_lab" or parsed.logsource.category != category:
            raise LabError("RULE_CONVERSION_FAILED")
        condition, = parsed.detection.parsed_condition
        return key, category, translate(condition.parsed), value["level"]
    except (SigmaError, ValueError):
        raise LabError("RULE_CONVERSION_FAILED") from None


def evaluate(predicate, event):
    operator, args = predicate
    if operator == "eq":
        field, expected = args
        actual = event.get(field)
        return None if actual is None else type(actual) is type(expected) and actual == expected
    values = [evaluate(child, event) for child in args]
    if operator == "not":
        answer, = values
        return None if answer is None else not answer
    decisive = operator == "or"
    if decisive in values:
        return decisive
    return None if None in values else not decisive


def run(sources, collection, registry):
    rules, predicates = [], {}
    for entry in sources:
        key, category, predicate, level = convert(entry["source"])
        if key in predicates:
            raise LabError("DUPLICATE_RULE")
        predicates[key] = (category, predicate)
        rules.append({"rule_id": key, "source_sha256": entry["sha256"]})
        if key in registry and registry[key]["severity"] != ("info" if level == "informational" else level):
            raise LabError("INVALID_RULE")
    registered(registry, rules)
    outcomes = None
    if collection is not None:
        events = validate_collection(collection)
        if sum(event["event_type"] in CATEGORIES[category] for event in events
               for category, _ in predicates.values()) > MAX_RESULTS:
            raise LabError("RESOURCE_LIMIT")
        outcomes = []
        for key, (category, predicate) in predicates.items():
            for event in events:
                if event["event_type"] not in CATEGORIES[category]:
                    continue
                status = {None: "indeterminate", False: "no_match", True: "match"}[evaluate(predicate, event)]
                evidence = {field: event[field] for field in ("event_id", "host_id", "session_id", "timestamp_utc")}
                outcomes.append((key, status, evidence))
    return version("pysigma"), rules, outcomes
