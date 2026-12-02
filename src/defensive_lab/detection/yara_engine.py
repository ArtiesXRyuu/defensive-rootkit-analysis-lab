"""Compile and scan a restricted educational subset with YARA-X."""

import re

from ..contracts import LabError

RULE = re.compile(r"\s*rule\s+(lab_[A-Za-z0-9_]{1,55})\s*\{\s*strings\s*:(.*?)\bcondition\s*:(.*?)\}\s*", re.S)
STRING = re.compile(r'\s*(\$[a-z][a-z0-9_]{0,31})\s*=\s*"(LAB_TRAINING_[A-Z0-9_]{1,48})"')
CONDITION = re.compile(r"\s*(?:\$[a-z][a-z0-9_]{0,31}|filesize\s*<=\s*[0-9]{1,8}\b|and\b|[()])")


def permitted(source):
    match = RULE.fullmatch(source)
    if not match:
        raise LabError("UNSUPPORTED_RULE")
    name, declarations, condition = match.groups()
    declarations = declarations.rstrip()
    condition = condition.rstrip()
    for value, token, limit in ((declarations, STRING, 16), (condition, CONDITION, 64)):
        count, offset = 0, 0
        while offset < len(value):
            item = token.match(value, offset)
            if not item:
                raise LabError("UNSUPPORTED_RULE")
            count += 1
            if count > limit:
                raise LabError("RESOURCE_LIMIT")
            offset = item.end()
    if not re.search(r"\$[a-z]", condition):
        raise LabError("UNSUPPORTED_RULE")
    return name


def scan(sources, content, registry, timeout):
    try:
        import yara_x
        from importlib.metadata import version
    except ImportError:
        raise LabError("DEPENDENCY_UNAVAILABLE", 4) from None

    rules, seen = [], set()
    for entry in sources:
        name = permitted(entry["source"])
        if name in seen:
            raise LabError("DUPLICATE_RULE")
        if name not in registry:
            raise LabError("INVALID_RULE")
        seen.add(name)
        rules.append({"rule_id": name, "source_sha256": entry["sha256"]})

    try:
        compiler = yara_x.Compiler()
        for entry in sources:
            compiler.add_source(entry["source"])
        compiled = compiler.build()
        if compiler.errors():
            raise LabError("RULE_COMPILATION_FAILED")
    except yara_x.CompileError:
        raise LabError("RULE_COMPILATION_FAILED") from None

    matches = []
    if content is not None:
        try:
            scanner = yara_x.Scanner(compiled)
            scanner.set_timeout(timeout)
            scanner.max_matches_per_pattern(1)
            matches = sorted(match.identifier for match in scanner.scan(content).matching_rules)
        except yara_x.TimeoutError:
            raise LabError("DETECTION_TIMEOUT", 4) from None
        except yara_x.ScanError:
            raise LabError("DETECTION_FAILED", 4) from None
        if not set(matches) <= seen or len(matches) > len(rules):
            raise LabError("DETECTION_FAILED", 4)
    return version("yara-x"), rules, matches
