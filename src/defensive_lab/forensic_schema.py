"""Validate the explicitly selected contracts with the existing local validator."""

from functools import lru_cache
from pathlib import Path
import sys

from .contracts import LabError, strict_json

_SOURCE_SCHEMAS = Path(__file__).resolve().parents[2] / "schemas"
FOLDER = (_SOURCE_SCHEMAS if (_SOURCE_SCHEMAS / "file-metadata.schema.json").is_file()
          else Path(sys.prefix) / "share" / "defensive-lab" / "schemas")
LINKED = ("event.schema.json", "finding.schema.json", "manifest.schema.json", "manifest-diff.schema.json",
          "ioc.schema.json", "ioc-match.schema.json", "event-collection.schema.json",
          "process-inventory.schema.json", "process-snapshot.schema.json", "snapshot-comparison.schema.json",
          "correlation-case.schema.json", "correlation-result.schema.json", "detection-result.schema.json",
          "evidence-record.schema.json", "timeline.schema.json", "operation-history.schema.json",
          "forensic-case-manifest.schema.json", "attack-mapping.schema.json")


@lru_cache(maxsize=32)
def validator(name):
    try:
        from jsonschema import Draft202012Validator, FormatChecker
        from referencing import Registry, Resource
    except ImportError:
        raise LabError("DEPENDENCY_UNAVAILABLE", 4) from None
    schema = strict_json((FOLDER / name).read_bytes())
    Draft202012Validator.check_schema(schema)
    registry = Registry().with_resources(
        (item["$id"], Resource.from_contents(item))
        for item in (strict_json((FOLDER / linked).read_bytes()) for linked in LINKED)).crawl()
    return Draft202012Validator(schema, registry=registry, format_checker=FormatChecker())


def validate(name, value, code="INVALID_FORENSIC_CASE"):
    tool = validator(name)
    if not tool.is_valid(value):
        raise LabError(code)
