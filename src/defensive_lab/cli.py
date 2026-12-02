"""Command line interface for offline synthetic fixture operations."""

import argparse
import sys
from collections.abc import Sequence

from . import __version__
from .contracts import JSON_LIMIT, SCHEMA_VERSION, LabError, json_bytes
from .integrity import create_manifest, diff_manifests, hash_file, load_manifest
from .fixture_io import read_record
from .ioc import load_catalog, match_catalog
from .process_inventory import compare_snapshot, inventory
from .telemetry import bounded_json, load_collection, normalize


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        # argparse includes user-controlled values in its default diagnostics.
        raise LabError("INVALID_ARGUMENTS", 2)


class Unique(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error("duplicate argument")
        setattr(namespace, self.dest, values)


def _parser():
    parser = Parser(prog="defensive-lab", description="Offline defensive laboratory CLI.",
                    allow_abbrev=False, add_help=False)
    actions = parser.add_subparsers(dest="command", required=True)
    for name, help_text, options in (
        ("yara-validate", "Compile educational YARA-X rules for an explicit fixture",
         ("fixture-root", "file", "rule-root", "rule", "rule-metadata")),
        ("yara-scan", "Scan one explicitly named educational fixture",
         ("fixture-root", "file", "rule-root", "rule", "rule-metadata")),
        ("sigma-validate", "Convert explicitly named educational Sigma rules",
         ("rule-root", "rule", "rule-metadata")),
        ("sigma-evaluate", "Evaluate Sigma rules against a normalized synthetic collection",
         ("fixture-root", "events", "rule-root", "rule", "rule-metadata")),
        ("correlate", "Evaluate an explicit synthetic case", ("fixture-root", "case")),
        ("attack-map", "Attach reviewed taxonomy to a verified case result",
         ("fixture-root", "case", "result", "mapping", "technique")),
        ("case-validate", "Validate a synthetic forensic case", ("fixture-root", "case")),
        ("evidence-verify", "Verify the declared synthetic evidence", ("fixture-root", "case")),
        ("timeline-build", "Build a canonical UTC case timeline", ("fixture-root", "case")),
        ("case-report", "Create a bounded JSON and HTML report package",
         ("fixture-root", "case", "output-root", "package")),
        ("report-verify", "Verify an existing case report package", ("output-root", "package")),
        ("memory-education", "Compare fictional process and artifact observations", ("fixture-root", "file")),
        ("native-metadata", "Read validated native file metadata", ("fixture-root", "file")),
        ("native-pe-metadata", "Read validated native PE metadata", ("fixture-root", "file")),
        ("hash", "Hash one benign fixture", ("fixture-root", "file")),
        ("manifest-create", "Inventory explicitly named fixtures",
         ("fixture-root", "file", "manifest-id", "scope-id", "source", "fixture-label")),
        ("manifest-diff", "Compare two fixture manifests", ("record-root", "baseline", "current")),
        ("ioc-validate", "Validate and canonicalize a synthetic catalog", ("record-root", "catalog")),
        ("events-normalize", "Validate and normalize synthetic JSONL or CSV",
         ("fixture-root", "file", "format")),
        ("process-inventory", "Derive process instances from normalized events",
         ("fixture-root", "events")),
        ("process-snapshot-compare", "Compare an independent synthetic snapshot",
         ("fixture-root", "events", "snapshot")),
        ("ioc-match", "Match exact active synthetic SHA-256 indicators",
         ("record-root", "manifest", "catalog", "as-of")),
    ):
        command = actions.add_parser(name, help=help_text, allow_abbrev=False, add_help=False)
        for option in options:
            action = "append" if option == "rule" or (name == "manifest-create" and option == "file") else Unique
            command.add_argument("--" + option, action=action, required=True)
        if name == "correlate":
            command.add_argument("--window-seconds", action=Unique, type=int)
            command.add_argument("--correlation-rule", action="append")
        if name == "events-normalize":
            command.add_argument("--manifest", action=Unique)
    parser.epilog = "Use --help or --version as a single option. Use a dedicated local fixture root."
    return parser


def _run(args):
    if args.command in {"native-metadata", "native-pe-metadata"}:
        from .native_metadata import read_metadata
        return read_metadata(args.fixture_root, args.file, pe=args.command == "native-pe-metadata")
    if args.command in {"case-validate", "evidence-verify", "timeline-build"}:
        from .case import prepare
        case, timeline, _, metrics, _ = prepare(args.fixture_root, args.case)
        if args.command == "timeline-build":
            return timeline
        result = {"schema_version": "0.1.0", "case_id": case["case_id"],
                  "status": case["status"], "metrics": metrics}
        if args.command == "evidence-verify":
            result["evidence"] = case["evidence"]
        return result
    if args.command == "case-report":
        from .reporting import case_report
        return case_report(args.fixture_root, args.case, args.output_root, args.package)
    if args.command == "report-verify":
        from .reporting import report_verify
        return report_verify(args.output_root, args.package)
    if args.command == "memory-education":
        from .memory_education import load_memory
        return load_memory(args.fixture_root, args.file)
    if args.command in {"correlate", "attack-map"}:
        from .correlation import WINDOW_DEFAULT, correlate, load_case
        case = load_case(args.fixture_root, args.case)
        if args.command == "attack-map":
            from .attack_mapping import map_command
            return map_command(args.fixture_root, case, args.result, args.mapping, args.technique)
        window = WINDOW_DEFAULT if args.window_seconds is None else args.window_seconds
        return correlate(case, window, args.correlation_rule)
    if args.command.startswith(("yara-", "sigma-")):
        from .detection.service import run_command
        return run_command(args)
    if args.command == "hash":
        return {"schema_version": SCHEMA_VERSION, "tool_version": __version__,
                **hash_file(args.fixture_root, args.file)}
    if args.command == "manifest-create":
        return create_manifest(args.fixture_root, args.file, manifest_id=args.manifest_id,
                               scope_id=args.scope_id, source=args.source, fixture_label=args.fixture_label)
    if args.command == "manifest-diff":
        return diff_manifests(load_manifest(args.record_root, args.baseline),
                              load_manifest(args.record_root, args.current))
    if args.command == "ioc-validate":
        return load_catalog(args.record_root, args.catalog)
    if args.command == "events-normalize":
        if args.format not in ("jsonl", "csv"):
            raise LabError("INVALID_ARGUMENTS", 2)
        manifest = load_manifest(args.fixture_root, args.manifest) if args.manifest is not None else None
        return normalize(read_record(args.fixture_root, args.file, JSON_LIMIT), args.format, manifest)
    if args.command == "process-inventory":
        return inventory(load_collection(args.fixture_root, args.events))
    if args.command == "process-snapshot-compare":
        collection = load_collection(args.fixture_root, args.events)
        return compare_snapshot(collection, bounded_json(read_record(args.fixture_root, args.snapshot, JSON_LIMIT)))
    return match_catalog(load_manifest(args.record_root, args.manifest),
                         load_catalog(args.record_root, args.catalog), args.as_of)


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    parser = _parser()
    if args == ["--help"]:
        parser.print_help()
        return 0
    if args == ["--version"]:
        print(__version__)
        return 0
    try:
        options = parser.parse_args(args)
        result = _run(options)
        payload = json_bytes(result, JSON_LIMIT) if options.command in {"manifest-create", "ioc-validate"} else json_bytes(result)
        sys.stdout.buffer.write(payload)
        sys.stdout.buffer.flush()
        return 0
    except LabError as error:
        print(f"error: {error.code}: {error}", file=sys.stderr)
        return error.exit_code
    except OSError:
        error = LabError("IO_ERROR", 4)
    except Exception:
        error = LabError("INTERNAL_ERROR", 5)
    print(f"error: {error.code}: {error}", file=sys.stderr)
    return error.exit_code
