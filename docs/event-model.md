# Part 05 Synthetic endpoint telemetry

## Scope and commands

The telemetry module accepts only explicitly synthetic, authorized project fixture records. Use the existing dedicated local temporary fixture root from [Part 04](file-integrity.md). The existing Part 04 reader opens inputs through the pinned native helper with read-only and path controls, an eight-second per-helper deadline, and no fallback file access. CLI arguments name individual files. Output is one UTF-8 JSON document on stdout. Use a separate output location if retaining results. The launcher Python version and project package version remain 3.12.14 (recorded bundled interpreter; see [dependencies](dependencies.md)) and 0.1.0, respectively.

```text
python -m defensive_lab events-normalize --fixture-root <local-root> --file normal.jsonl --format jsonl
python -m defensive_lab events-normalize --fixture-root <local-root> --file normal.csv --format csv --manifest manifest.json
python -m defensive_lab process-inventory --fixture-root <local-root> --events normalized.json
python -m defensive_lab process-snapshot-compare --fixture-root <local-root> --events normalized.json --snapshot snapshot-agreement.json
```

Place retained normalized JSON in a dedicated approved record directory before passing it to a later command. Existing Python diagnostics use exit 2 for usage, 3 for validation, access or limits, 4 for I/O and helper failures, and 5 for internal errors. Error messages omit input values and personal paths. All parsing is strict and rejects a failed collection as a whole.

The model takes conceptual inspiration from [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) for creation, termination and process-instance identity. The fixture types have no Sysmon Event ID mapping. The lab has no EVTX reader, collector, detection rules or result classification beyond evidence conditions.

## Event schema and import

The canonical [event schema](../schemas/event.schema.json) is version 0.2.0. The old [0.1.0 draft](../schemas/event-0.1.0-draft.schema.json) remains available as a reference. The draft format requires explicit migration and is rejected by Part 05. All input columns or JSON fields are required. Nullable fields carry JSON null or the CSV empty field. Canonical events add a computed limitations array.

| Field | Semantics |
|---|---|
| event_id | Stable, case-sensitive ASCII identifier. The parser preserves it and rejects reuse. |
| timestamp_utc | Input uses ISO 8601 seconds, with optional one to six fractional digits and Z or a numeric offset. Output uses exactly six fractional digits and Z. Ambiguous -00:00, invalid dates, leap seconds, out-of-range UTC and submicrosecond input are rejected. |
| host_id / session_id | Case-sensitive synthetic context identifiers. |
| event_type | process_start, process_stop, file_created, file_modified or file_deleted. |
| process_id | Observed PID in 1..4294967295 for process records; nullable for file records. Boolean values are rejected. |
| parent_id | Declared parent PID on process_start, or null. Null is mandatory on other types. |
| artifact_id | Optional Part 04 artifact identifier for file events only. Null is mandatory for process events. |
| source, provenance, synthetic | Source lab-synthetic, synthetic true, provenance kind synthetic_fixture and an explicit fixture_id. These labels declare test origin. They provide no independent attestation. |
| label | Nullable NFC text, up to 96 characters, made of letters, numbers, space, period, underscore or hyphen. Avoid person or host details. |

JSONL uses UTF-8 without a BOM. LF and CRLF are accepted. A final newline is optional. Blank rows and bare CR are rejected. An empty JSONL file is an empty collection. Each row contains exactly one object. Duplicate members, non-integer numeric values, nonfinite constants and nesting beyond 16 are rejected.

CSV uses a comma and standard CSV quote handling. Each physical line holds one record. A header with the event fields above is required, with the provenance object replaced by a fixture_id column. Empty nullable fields map to null. PID values use decimal digits without leading zeros. The synthetic token uses exact lowercase true or false, with false rejected by common event validation. Headers may be reordered, and duplicate, missing and extra columns are rejected. Multiline fields are excluded. Equivalent JSONL and CSV data have identical canonical output.

Canonical events sort by UTC instant, host, session and event ID. Repeated IDs with the same canonical record are DUPLICATE_EVENT, and repeated IDs with different canonical data are CONFLICTING_EVENT. Equal timestamps do not establish causality.

When explicitly supplied, a validated Part 04 manifest provides exact artifact ID lookup. File records yield resolved, unresolved, manifest_not_supplied or missing_reference. The resolver does not read referenced artifacts or consult IOC results. When the collection is read back, event shape, order and artifact reference consistency are revalidated. Persisted resolution labels are descriptive and do not independently prove manifest membership.

## Process inventory and comparison

Process instances derive their IDs from start event IDs under an exact host/session/PID grouping. Unique later stops close open instances, permitting later reuse of the same PID. A stop without a matching observed start is listed separately. Multiple candidates and simultaneous starts and stops remain ambiguous. Open intervals carry a missing-stop limitation, and no stop time is inferred.

Parent resolution uses the evidence at the child's start. It requires a sole earlier candidate whose interval is consistent in the same host and session. Candidates starting or ending at that instant are uncertain. A later overlap does not invalidate earlier clear evidence. Missing, ambiguous and inconsistent relations are explicitly marked, and self-parenting is inconsistent. Resolved links require a strictly earlier start and therefore cannot form a cycle.

Independent snapshots have their own fixture ID and are validated separately. The comparator uses only the matching host/session observations at or before the explicit snapshot time. A unique candidate, consistent instance or start hint, and no contradictory parent hint can establish agreement. A PID-only snapshot row with an event candidate remains uncertain. Results contain both, event_only, snapshot_only or uncertain and a reason. Missing or conflicting records do not establish hidden activity. A snapshot is an observation at a point in time; missing stop events cannot establish actual live state.

## Limits, contracts and evaluation

Raw telemetry and snapshot inputs are capped at 1 MiB. The line cap is 16 KiB, the CSV field cap is 512 UTF-8 bytes, and event and snapshot record counts are capped at 2,000 each. Canonical collections can be read back up to the 2 MiB output cap. The app and test harness apply bounded helper limits; an application-wide deadline remains open.

Use the [collection](../schemas/event-collection.schema.json), [inventory](../schemas/process-inventory.schema.json), [snapshot](../schemas/process-snapshot.schema.json) and [comparison](../schemas/snapshot-comparison.schema.json) contracts. Uniqueness, UTC conversion, scope, lifecycle rules, relationships and exact output counts also require the application checks. The collection schema refers to the canonical event schema by its URN. Load both schemas locally for future full validation.

The [scenario inventory](../fixtures/events/scenarios.json) and [Part 05 test report](test-report.md#part-05-validation-report) record benign fixtures, expectations and evidence. Part 06 may consume normalized events for synthetic detection experiments. Part 07 may consume lifecycle evidence for correlation. Neither layer is part of this release.
