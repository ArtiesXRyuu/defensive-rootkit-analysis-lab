# Report and data contracts

Active contracts use JSON Schema Draft 2020-12, strict UTF-8, bounded input and explicit IDs. The named example objects below were taken from verified synthetic evidence. JSON Schema checks structure. Case scope, hashes, evidence graph identity, source agreement, order and authorization require additional runtime checks. Legacy `*-draft.schema.json` definitions and the original `analysis-result` scaffold remain archival. The Part 09 HTML example predates the confidence column.

## Artifact — parent manifest 0.1.0

[Schema](../schemas/manifest.schema.json) · [Complete valid object](../examples/demo-case/artifact.json)

Required fields are `artifact_id`, `relative_path`, `size_bytes`, `sha256`, `provenance`, `synthetic`.
Optional top-level fields are none.
Scope and relative path derive identity. Digest and size identify bytes. Provenance names the synthetic origin.
Untimed record. Manifest limit 256 artifacts.
Removing `artifact_id` from the example fails contract validation.

## Event — 0.2.0

[Schema](../schemas/event.schema.json) · [Complete valid object](../examples/demo-case/event.json)

Required fields are `schema_version`, `event_id`, `timestamp_utc`, `host_id`, `session_id`, `event_type`, `process_id`, `parent_id`, `artifact_id`, `source`, `synthetic`, `provenance`, `label`, `limitations`.
Optional top-level fields are none.
Event identity is unique in the collection. Host and session scope PID observations. Artifact references may be unresolved.
UTC timestamp. Ordinary input budget 1 MiB.
Removing `schema_version` from the example fails contract validation.

## Detection Finding — 0.2.0

[Schema](../schemas/detection-result.schema.json) · [Complete valid object](../examples/demo-case/finding-0.2.json)

Required fields are `rule_id`, `rule_version`, `source_sha256`, `engine`, `engine_version`, `schema_version`, `synthetic`, `explanation`, `limitations`, `severity`, `confidence`, `match_status`, `finding_id`, `evidence_ids`.
Optional top-level fields are none.
Rule and rule version identify the decision source. Evidence IDs refer to file artifacts or events.
Uses associated input times where available. Detection output budget 2 MiB.
Removing `rule_id` from the example fails contract validation.

## Correlation Finding — 0.3.0

[Schema](../schemas/finding.schema.json) · [Complete valid object](../examples/demo-case/finding.json)

Required fields are `schema_version`, `finding_id`, `case_id`, `host_id`, `session_id`, `start_utc`, `end_utc`, `rule_id`, `rule_version`, `process_instance_id`, `evidence_ids`, `severity`, `confidence`, `explanation`, `limitations`, `synthetic`, `match_status`, `attack_technique`.
Optional top-level fields are none.
Finding identity resolves to evidence inside the case and scope. An explanation and limitations describe the supported inference.
Start and end are canonical UTC. Windows range to 900 seconds.
Removing `schema_version` from the example fails contract validation.

## Detection Result — 0.1.0

[Schema](../schemas/detection-result.schema.json) · [Complete valid object](../examples/demo-case/detection-result.json)

Required fields are `engine`, `engine_version`, `schema_version`, `synthetic`, `operation`, `rules`, `evaluations`, `findings`, `limitations`.
Optional top-level fields are none.
Engine/version, evaluated rules, observations and Finding 0.2 records must agree.
Rule and output caps apply. Up to 32 rules and 2,000 result records.
Removing `engine` from the example fails contract validation.

## Correlation Case — 0.1.0

[Schema](../schemas/correlation-case.schema.json) · [Complete valid object](../examples/demo-case/correlation-case.json)

Required fields are `schema_version`, `case_id`, `synthetic`, `provenance`, `scope`, `limitations`, `sources`.
Optional top-level fields are none.
Case ID and host/session scope bind manifest aliases, normalized events, snapshots and detections.
4 MiB case budget. UTC observations constrain correlation.
Removing `schema_version` from the example fails contract validation.

## Correlation Result — 0.1.0

[Schema](../schemas/correlation-result.schema.json) · [Complete valid object](../examples/demo-case/correlation-result.json)

Required fields are `schema_version`, `case_id`, `synthetic`, `window_seconds`, `evaluations`, `evidence`, `findings`, `limitations`.
Optional top-level fields are none.
Case ID, evaluations and typed evidence registry support Finding 0.3. An unresolved reference fails semantic verification.
UTC finding windows and bounded output.
Removing `schema_version` from the example fails contract validation.

## ATT&CK mapping — 0.1.0

[Schema](../schemas/attack-mapping.schema.json) · [Complete valid object](../examples/demo-case/attack-mapping.json)

Required fields are `schema_version`, `case_id`, `synthetic`, `mappings`.
Optional top-level fields are none.
Technique T1014 references a verified classroom finding. Embedded catalog label is historical project metadata.
No incident timestamp implied. Validated against the local reference.
Removing `schema_version` from the example fails contract validation.

## RE Analysis — 0.1.0

[Schema](../schemas/re-analysis.schema.json) · [Complete valid object](../examples/demo-case/re-analysis.json)

Required fields are `schema_version`, `analysis_id`, `artifact_id`, `binary_sha256`, `configuration`, `tool_versions`, `analysis_status`, `synthetic`, `evidence_references`, `limits`, `integrity`, `run`, `limitations`, `ghidra`.
Optional top-level fields are none.
Artifact ID and binary SHA-256 match the exact analysed build. CFG nodes and edges describe selected functions.
Separate Part 08 provenance. Analysis size and selection limits carried in the record.
Removing `schema_version` from the example fails contract validation.

## Forensic Case — 0.1.0

[Schema](../schemas/case.schema.json) · [Complete valid object](../examples/demo-case/case.json)

Required fields are `schema_version`, `case_id`, `title`, `description`, `analyst`, `scope`, `timestamp_utc`, `synthetic`, `provenance`, `operation_history`, `limitations`, `evidence`.
Optional top-level fields are none.
Case ID, scope and evidence declarations anchor provenance. Parent links must form a valid graph.
UTC case timestamp. Up to 4 MiB and 128 declared evidence files.
Removing `schema_version` from the example fails contract validation.

## Evidence Record — 0.2.0

[Schema](../schemas/evidence-record.schema.json) · [Complete valid object](../examples/demo-case/evidence-record.json)

Required fields are `evidence_id`, `kind`, `source_id`, `relative_path`, `size_bytes`, `sha256`, `availability`, `source_evidence_ids`, `timestamp_utc`, `acquisition_context`, `provenance`, `limitations`, `schema_version`, `source`, `case_id`, `analyst`, `synthetic`, `integrity_status`.
Optional top-level fields are none.
Typed identity equals kind and source ID. Available evidence requires path, size and matching SHA-256.
Optional observation time. Up to 2 MiB per derived evidence file.
Removing `evidence_id` from the example fails contract validation.

## Forensic Case Manifest — 0.2.0

[Schema](../schemas/forensic-case-manifest.schema.json) · [Complete valid object](../examples/demo-case/forensic-case-manifest.json)

Required fields are `schema_version`, `case_id`, `title`, `description`, `analyst`, `scope`, `timestamp_utc`, `synthetic`, `provenance`, `operation_history`, `limitations`, `status`, `case_source_sha256`, `evidence`, `evidence_registry`.
Optional top-level fields are none.
Canonical case identity and scope carry evidence, history and provenance.
Canonical UTC case time and 4 MiB rendering budget.
Removing `schema_version` from the example fails contract validation.

## Timeline — 0.1.0

[Schema](../schemas/timeline.schema.json) · [Complete valid object](../examples/demo-case/timeline.json)

Required fields are `schema_version`, `case_id`, `synthetic`, `records`, `untimed`.
Optional top-level fields are none.
Each observation points to verified evidence. Timed and untimed entries remain separate.
UTC timestamps and up to 4,096 observations. Equal times do not establish causality.
Removing `schema_version` from the example fails contract validation.

## Report — 0.2.0

[Schema](../schemas/report.schema.json) · [Complete valid object](../examples/demo-case/report.json)

Required fields are `schema_version`, `case_id`, `synthetic`, `status`, `integrity_verification`, `canonical`, `execution`.
Optional top-level fields are none.
Canonical case, timeline and findings are shared with HTML. Execution metadata is distinct.
UTC runtime timestamps vary. Report verifier rechecks exact canonical payload bytes.
Removing `schema_version` from the example fails contract validation.

## Report Manifest — 0.1.0

[Schema](../schemas/report-manifest.schema.json) · [Complete valid object](../examples/demo-case/report-manifest.json)

Required fields are `schema_version`, `case_id`, `synthetic`, `status`, `files`, `operation`.
Optional top-level fields are none.
Names, byte sizes and SHA-256 values bind the four payloads to a case.
Operation timestamp in UTC. Four bounded artifacts.
Removing `schema_version` from the example fails contract validation.

## Synthetic Memory Observation — 0.1.0

[Schema](../schemas/memory-observation.schema.json) · [Complete valid object](../examples/demo-case/memory-observation.json)

Required fields are `schema_version`, `synthetic`, `artifact_ids`, `tables`.
Optional top-level fields are none.
Fictional process and artifact references must resolve across observation tables.
Observation context is synthetic. Ordinary JSON input limit applies.
Removing `schema_version` from the example fails contract validation.
