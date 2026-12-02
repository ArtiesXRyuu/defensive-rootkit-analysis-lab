# Part 06 rule support

Use the laboratory-authored rules and benign or synthetic fixtures supplied with this project. Each CLI command receives explicit roots and relative paths. The existing native reader enforces the local dedicated temporary-root and handle-based access policies. Stage reviewed material in a fresh directory under the platform temporary directory with a name starting with `defensive-lab-part04-`. The fixture label and text marker express a contract with the operator. Neither attests to a file's origin.

## File rules

YARA-X 1.25.0 compiles the exact UTF-8 source passed by the native reader. Each `.yar` file contains one rule in the default namespace with a `lab_` identifier and fixed ASCII `LAB_TRAINING_` patterns. The supported condition uses string references, conjunctions, parentheses, and an optional `filesize <= N` test. The engine supplies rule identity and decision. The adapter caps pattern occurrences at one because the eligible conditions use only presence. Imports, includes, regex, hex strings, external variables, modifiers, precompiled binaries, and broad scanning are rejected or absent from the interface.

| File | Rule identity | Lesson |
|---|---|---|
| single.yar | lab_marker_single | Case-sensitive amber text marker |
| pair.yar | lab_marker_pair | Both bridge and river markers |
| small.yar | lab_marker_small | Size marker and total size at most 100 bytes |

The scanner receives bytes from the native reader after checking the `.txt` extension, classroom header and bounded printable ASCII content. The result reports a digest of the exact scanned bytes and a deterministic artifact ID in the `detection-fixture` scope. A manifest using that scope and the same relative path reproduces the artifact ID. Byte offsets, matched strings, input contents and absolute paths are excluded from output.

## Event rules

PyYAML SafeLoader first checks the document. pySigma 2.2.0 loads the validated mapping as a Sigma collection and resolves the condition against its detections. The adapter translates the postprocessed condition nodes into a restricted tree of equality, AND, OR and NOT, then evaluates it against individual Part 05 v0.2.0 observations. A rule applies only to event types in its category. pySigma supplies the rule model and conversion input. The local evaluator supplies the event outcome.

| Field | Local comparison |
|---|---|
| event_type | Exact selection from the rule's permitted category |
| host_id, session_id, source, artifact_id | Case-sensitive string equality |
| process_id, parent_id | Exact integer equality in the range 1 to 4294967295 |

A list of up to eight values means OR. Fields within a selection mean AND. Named selections, lowercase `and`, `or`, `not`, and up to four parenthesis pairs are permitted. Null and missing lookups are unknown. NOT propagates unknown, AND is false with any false input, and OR is true with any true input. Otherwise any unknown operand propagates unknown. An unknown final result is `indeterminate`. Missing required event fields cause collection rejection. Supported categories are `process_creation` (process_start), `file_event` (file_created, file_modified, file_deleted) and `synthetic` (all five normalized event types). The product is `defensive_lab`.

| File | Rule UUID suffix | Lesson |
|---|---|---|
| process.yml | da001 | Start observation, lab source, host list and parent equality |
| artifact.yml | da002 | File modification with a designated artifact identity |
| branch.yml | da003 | Session or host condition combined with NOT on a parent ID |

The project supports a restricted local subset. Field modifiers, wildcards, regex, field references, expansion, keyword rules, quantifiers, aggregation, correlation, external sources, SIEM queries and fields outside the table return controlled errors. Unsupported native Sigma metadata and log sources are rejected. Each original rule has a sidecar record with version, description, author provenance, severity, confidence, positive and negative case IDs, and limitations.

## Limits and diagnostics

| Boundary | Value |
|---|---|
| Native input | 16 MiB per file, 64 KiB chunks, 8 s per read |
| Relative path | 1,024 UTF-8 bytes overall, 255 per component |
| Rules and metadata | 32 rule files, 64 KiB each, 256 KiB combined rule source, 1 MiB metadata |
| Normalized collection | 2 MiB, up to 2,000 events |
| YAML and condition tree | One YAML document, 8 container levels, 256 nodes, no tags, aliases or anchors. Up to 32 condition tokens and 12 levels and 256 nodes in the converted tree |
| Worker and output | 24 MiB request, 2 MiB response including its envelope, 2,000 evaluation rows |
| Worker deadlines | 10 s wall time for the complete YARA-X worker, with an additional YARA-X scanner limit of 5 s. 5 s for the complete Sigma worker |

The fixed isolated Python worker uses bounded pipes, discards child stderr, and is killed and reaped on deadline. Python audit hooks deny socket and process-launch events in the worker. These hooks supplement the restricted API and are not an operating-system sandbox for native extensions. The deadline covers a single worker invocation. The existing 8-second reader deadline applies separately to each read. An aggregate application deadline remains a separate Part 10 item.

Successful commands return one UTF-8 JSON document on stdout and exit 0. Argument errors exit 2. Invalid rules, unsafe paths, invalid YAML and rule or result limits exit 3. Unavailable dependencies, timeouts and engine execution failures exit 4. Unexpected internal failures exit 5. Diagnostics have stable identifiers and use stderr. Validation results carry rules and versions. Evaluation rows distinguish match, no_match and indeterminate. A positive row creates one deterministic v0.2.0 Finding with the exact evidence ID, rule ID/version and source hash. The standalone Part 01 draft remains archival. The current Finding resource is embedded in [Detection Result v0.1.0](../schemas/detection-result.schema.json).

## Windows CLI reproduction

From the project directory after installing the [pinned dependencies](dependencies.md), use the existing Part 04 Release helper. Stage only the project fixtures and rules.

```powershell
$env:PYTHONPATH = 'src'
$py = 'build/part06/venv/Scripts/python.exe'
$root = Join-Path ([System.IO.Path]::GetTempPath()) ('defensive-lab-part04-detection-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
Copy-Item 'rules/yara-x','rules/sigma' -Destination $root -Recurse
Copy-Item 'fixtures/detection' -Destination $root -Recurse
$fixtures = Join-Path $root 'detection'
$yara = Join-Path $root 'yara-x'
$sigma = Join-Path $root 'sigma'
& $py -B -m defensive_lab yara-validate --fixture-root $fixtures --file files/single-1.txt --rule-root $yara --rule-metadata metadata.json --rule single.yar --rule pair.yar --rule small.yar
& $py -B -m defensive_lab yara-scan --fixture-root $fixtures --file files/single-1.txt --rule-root $yara --rule-metadata metadata.json --rule single.yar
& $py -B -m defensive_lab events-normalize --fixture-root $fixtures --file events.jsonl --format jsonl > (Join-Path $fixtures 'events.json')
& $py -B -m defensive_lab sigma-validate --rule-root $sigma --rule-metadata metadata.json --rule process.yml --rule artifact.yml --rule branch.yml
& $py -B -m defensive_lab sigma-evaluate --fixture-root $fixtures --events events.json --rule-root $sigma --rule-metadata metadata.json --rule process.yml --rule artifact.yml --rule branch.yml
```

The 30-case golden set includes six positive and six negative checks per engine plus six separate Sigma indeterminate checks. See the [actual test report](test-report.md#part-06-validation-report). Confidence and severity describe authored educational annotations. Holdout evaluation is a Part 10 activity. The versioned Findings are available for a separately authorized Part 07 to consume as input evidence.
