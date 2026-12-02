# Installed CLI reference

All commands below were captured from the clean Windows run using CPython 3.12.16. `$FIXTURE` and `$OUTPUT` replace private absolute paths. `$PACKAGE` replaces a generated package ID. Run the [demo](../examples/README.md) to create these relative inputs. Exit 0 marks success. Outputs are bounded to 2 MiB stdout and 64 KiB stderr per invocation. The public deadline is 30 seconds.

Use explicitly named benign inputs under an eligible laboratory temporary root. Ordinary binary inputs are limited to 16 MiB and ordinary JSON records to 1 MiB. Forensics allows a 4 MiB case, 2 MiB derived evidence records, 64 MiB total evidence, 128 declared files and 4,096 graph members. Correlation uses a 300-second default window and a 900-second upper bound. The report destination is separate and fixed by the installed package. Live telemetry, arbitrary files, and memory images are outside the exercise.

## `--version`

Show the installed application version. Inputs are installed cli. Observed on Windows with exit **0**. 0.1.0.

```text
defensive-lab --version
```

## `--help`

List the available commands. Inputs are installed cli. Observed on Windows with exit **0**. Top-level syntax and command names.

```text
defensive-lab --help
```

## `native-metadata`

Read native file metadata. Inputs are named classroom text file. Observed on Windows with exit **0**. Validated UTF-8 metadata and exact size.

```text
defensive-lab native-metadata --fixture-root $FIXTURE --file current/classroom.txt
```

## `native-pe-metadata`

Read PE32+ metadata. Inputs are materialized synthetic header fixture. Observed on Windows with exit **0**. Machine and bounded sections.

```text
defensive-lab native-pe-metadata --fixture-root $FIXTURE --file synthetic64.bin
```

## `hash`

Hash one explicit file. Inputs are current worksheet. Observed on Windows with exit **0**. SHA-256 matched an independent digest.

```text
defensive-lab hash --fixture-root $FIXTURE --file current/classroom.txt
```

## `manifest-create`

Inventory an explicit fixture. Inputs are baseline or revision. Observed on Windows with exit **0**. Artifact ID, file size and SHA-256.

```text
defensive-lab manifest-create --fixture-root $FIXTURE\baseline --file classroom.txt --manifest-id baseline --scope-id part07-classroom --source lab-synthetic --fixture-label baseline
```

## `manifest-diff`

Compare two manifests. Inputs are baseline and revision manifests. Observed on Windows with exit **0**. Changed content for the classroom worksheet.

```text
defensive-lab manifest-diff --record-root $FIXTURE --baseline baseline.json --current current.json
```

## `ioc-validate`

Validate an IOC catalog. Inputs are synthetic catalog. Observed on Windows with exit **0**. Canonical catalog and expiry.

```text
defensive-lab ioc-validate --record-root $FIXTURE --catalog catalog.json
```

## `ioc-match`

Compare active indicators. Inputs are manifest, catalog and utc as-of time. Observed on Windows with exit **0**. Exact SHA-256 match.

```text
defensive-lab ioc-match --record-root $FIXTURE --manifest current.json --catalog catalog.json --as-of 2026-01-02T00:06:00Z
```

## `events-normalize`

Normalize authored events. Inputs are jsonl and explicit manifest. Observed on Windows with exit **0**. Three synthetic events sorted by UTC.

```text
defensive-lab events-normalize --fixture-root $FIXTURE --file events.jsonl --format jsonl --manifest current.json
```

## `process-inventory`

Derive process instances. Inputs are normalized event collection. Observed on Windows with exit **0**. Scoped process instance.

```text
defensive-lab process-inventory --fixture-root $FIXTURE --events events.json
```

## `process-snapshot-compare`

Compare independent observations. Inputs are normalized events and authored snapshot. Observed on Windows with exit **0**. Classroom coverage difference.

```text
defensive-lab process-snapshot-compare --fixture-root $FIXTURE --events events.json --snapshot snapshot.json
```

## `yara-validate`

Compile a YARA-X rule. Inputs are one marked benign file, rule and metadata. Observed on Windows with exit **0**. Eligible rule validated.

```text
defensive-lab yara-validate --fixture-root $FIXTURE\current --file classroom.txt --rule-root $FIXTURE\yara --rule single.yar --rule-metadata metadata.json
```

## `yara-scan`

Scan the selected text file. Inputs are same file and explicit rule. Observed on Windows with exit **0**. Worksheet marker match.

```text
defensive-lab yara-scan --fixture-root $FIXTURE\current --file classroom.txt --rule-root $FIXTURE\yara --rule single.yar --rule-metadata metadata.json
```

## `sigma-validate`

Validate and convert a Sigma rule. Inputs are local rule and metadata. Observed on Windows with exit **0**. Restricted classroom rule accepted.

```text
defensive-lab sigma-validate --rule-root $FIXTURE --rule part07.yml --rule-metadata sigma-metadata.json
```

## `sigma-evaluate`

Evaluate normalized events. Inputs are event collection and local sigma rule. Observed on Windows with exit **0**. Authored file event selected.

```text
defensive-lab sigma-evaluate --fixture-root $FIXTURE --events events.json --rule-root $FIXTURE --rule part07.yml --rule-metadata sigma-metadata.json
```

## `correlate`

Evaluate scoped correlation. Inputs are development case with prior results. Observed on Windows with exit **0**. Explainable findings and typed graph.

```text
defensive-lab correlate --fixture-root $FIXTURE --case case.json
```

## `attack-map`

Attach educational technique context. Inputs are case, correlation, mapping and t1014. Observed on Windows with exit **0**. One educational mapping.

```text
defensive-lab attack-map --fixture-root $FIXTURE --case case.json --result correlation.json --mapping mapping.json --technique T1014
```

## `case-validate`

Validate the forensic case. Inputs are case and declared evidence files. Observed on Windows with exit **0**. Complete case.

```text
defensive-lab case-validate --fixture-root $FIXTURE --case forensic.json
```

## `evidence-verify`

Validate evidence integrity. Inputs are same case and its inputs. Observed on Windows with exit **0**. 14 verified evidence files.

```text
defensive-lab evidence-verify --fixture-root $FIXTURE --case forensic.json
```

## `timeline-build`

Build the UTC timeline. Inputs are verified synthetic case. Observed on Windows with exit **0**. 12 timed and 15 untimed observations.

```text
defensive-lab timeline-build --fixture-root $FIXTURE --case forensic.json
```

## `case-report`

Write JSON, HTML and manifests. Inputs are verified case and a fresh package id. Observed on Windows with exit **0**. Report files in the separate output root.

```text
defensive-lab case-report --fixture-root $FIXTURE --case forensic.json --output-root $OUTPUT --package $PACKAGE
```

## `report-verify`

Verify the report artifacts. Inputs are existing package and output root. Observed on Windows with exit **0**. Verified report digest and canonical model.

```text
defensive-lab report-verify --output-root $OUTPUT --package $PACKAGE
```

## `memory-education`

Compare fictional memory observations. Inputs are authored synthetic tables. Observed on Windows with exit **0**. Observation-only educational comparison.

```text
defensive-lab memory-education --fixture-root $FIXTURE --file memory.json
```

## Controlled failures

| Command scenario | Exit | Observed code |
| --- | ---: | --- |
| `case-report --fixture-root $FIXTURE --case forensic.json --output-root $OUTPUT --package $PACKAGE` | 3 | `REPORT_ALREADY_EXISTS` |
| `hash --fixture-root $FIXTURE --file ../outside.txt` | 3 | `UNSAFE_PATH` |
| `native-pe-metadata --fixture-root $FIXTURE --file current/classroom.txt` | 3 | `PE_FORMAT_REJECTED` |
| `report-verify --output-root $OUTPUT --package $PACKAGE-repeat` | 3 | `REPORT_HASH_MISMATCH` |
| `evidence-verify --fixture-root $FIXTURE --case integrity-negative.json` | 3 | `EVIDENCE_HASH_MISMATCH` |

[Actual transcript](../evidence/demo/cli-transcript.txt) · [Machine results](../evidence/demo/demo-validation.json)
