# Part 07 correlation and measurement

Part 07 evaluates offline synthetic evidence already produced by Parts 04–06. It maintains a case-scoped evidence index, validates inputs and joins candidate records using artifact, host, session and process-instance keys. Read one explicit case document through the Part 04 native reader. The case bundles source documents inline so the engine follows no case-controlled paths. The operator establishes synthetic provenance and the case boundary. File signatures and reconstructed derived outputs can corroborate that record linkage.

## Evidence contract

Case Input 0.1.0 requires a case identity, synthetic provenance, host/session scope and all six source keys. A source value of null means unavailable. An available collection can be empty. Evidence IDs use type prefixes and are local to one case. The registry accepts only already registered parent references, giving derived entries an acyclic path to original evidence.

| Source | Verification and trace |
|---|---|
| Events | Revalidate the Part 05 collection after sorting. Check case scopes, unique IDs, manifest references and resolution flags. Absent artifact evidence yields uncertainty where the rule needs it. |
| Manifests and diff | Recompute the Part 04 diff from both manifests. Maintain one artifact identity and separate version nodes per manifest. Preserve the original SHA-256, path and ID relationships. The author records observation times and scope separately. |
| Process inventory and snapshot | Recompute inventory from the canonical events and snapshot comparison from the original independent observation. Check references and scope. Use the existing event-sourced process lifecycle and PID reuse semantics. |
| IOC | Recompute the Part 04 match against the current manifest and synthetic catalog. Registry edges preserve the catalog and indicator. Use an indicator for a positive association only when it is also active at the manifest observation time. |
| YARA-X and Sigma | Validate Part 06 rows and identities, one finding per positive evaluation, and lookup the original evidence. YARA-X needs exact path and current content SHA-256. A scoped explicit alias bridges different artifact identity policies. Sigma evidence needs the exact event identity, host, session and UTC timestamp. Rule-source hashes are linked. |

An imported Part 06 result is a structural and relational claim about prior engine execution. The correlation command validates its references and reconstructs its finding identity. The integration test establishes actual engine execution using a new benign file and synthetic events. An arbitrary claimed Part 07 finding cannot be added as input evidence.

## Rules and temporal behavior

All four rule versions are 1.0.0. Default window is 300 seconds and the shared upper bound is 900 seconds. Window distances are inclusive. A file change must fall strictly between baseline and current observations for a deviation match. A process-related rule needs a uniquely established, closed lifetime. A file event tied to a process must fall strictly within that lifetime. Equal event and snapshot times are ambiguous for the combined rule. An unordered content observation can coincide with a file event because the rule asserts no temporal order. A hash supplies no timestamp by itself.

| Rule | Required evidence and interpretation | Severity / confidence |
|---|---|---|
| manifest-event | A verified added, modified or removed artifact and an appropriately typed file event in the same manifest observation scope and within the window before the current observation. The baseline and current observations bound the change. | info / 35 |
| snapshot-event | An independent snapshot omits an event-supported process in the exact host/session scope. The process start lies within the window and the event stream establishes a unique lifecycle. | info / 35 |
| artifact-event | An active synthetic IOC or a positive YARA-X observation and a related scoped file event from the same manifest artifact within the window of the manifest observation. A Sigma match on that exact event can provide context. | info / 35 |
| combined-observation | The manifest deviation and snapshot discrepancy apply to related events in the same host/session and verified process instance. Both observations and related events must fit the window. An eligible positive finding carries the T1014 reference marker. | low / 50 |

Confidence values are fixed educational annotations. Multiple derivatives of one event do not raise confidence. The combined rule uses independent observations and retains limitations around causation. Missing required evidence is indeterminate where it can affect the outcome. A conclusive negative prerequisite prevents the combined rule from matching. Invalid derived outputs, dangling asserted links and identity collisions are controlled validation errors.

Each invocation replays a complete batch using canonical UTC timestamps. Late data is incorporated by resubmitting the case with updated upstream results. A permutation of a batch with the same evidence returns byte-identical JSON. A new observation can change findings, status or identity by changing the evidence. Findings are deduplicated by case, rule/version, scope, process instance where applicable, interval and sorted typed evidence IDs. Findings and evaluation states are separate outputs.

## ATT&CK and contracts

The reviewed local metadata records MITRE ATT&CK Enterprise catalog v20.1, Rootkit technique T1014, technique object version 2.0 and the verification date 2026-12-01. The catalog version and object version come from separate official metadata. [Technique](https://attack.mitre.org/techniques/T1014/) · [Catalog version history](https://attack.mitre.org/resources/versions/) · [Enterprise v20 matrix](https://attack.mitre.org/versions/v20/)

Only a verified combined-observation finding receives the educational mapping. The mapping repeats its exact finding and evidence references. The mapping is a taxonomy exercise and the observations do not establish rootkit presence. The mapping command reruns the local correlation and compares the supplied result before emitting metadata. Its inputs are a reviewed local mapping record, the case and the prior result. No online lookup is part of evaluation.

The [Finding 0.3.0 schema](../schemas/finding.schema.json) defines the scoped correlation finding. The existing Part 06 Finding 0.2.0 resource remains in Detection Result 0.1.0. The Part 01 Finding draft is archived beside the new schema. See [case input](../schemas/correlation-case.schema.json), [correlation result](../schemas/correlation-result.schema.json) and [mapping result](../schemas/attack-mapping.schema.json). Part 09 can consume versioned findings and the evidence graph for a larger report and timeline.

## Synthetic case split and metrics

The [fixed split manifest](../fixtures/cases/split.json) contains 30 labeled correlation cases, 21 development and nine reserved. The measurement unit is a case. Four rule expectations are recorded per case for debugging. The case label is ambiguous if a designated rule outcome is indeterminate, suspicious-educational if there is an expected finding and no designated ambiguity, and normal otherwise. Malformed documents and security exercises are separate. Tests check partition disjointness by fixed scenario family, case provenance, evidence IDs and content hashes. The split carries no random seed. The reserved cases were structurally validated without running correlation or scoring them. Part 10 owns independent holdout execution. The prior Part 05 and Part 06 data inventories retain their earlier measurement units.

A hypothetical false positive occurs when a loose rule flags an ordinary file edit without verified manifest evidence. A hypothetical false negative occurs when a valid positive classroom case with complete evidence yields no expected finding. A case that lacks mandatory information yields indeterminate where specified. Unexpected indeterminate and execution errors are counted separately and fail golden assertions. Compute precision as TP / (TP + FP), recall as TP / (TP + FN) and F1 as their harmonic mean. A zero denominator gives N/A. Keep the Part 06 detection metrics separate. See [actual test results](test-report.md#part-07-validation-report).

## CLI and resource limits

From the project directory use the existing Debug or Release build with the Part 04 Release reader available and the current Part 06 Python environment. The example stages only the two authored fixture documents and writes generated output separately through redirection.

```powershell
$env:PYTHONPATH = 'src'
$py = 'build/part06/venv/Scripts/python.exe'
$root = Join-Path ([System.IO.Path]::GetTempPath()) ('defensive-lab-part04-part07-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
Copy-Item 'fixtures/cases/development/combined-classroom.json','fixtures/cases/attack-t1014.json' -Destination $root
& $py -B -m defensive_lab correlate --fixture-root $root --case combined-classroom.json --window-seconds 300 > (Join-Path $root 'result.json')
& $py -B -m defensive_lab attack-map --fixture-root $root --case combined-classroom.json --result result.json --mapping attack-t1014.json --technique T1014
```

Use repeated `--correlation-rule` options to select known rules. The default selects all four. The native read timeout is eight seconds per read. The case has a 4 MiB limit. Embedded event and detection records preserve their 2 MiB and 2,000-row limits. Correlation permits 4,096 evidence records, 16,384 parent edges, up to 32 detection results and 1,000 new findings, with a 2 MiB result budget. The mapping metadata file has a 16 KiB cap. The evaluator checks a 10-second cooperative deadline during validation and evaluation. Bounded library calls finish before the next deadline check. The Part 10 command-wide deadline remains open.

Success writes a single UTF-8 JSON document. Exit 2 indicates usage, 3 validation/access rejection, 4 I/O or evaluation timeout and 5 an internal failure. Errors go to stderr with fixed diagnostic identifiers. Case evaluation uses only bundled synthetic evidence. OS-level isolation for native extensions has its own open verification item.
