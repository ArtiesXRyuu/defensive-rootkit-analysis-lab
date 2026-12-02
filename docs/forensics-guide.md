# Part 09 synthetic forensic cases

This offline workflow registers authored classroom evidence, verifies exact file contents, reconciles imported results and emits a versioned report package. Use the prior Part 04 native reader and a local dedicated fixture root. The staging helper prepares examples from the approved teaching files and previously observed Part 07 and 08 results.

## Case and evidence contracts

The input case schema is Forensic Case 0.1.0. It records one stable case ID, a synthetic analyst, title and description, provenance, UTC case time, allowed host/session pairs, declared source files and optional synthetic history. Forensic Case Manifest and Evidence Record 0.2.0 record their respective verification states. Correlation Case 0.1.0 remains a separate earlier-stage source. Archived Part 01 Evidence Record and Report 0.1.0 drafts remain available.

Typed evidence IDs are case-scoped. Raw evidence uses its artifact ID. Imported records have typed source IDs and explicit parent evidence references. The registry reuses original Part 07 event, finding, artifact and observation IDs. A metadata file digest identifies the metadata document. An observed binary digest identifies the binary. The RE adapter checks both the Ghidra record's artifact identity and its binary digest against the verified binary. The case manifest represents original artifacts through the `artifact` evidence kind.

Every available file is read through the native bridge using its explicit relative path. Size and SHA-256 of those exact bytes are verified before parsing. A second bounded read checks each input after analysis. The declared case file also receives a before/after digest check. Missing required files, duplicates, conflicting identities, cycles and incorrect hashes cause controlled failure. An unavailable or unverified source has no file path. An available empty source remains available.

Part 02 and 03 metadata is validated by schema and linked to the named source and size. The complete fixture generates both with the existing native CLI. The Part 04 manifests and linked artifact bytes are checked. Part 05 normalized events, inventory and the independent snapshot result remain traceable. Detection Findings 0.2.0 and correlation Findings 0.3.0 preserve their source schemas and keep resolved typed references separately. The Part 07 adapter recomputes local correlation and validates the supplied ATT&CK mapping using existing verified inputs. Part 08 Ghidra data is imported from the sanitized prior analysis. This case pipeline does not re-run YARA-X, pySigma detection or Ghidra.

## Time, history and interpretation

The UTC timeline separates event time, observation time and classroom acquisition-context time. Missing timestamps go into the untimed inventory. Equal timestamps use stable sort keys. Their order does not prove causality. Duplicate timeline identities are rejected. An IOC as-of time describes the comparison time. A file digest has no implied observation time.

Actual operation timestamps and processing timeline entries appear in the report's execution envelope. Historical educational records are explicitly labeled and checked for a contiguous sequence, actor, order and resolvable targets. Report generation is recorded in the completion manifest. Verification returns a new receipt on stdout and leaves verified files untouched. This history provides educational traceability. Source and output checks do not establish historical authenticity or legal chain of custody.

The report separates observations, evidence-linked inferences, limitations and recommendations. Titles, case IDs and the findings and evidence displayed in HTML come from the same JSON model. Metrics describe this case, including unavailable sources, ambiguous observations and indeterminate evaluations. ATT&CK mappings are educational references. The report does not assert actual compromise. NIST SP 800-61 Rev. 3 provides risk-management and response context. NIST SP 800-86 informs the separation of collection, examination, analysis and reporting. [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) · [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final)

## Report commands

Run from the project with the existing native Release helper and isolated Part 06 Python. The example needs the prior Part 07 actual integration records and the Part 08 Release sample matching the published manifest. No reserved evaluation cases are involved.

```powershell
$py = 'build/part06/venv/Scripts/python.exe'
$env:PYTHONPATH = 'src'
$root = Join-Path ([System.IO.Path]::GetTempPath()) ('defensive-lab-part04-forensic-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
& $py -B education/forensics/stage_case.py $root complete
New-Item -ItemType Directory -Force 'build/part09/cases' | Out-Null
$output = (Resolve-Path 'build/part09/cases').Path
& $py -B -m defensive_lab case-validate --fixture-root $root --case case.json
& $py -B -m defensive_lab evidence-verify --fixture-root $root --case case.json
& $py -B -m defensive_lab timeline-build --fixture-root $root --case case.json
& $py -B -m defensive_lab case-report --fixture-root $root --case case.json --output-root $output --package worksheet-review
& $py -B -m defensive_lab report-verify --output-root $output --package worksheet-review
```

The output root must be the explicit absolute project `build/part09/cases` directory and separate from the approved input root. Use a fresh simple slug. Files are opened exclusively. The output code uses pinned directories, reparse rejection on Windows and directory-relative no-follow opens on POSIX. Verification opens regular single-link outputs. The completion manifest is written last, after all four payloads are flushed, reread and matched. A failed publication can leave incomplete files in the reserved package directory. These cannot pass verification. Keep the output directory under local operator control. Linux runtime and special link-object coverage remain in Part 10.

The package contains `case-manifest.json`, `timeline.json`, `report.json`, `report.html` and `report-manifest.json`. The verifier checks all four payload hashes, their case identity, JSON schemas and links, and reproduces their encoded output from the report model. The completion manifest does not hash itself. A stable canonical report payload excludes the real execution envelope. HTML uses escaped text, local CSS, no active content or external resources, a restrictive content policy, scoped table headings, wrap for digests and print styles.

## Bounds and diagnostics

The native reader retains its 16 MiB per-file limit, 64 KiB chunks, eight-second per-read deadline and path policy. Part 09 limits are 4 MiB per case, 2 MiB per imported source document, 128 declared files, 64 MiB per input pass, 4,096 registry entries, 4,096 timeline records, 1,000 findings, and 4 MiB per report output. The existing standalone CLI JSON limit also applies to stdout documents. A cooperative 15-second deadline is checked between the local processing steps. A native helper call or bounded library call can finish before the next check. A command-wide interruptible deadline remains deferred. Exit 0 indicates success, 2 usage, 3 validation/access rejection, 4 I/O/execution failure and 5 unexpected internal failure.

See the [synthetic memory exercise](memory-education.md) and [test results](test-report.md#part-09-validation-report).

## Part 11 report presentation

New HTML exposes finding confidence alongside severity and finding ID. The verifier accepts the exact prior HTML rendering for historical packages after manifest hashes, schema checks and canonical report model checks. The archived Part 09 package successfully verified with the updated installed CLI. The new [clean demo](../evidence/demo/demo-summary.md) separately verifies canonical repeatability, report escaping and controlled tamper failure.
