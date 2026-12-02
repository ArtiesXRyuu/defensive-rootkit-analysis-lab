# Academic slides

## 1. Defensive Rootkit & Reverse Engineering Lab

Evidence-based security analysis with C++17 and Python

- An offline academic laboratory

## 2. Why evidence needs a chain

A worksheet revision becomes a verifiable classroom case

- Preserve original bytes and identifiers
- Validate native and derived records
- Link observations to findings and a report

## 3. Rootkit and virus describe different properties

Concealment and replication require different evidence

- Rootkit | Concealment can undermine visibility
- Virus | Self-replication infects a host object
- A normal parse or absent alert leaves host state unresolved

## 4. Trust depends on where you observe

Theoretical layers change which observations need corroboration

- User mode | Application-level views
- Kernel mode | Views that rely on privileged OS components
- Bootkit | Trust before operating system startup

## 5. The lab restricts inputs and execution

Unprivileged runs process explicitly selected classroom fixtures

- Read-only fixture handles
- Separate report output with escaped HTML
- 30 s CLI deadline and bounded streams

## 6. A native reader feeds Python analysis

The executable boundary validates both bytes and contracts

- Benign fixture
- C++17 reader
- Python CLI
- Evidence model

Exhibit: flow.

## 7. PE structure and file identity

Structure comes from the parser and byte identity comes from the digest

- Check DOS and PE header ranges
- Validate bounded sections and offsets
- Compare an explicit baseline and current manifest

## 8. File patterns and event rules use separate inputs

The lab uses real engines with classroom rules

- YARA-X evaluates one explicitly named benign file
- pySigma validates rules for the restricted local evaluator
- Process inventory compares separately authored snapshots

## 9. Correlation adds scope to an observation

A matching rule can link multiple evidence types

- Host and session limit the case scope
- Time windows and process instance IDs constrain joins
- T1014 gives educational context to a linked finding

## 10. Ghidra shows two builds of the same worksheet

Four selected functions, Ghidra 12.2 and Temurin 25.0.5.1+2



Exhibit: re.

## 11. A UTC timeline preserves untimed evidence

Case identity, acquisition context and observed time remain distinct

- 14 verified evidence files
- 12 UTC observations and 15 untimed observations
- 6 linked findings and 1 T1014 educational mapping

## 12. One model produces JSON and HTML

A repeat run preserves the canonical case model

- Case, evidence and finding IDs match
- Severity and confidence appear in the HTML table
- Changing a report copy fails verification

Exhibit: report.

## 13. Validation records define what passed

Part 10 Windows evidence and Part 11 clean demo evidence

- 117 Python tests and 139 subtests
- 22 CTest passes per Windows configuration, with three skips
- 31 CLI calls in the clean Windows demo

## 14. Holdout outcomes match classroom labels

39 observations across three units, including nine expected ambiguous outcomes



Exhibit: holdout.

## 15. Coverage applies to the measured process

Windows coverage by metric



Exhibit: coverage.

## 16. Startup is included in every benchmark

Median wall time across three runs per operation



Exhibit: performance.

## 17. The release gate remains closed

Windows evidence and outstanding checks are tracked separately

- V01 | Linux runtime and UBSan remain open
- V02 and S02 | Actual Windows symlink and OS isolation remain open
- V03 | Frozen holdout PASS

## 18. The result is a reproducible classroom case

Read the source evidence alongside the claims

- Microsoft PE/COFF and JSON Schema Draft 2020-12
- MITRE ATT&CK T1014 and NIST SP 800-61r3 / 800-86
- Part 08 RE, Part 10 validation and Part 11 demo records
