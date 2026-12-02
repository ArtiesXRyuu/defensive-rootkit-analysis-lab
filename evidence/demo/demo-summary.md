# Part 11 classroom worksheet case

Case **part11-worksheet** is scoped to `classroom-host / classroom-session`. It contains authored classroom evidence. The clean installed CLI verified **14 declared evidence files** and zero integrity failures. It produced six evidence-linked findings, one educational T1014 reference, 12 UTC timeline observations and 15 untimed observations. This case is separate from the historical Part 09 report.

The baseline and current worksheets differed by content and SHA-256. The current worksheet matched the scoped synthetic IOC and the YARA-X fixture marker. Three authored events describe a process start, worksheet revision and process stop. The restricted Sigma rule selected the revision event. Correlation used the manifest change, authored events and independent snapshot within the declared case. The synthetic PE metadata command ran separately against a generated PE header fixture. The package imports no newly associated Ghidra evidence.

Two full reports agreed on canonical content while recording separate runtime timestamps. The installed `report-verify` returned exit 0. Changing a second package's HTML caused `REPORT_HASH_MISMATCH` with exit 3. Existing destination, path traversal, invalid PE and a bad evidence hash each returned exit 3. The runner verified input hashes before first use and after each invocation, with 28 generated or authored fixture inputs accounted for.

Keep the original report package and its manifest together. Use approved classroom observations to investigate unresolved context. This result cannot establish real endpoint state or historic evidence authenticity. The CLI transcript uses `$FIXTURE`, `$OUTPUT` and `$PACKAGE` for private absolute paths and an ephemeral ID. It excerpts long JSON on stdout and preserves its SHA-256, exit status and diagnostics in the validation record.

[HTML report](report.html) · [JSON report](report.json) · [Timeline](timeline.json) · [Package manifest](report-manifest.json) · [Execution](demo-validation.json) · [Actual Edge screenshot](screenshots/report-overview.png)

