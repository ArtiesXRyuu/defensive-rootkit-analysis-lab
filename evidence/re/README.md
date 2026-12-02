# Part 08 publication-safe evidence

The four evidence files below derive from two actual Ghidra headless runs on each fixed binary. Raw logs, launch paths, executable files, PDBs and project databases remain in the ignored Part 08 output directory.

- [Debug Ghidra listing, decompilation, CFG and strings](worksheet-debug.json)
- [Release Ghidra listing, decompilation, CFG and strings](worksheet-release.json)
- [Independent PE metadata comparison](pe-comparison.json)
- [Rendered Debug conditional and Release loop from actual CFG data](worksheet-cfg.svg)

The [PE fixture manifest](../../tests/fixtures/pe/manifest.json) connects each binary hash and artifact identity to the source hashes, measured tool versions and actual sanitized build commands. The [technical report](../../docs/reverse-engineering-report.md) compares the observed behavior with the pre-build expectations.
