# Changelog

## Unreleased

The application version is 0.1.0. The intended final milestone is v1.0.0.

### Added

- Independent source protection and a bounded C++17 read-only analysis core.
- PE32 and PE32+ metadata, SHA-256 manifests, synthetic IOC matching and authored endpoint telemetry.
- Offline YARA-X and restricted Sigma evaluation, scoped correlation and educational ATT&CK T1014 references.
- Benign Ghidra Debug and Release analysis and synthetic memory education.
- Evidence-linked JSON and HTML reports, UTC timelines, integrity manifests and report verification.
- Clean Windows demo, CI configuration, academic presentation and interview and CV material.

### Changed and fixed

- The Python CLI supervises the native boundary and validates UTF-8 JSON and local data contracts.
- Strict JSON rejects excessive nesting. The report displays finding confidence and retains exact verification for the historical HTML format.
- The release tree preserves exact evidence bytes independently of platform Git line-ending settings.

### Validation and limitations

Part 10 recorded the independent 39-observation synthetic holdout. Part 11 verified 117 Python tests, 139 subtests and the documented Windows demo. The final release gate remains closed while platform and security acceptance is incomplete. See [release notes](docs/release-notes.md).

