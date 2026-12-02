# Defensive Rootkit & Reverse Engineering Lab

An offline educational laboratory that traces benign file and synthetic endpoint observations into verified forensic reports. A C++17 core reads bounded metadata and PE structures. Python validates native output, evaluates synthetic detection rules, and links findings to evidence. The historical academic project provided the motivation. The current code and academic presentation were developed independently inside the defensive workspace.

## Status

**Development and private GitHub delivery: COMPLETE (Parts 01–12, 2026-12-02).** Application version 0.1.0 is merged into `main`; PRs #1–#3 are merged. The delivered source snapshot is `3644a2e1642097ade4506a9c6c87f10ce9254b1d` (370 tracked files).

Hosted Windows MSVC Debug and Release and Ubuntu 24.04 GCC/Clang core tests, installed demos and Clang ASan/UBSan have passed. The latest completed hosted run [46942756267](https://github.com/ArtiesXRyuu/defensive-rootkit-analysis-lab/actions/runs/46942756267) tested `aeafdb5df11727e355381bbff50c752f8f07946e`, whose file tree matched the delivered merge snapshot: 6/7 matrix jobs passed. Ubuntu GCC Release passed application tests and the demo but failed the mandatory OS-level network-isolation probe because an unprivileged network namespace was unavailable. Hosted real link tests and Cloud POSIX process cleanup passed; local Windows symlink creation remained blocked. Full mandatory acceptance (S02/V01/V02/L02) has not been granted. V03 retains its historical synthetic holdout PASS. **Final release gate: CLOSED.** No v1.0.0 release is published. See [current readiness](docs/release-readiness.md) for scope and limitations.

## What the laboratory does

- Reads file and PE metadata with a confined C++17 reader and computes SHA-256 from explicit benign inputs.
- Compares integrity manifests and matches declared SHA-256 indicators with UTC expiry.
- Normalizes authored JSONL and CSV events, reconstructs process instances and compares independent snapshots.
- Evaluates YARA-X file rules and a documented subset of Sigma, then relates observations by scoped correlation rules.
- Generates verified JSON and self-contained HTML reports with evidence, findings, a UTC timeline and educational ATT&CK context.
- Uses self-compiled classroom binaries for Ghidra headless education and authored tables for synthetic memory education.

This laboratory is scoped to offline analysis of permitted files. It does not collect from live endpoints. Actual memory acquisition and production monitoring are outside the design. [Theory](docs/rootkit-theory.md) · [Lab boundaries](docs/laboratory-safety.md) · [Threat model](docs/threat-model.md)

## Installation and quick start

Prepare Windows CPython 3.12 x64, a current CMake with a C++17 MSVC toolchain and local wheel caches containing the exact hash-locked packages. Run the clean demo from the project root.

```powershell
./scripts/demo.ps1 -BasePython (Get-Command python).Source -WheelCache $verifiedCache
```

On Ubuntu 24.04 x86-64, use CPython 3.12, a C++17 GCC/Clang toolchain, CMake and a verified Linux wheel cache:

```bash
bash scripts/demo.sh /path/to/verified-wheel-cache
```

The scripts build the native helper and wheel in fresh directories. It installs offline and runs the console entry point from a separate working directory. For manual CLI calls, select an eligible temp fixture root and use relative input paths. [Installation](docs/installation.md) · [CLI reference](docs/usage.md) · [Demo guide](examples/README.md) · [Troubleshooting](docs/troubleshooting.md)

## Architecture and repository

| Location | Responsibility |
| --- | --- |
| `native/` | Confined file access, C++17 metadata and PE core, native CTest |
| `src/defensive_lab/` | CLI supervision, orchestration, schemas, detection, correlation and reports |
| `schemas/`, `rules/`, `fixtures/` | Local contracts, original education rules and synthetic inputs |
| `education/`, `examples/` | Reverse engineering, memory concepts, classroom demo and academic presentation |
| `tests/`, `scripts/`, `.github/` | Regression, documentation and validation workflows |
| `evidence/` | Sanitized machine and human readings of actual validation |

[Architecture](docs/architecture.md) · [Nine editable flows](docs/diagrams/flows.md) · [Report and data contracts](docs/report-schema.md)

## Evidence

The clean Windows demo verifies the HTML and JSON package, checks canonical repeatability, and rejects a changed report copy. Part 08's Ghidra Debug/Release evidence belongs to its own self-compiled binaries. Part 10 recorded 117 Python tests and 139 subtests, Windows CTest 22 passes and three skips per configuration, Python statement coverage 68.47%, Python branch coverage 58.04%, and Windows native line coverage 87.02%.

The 39-case classroom holdout separates YARA-X file, Sigma event and correlation outputs. Nine expected ambiguous cases were kept outside binary denominators. Each unit had zero false positives and false negatives among eligible observations. The small synthetic holdout measures classroom labels under specified conditions. Real-world detection accuracy and external lab validation were outside the measurements.

[Clean demo summary](evidence/demo/demo-summary.md) · [Demo report](evidence/demo/report.html) · [Verified RE](docs/reverse-engineering-report.md) · [Part 10 evaluation](docs/evaluation.md)

## Documents, licensing and roadmap

[Academic presentation](education/presentation/README.md) · [Interview preparation](docs/interview.md) · [CV wording](docs/cv-project-summary.md) · [Claim and evidence matrix](docs/claim-evidence-matrix.md) · [References and third-party notices](docs/references.md) · [Release readiness](docs/release-readiness.md)

The owner approved MIT on 2026-12-02 for original project material; publication remains a separate decision. Confirm distribution terms and notices in the dependency inventory for any proposed publication. [Part 11 documentation acceptance](evidence/demo/acceptance.md) passed. Part 12 private source delivery is complete; final publication remains a separate decision.


## Private project delivery

Application 0.1.0 remains unreleased. All three delivery and remediation PRs are merged into the private repository's `main` branch. Read [release notes](docs/release-notes.md), [current validation status](docs/release-readiness.md), the [project handover](docs/project-handover.md), and the preserved [historical Part 12 receipt](evidence/release/final-status.md).

## License

[MIT License](LICENSE). Independently authored defensive laboratory code, original rules, synthetic fixtures and documentation only. External tools, historical archives and third-party material are excluded. See [license scope](LICENSE-SCOPE.md). All third-party terms remain applicable.
