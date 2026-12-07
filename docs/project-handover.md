# Project handover

The Defensive Rootkit & Reverse Engineering Lab is an independently implemented educational project. The original academic materials provided motivation. The current lab uses approved benign files and authored records, confined analysis, and separate verified report output. [Source protection](source-provenance.md)

| Part | Delivery |
| --- | --- |
| 01 | Independent workspace, source-protection and project foundation |
| 02 | Read-only native C++17 file analysis, implemented with conditional progression and S02 blocked pending scope-complete link tests |
| 03 | Bounded PE32 and PE32+ metadata with independent Windows comparison |
| 04 | SHA-256, manifest differences and exact synthetic IOC catalog matching |
| 05 | Authored endpoint events and independent process-view comparison |
| 06 | YARA-X and restricted Sigma integration |
| 07 | Scoped correlation and educational ATT&CK mapping |
| 08 | Benign Debug and Release Ghidra education |
| 09 | Evidence registry, forensic timeline, deterministic report and synthetic memory observation |
| 10 | Integration, tests, holdout, validation tooling and CI configuration. V01/V02 blocked. V03 passed. |
| 11 | Clean Windows demo, report consistency and independent presentation. G01 Windows, G02 and G03 passed. |
| 12 | Private source delivery and Cloud remediation completed; PRs #1–#3 merged. Final release acceptance remains separate and blocked. |

The C++17 native core performs read-only handle-based metadata and PE parsing. Python supervises the helper, validates local JSON Schema 2020-12 contracts, evaluates file and event rules, links case evidence and writes report packages. [Architecture](architecture.md) · [Contracts](report-schema.md) · [Threat model](threat-model.md)

Use [installation](installation.md), the [CLI guide](usage.md) and the [clean demo](../examples/README.md) for reproduction. Classroom Ghidra output uses recorded compiled binary hashes. Actual Volatility and debugging remain optional and unexecuted. [RE evidence](reverse-engineering-report.md) · [Forensic usage](forensics-guide.md)

The [evaluation](evaluation.md) contains test results, historical holdout and timing scope. Platform hashes, dependencies and licensing are present in the [inventory](dependencies.md). CI uses pinned actions and sanitized artifacts. [Workflow](../.github/workflows/ci.yml) · [Release checklist](release-checklist.md) · [Historical release evidence](../evidence/release/final-status.md)

The [academic presentation](../education/presentation/README.md), [interview questions](interview.md) and [CV descriptions](cv-project-summary.md) cite actual evidence. The historical private delivery and application version are documented in release records; the source repository is now public. The final release gate stays closed until mandatory validations and publication-specific approvals are available.


## Final delivery receipt — 2026-12-02

The owner closed development and source delivery after completing all twelve Parts. At that delivery the repository was PRIVATE, application version 0.1.0. The following merge commits are verified in `main`:

| PR | Merge commit | Scope |
| --- | --- | --- |
| [#1](https://github.com/ArtiesXRyuu/defensive-rootkit-analysis-lab/pull/1) | `72ccdf297da9b9e9857171a9dd8595e9dc95239a` | 368-file private project delivery |
| [#2](https://github.com/ArtiesXRyuu/defensive-rootkit-analysis-lab/pull/2) | `1275c9e3a131645a6d458d9ba9d621ffabe971ad` | Manual CI trigger and mandatory network-isolation gate |
| [#3](https://github.com/ArtiesXRyuu/defensive-rootkit-analysis-lab/pull/3) | `3644a2e1642097ade4506a9c6c87f10ce9254b1d` | Windows build fix and final Cloud records |

The delivered main snapshot contains 370 tracked files, all identical in path, Git blob identity and mode to the final Cloud branch `aeafdb5df11727e355381bbff50c752f8f07946e`. The earlier release branch remains a historical snapshot. Relative to the 368-file delivery, no file was removed; four files were updated and two Cloud evidence files were added.

## Validation handover

Hosted run [46942756267](https://github.com/ArtiesXRyuu/defensive-rootkit-analysis-lab/actions/runs/46942756267) tested the final Cloud tree, not a separate run of the merge commit. Both Windows jobs passed. Windows Release recorded 25/25 native CTest, 102 Python tests and 133 subtests; installed demo, real report symlink/junction/hardlink probes, SBOM and advisory audit succeeded. All five Ubuntu core build/test configurations passed their local test step; GCC Release passed the installed demo and real report links but its mandatory network-isolation probe returned BLOCKED and failed the job. Linux normal core suites reported 101 passes, one skip and 132 passing subtests. Cloud Debian 13 verified dependency installation, selected native checks and POSIX process cleanup, but full tests hit mount confinement and user namespace restrictions. These environments are distinct.

Do not weaken confinement or mark a blocked security control PASS. The remaining validation and publication limitations are listed in [current release readiness](release-readiness.md). If validation is ever resumed, use an approved environment with real OS-level isolation and preserve the original holdout and historical records. No additional development task is pending under the owner's closure decision.

The [Part 12 receipt](../evidence/release/final-status.md), [repository receipt](../evidence/release/repository-state.json), [source inventory](../evidence/release/final-source-inventory.json), [CI history](../evidence/release/ci-results.json) and [artifact manifest](../evidence/release/artifact-manifest.json) are historical, source-bound evidence. Their older counts, PR states and SHAs are intentional. The [Cloud validation](../evidence/release/cloud-validation-2026-12-02.json) and [remediation follow-up](../evidence/release/cloud-remediation-followup-2026-12-02.json) record the later work. This handover and release readiness supersede their earlier status statements without altering original evidence.

**Development and private delivery COMPLETE; mandatory acceptance BLOCKED; final release CLOSED.** The later public visibility does not establish final release acceptance or expand the license.
