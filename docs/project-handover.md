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
| 12 | Candidate source and delivery verification. Status recorded separately from final release. |

The C++17 native core performs read-only handle-based metadata and PE parsing. Python supervises the helper, validates local JSON Schema 2020-12 contracts, evaluates file and event rules, links case evidence and writes report packages. [Architecture](architecture.md) · [Contracts](report-schema.md) · [Threat model](threat-model.md)

Use [installation](installation.md), the [CLI guide](usage.md) and the [clean demo](../examples/README.md) for reproduction. Classroom Ghidra output uses recorded compiled binary hashes. Actual Volatility and debugging remain optional and unexecuted. [RE evidence](reverse-engineering-report.md) · [Forensic usage](forensics-guide.md)

The [evaluation](evaluation.md) contains test results, historical holdout and timing scope. Platform hashes, dependencies and licensing are present in the [inventory](dependencies.md). CI uses pinned actions and sanitized artifacts. [Workflow](../.github/workflows/ci.yml) · [Release checklist](release-checklist.md) · [Release evidence](../evidence/release/final-status.md)

The [academic presentation](../education/presentation/README.md), [interview questions](interview.md) and [CV descriptions](cv-project-summary.md) cite actual evidence. The intended private repository and application version are documented in release records. The final release gate stays closed until mandatory validations and publication-specific approvals are available.


## Delivery receipt

The private candidate was pushed to `release/v1.0.0` and Draft PR #1 remains open. See the [repository receipt](../evidence/release/repository-state.json), [candidate CI record](../evidence/release/ci-results.json) and [artifact SHA-256 manifest](../evidence/release/artifact-manifest.json). No final release is published.

## GitHub-connected Cloud validation handover

The private `release/v1.0.0` branch and PR #1 carry the 0.1.0 development snapshot. Use the current PR head as the source SHA for new validation. The release evidence inventory, artifact hashes and hosted run history retain their original source SHAs. An earlier passing run does not establish acceptance for a later commit.

1. In GitHub-connected Codex Cloud, confirm the PR head and inspect Actions and branch-required checks. Start or inspect the existing workflow for that exact head and collect Windows and Ubuntu job results separately. Keep the first failed runs and the later GCC, Clang and Windows Debug evidence as historical records.
2. On Ubuntu 24.04, verify the locked offline installation, GCC and Clang, CTest, pytest, ASan/UBSan and the installed demo. Confirm real final-file and linked-directory rejections, report storage link handling and POSIX descendant cleanup. The Linux probe reports network namespace isolation separately. Record BLOCKED if the unprivileged namespace is unavailable.
3. On the Windows runner, confirm the ordinary fixed NTFS fixture root, Debug and Release jobs, clean demo and actual symlink, junction and hardlink rejections where permitted. The workstation symlink attempt returned Win32 1314. Preserve the distinction between runner and workstation results. Verify operating-system egress separately on approved environments.
4. Tie each result to a run ID, head SHA, toolchain, count, and exit code. Use `scripts/validate.sh`, `scripts/validate.ps1`, `scripts/probe_report_links.py` and `scripts/probe_network_isolation.py` through the existing workflow. Avoid rerunning the frozen holdout unless an application behavior change requires a separately designed evaluation.

Review and any manual merge concern the development snapshot. Mandatory branch rules and required checks still apply. S02, V01, V02 and L02 remain open. Final release stays closed and version 0.1.0 remains unchanged.

[CI history](../evidence/release/ci-results.json) · [Readiness](release-readiness.md) · [Source evidence](../evidence/release/final-source-inventory.json)
