# Release readiness

## Current status — 2026-12-02

Development of Parts 01–12 and private GitHub source delivery are **COMPLETE** by the owner's closure decision. The source repository is now public. Application version **0.1.0** remains unreleased. The target v1.0.0 is not a certified release. **Final release gate: CLOSED.** All three PRs were merged; the delivered source snapshot is `3644a2e1642097ade4506a9c6c87f10ce9254b1d` (370 tracked files). The final Cloud branch `aeafdb5df11727e355381bbff50c752f8f07946e` had an identical tracked file tree. This is a delivery record, not a claim that all mandatory checks passed.

Latest completed hosted validation at this review: [46942756267](https://github.com/ArtiesXRyuu/defensive-rootkit-analysis-lab/actions/runs/46942756267), PR #3 head `aeafdb5df11727e355381bbff50c752f8f07946e`. It completed **6/7 jobs**. No separate run for the merge SHA had been observed at the review. Subsequent documentation-only changes do not create new runtime evidence.

| Check | Observed status | Scope / limitation |
| --- | --- | --- |
| Windows MSVC Debug and Release | PASS — hosted | Both jobs passed. Release log: 25/25 CTest, 102 Python tests, 133 subtests. |
| Windows installed demo | PASS — hosted | Windows Release clean installed demo succeeded. |
| Ubuntu 24.04 GCC/Clang Debug and Release | PASS — core steps | All four ordinary Linux core steps passed; GCC Release subsequently failed isolation. Normal Linux core: 101 pytest passes, one skip, 132 passing subtests. |
| Ubuntu Clang ASan/UBSan | PASS — hosted | Sanitized job succeeded. |
| Linux installed demo, locked dependencies and report verification | PASS — hosted scope | GCC Release clean demo passed. Cloud Debian separately verified hash-locked wheel acquisition, offline install, pip check and engine imports. |
| Native and report link objects | PASS — tested hosted scope | Real Windows symlink, junction and hardlink and Linux symlink/hardlink tests passed, including report storage probes. Local Windows 11 symlink creation remained BLOCKED (1314). Full S02 closure is not asserted. |
| POSIX supervision | PASS — recorded Cloud probe | Real process-group cleanup passed; Windows Job Object had earlier local evidence. |
| OS-level network isolation | BLOCKED | Hosted GCC Release could not create an unprivileged network namespace. The mandatory probe correctly returns nonzero; no egress-isolation PASS. |
| Debian 13 Cloud full integration | BLOCKED / failed tests | GCC Debug/Release builds succeeded. Mount confinement produced UNSAFE_PATH in affected cases; CTest 12 PASS, 12 FAIL, 1 skip; Python core 63 PASS, 21 FAIL, 23 ERROR, 1 skip. These are not Ubuntu runner results. |
| Secret scanning and history | PASS — scoped historical evidence | Part 12 full candidate and accessible history scan had zero findings; later Cloud changed-file and two new commit scans had zero findings. No new whole-history scan for the final main snapshot is claimed. |
| Dependency audit and SBOM | PASS — observed Windows scope | Latest Windows Release SBOM/advisory step passed; pip-audit reported no known vulnerabilities. No broader security guarantee. |
| Artifact integrity | Historical verified Windows artifacts | Earlier wheel, sdist and native helper have source-bound hashes. No fresh full release artifact set is claimed for the final merge. |
| CMake minimum / Unicode | Documented limitation | CMake 3.20.5 with Ninja passed in an ASCII mirror; use modern CMake on Unicode paths. |
| Independent tool signatures | Outstanding where applicable | Publisher archive checksums were checked; independent signature verification was not completed. |

## Acceptance matrix

| Criterion | Current decision |
| --- | --- |
| S02 | BLOCKED / conditional — hosted link evidence passed; scope-complete acceptance including local-host limitation not established. |
| V01 | BLOCKED — hosted core and demos passed, but full Cloud integration and final artifact validation remain incomplete. |
| V02 | BLOCKED — mandatory OS-level network isolation unverified. |
| V03 | PASS — preserved Part 10 synthetic holdout; no new evaluation claimed. |
| G01–G03 | Historical PASS within documented Part 11 scope; no new academic evaluation claimed. |
| L01 | Scoped PASS — previous candidate and Cloud changed-content audits; no fresh final full-history audit. |
| L02 | BLOCKED — mandatory isolation and outstanding release evidence. |
| L03 | PASS — private source delivery; not final publication authorization. |

Ghidra headless analysis passed in its original educational scope. GUI screenshot remains BLOCKED; debugger and actual Volatility execution remain OPTIONAL NOT RUN (advanced memory exercise prerequisites BLOCKED). No live endpoint collection or real malware analysis is claimed.

## Historical evidence and remediation

Earlier hosted runs failed because of Bash CRLF and Windows temporary fixture-root problems. The LF policy and fixed NTFS temporary root were corrected. A subsequent Windows Release job failed because the Python test expected a Debug native helper that the job had not built. PR #3 corrected `scripts/validate.ps1` to build and verify both configurations and run CTest for the requested matrix configuration. Both Windows jobs subsequently passed. PR #2 added `workflow_dispatch` and made the isolation probe fail on BLOCKED or FAIL rather than silently pass. The final observed CI result above confirms the mandatory gate still detects the environment limitation.

Cloud Debian 13 used GCC 14.2.0 and isolated hash-verified CMake/CTest 3.31.6 and Ninja 1.11.1.4 wheels. Its 9/9 selected native checks passed, while full integration encountered the container's mount boundary. User namespace creation failed with a read-only `/proc/self/uid_map`. Keep all security boundaries intact.

Preserved records refer to the exact historical source snapshots, not current repository state: [Part 10 acceptance](../evidence/test-reports/validation-matrix.json), [Part 12 receipt](../evidence/release/final-status.md), [original acceptance](../evidence/release/acceptance.json), [source inventory](../evidence/release/final-source-inventory.json), [initial hosted history](../evidence/release/ci-results.json), [Cloud validation](../evidence/release/cloud-validation-2026-12-02.json), [Cloud follow-up](../evidence/release/cloud-remediation-followup-2026-12-02.json). Their recorded statuses, hashes and test counts must not be rewritten to imply new execution.

Development is closed. No additional work is scheduled. Any future formal release would require actual outstanding acceptance evidence and separate publication authorization. See [handover](project-handover.md), [release checklist](release-checklist.md) and [dependency records](dependencies.md).
