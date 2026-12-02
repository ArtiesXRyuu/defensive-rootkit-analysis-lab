# Release readiness

Release gate **CLOSED**. Part 02 remains implemented with conditional progression. V01 and V02 are BLOCKED and V03 is PASS. Part 11 documentation outcomes are evaluated separately.

| Check | Current result | Required environment and next action | Evidence and release impact |
| --- | --- | --- | --- |
| Ubuntu runtime, GCC and Clang | BLOCKED | Isolated Ubuntu 24.04 x64. Run both compilers through validate.sh. | Part 10 matrix. Blocks V01. |
| Linux CTest and dependency install | NOT RUN | Install hash-locked wheels from a verified cache and execute actual Linux CTest. | Linux locks are prepared. Blocks V01. |
| Linux YARA-X, Sigma and installed CLI | NOT RUN | Run the core suites and demo on that host. | Windows evidence exists. Blocks cross-platform claims. |
| Linux ASan and UBSan | BLOCKED | Run the Clang sanitized matrix job on the Linux host. | Windows ASan passed. Blocks V01. |
| POSIX supervision | NOT VERIFIED | Exercise process groups, deadlines and child cleanup on Linux. | Windows Job Object passed. Blocks platform security validation. |
| Windows symlink and S02 | BLOCKED | Use a test host already authorized for actual symlink creation. Run native CTest and probe_report_links.py. | Error 1314. Junction and hardlink passed. Blocks V02. |
| OS-level network isolation | NOT VERIFIED | Run documented negative and normal workflows within an approved OS-level egress restriction. | Offline file-based runs passed. Blocks V02. |
| Comprehensive secret scanner and Git history audit | NOT RUN | Use a trusted scanner and authorized repository history review in Part 12. | Targeted local text audit passed. Publication gate stays closed. |
| Hosted GitHub Actions | NOT RUN | Obtain authorization for remote execution and inspect matrix evidence. | Workflow and local core checks passed. Hosted status remains unverified. |
| CMake 3.20 Unicode path | Limitation | Use modern CMake or a separately scoped ASCII path with Ninja. | CMake 3.20.5 ASCII test passed. State limitation in installation docs. |
| Dependency and tool signatures | Outstanding where applicable | Verify available signatures using trusted publisher keys before publication. | Archive digests were verified. Record individual signature results. |

Optional checks are tracked separately. Ghidra headless analysis passed. Ghidra GUI screenshot remains BLOCKED. Debugger is OPTIONAL NOT RUN. Advanced Volatility is OPTIONAL BLOCKED and actual execution is NOT RUN. No approved memory image or live acquisition belongs to this exercise.

[Part 10 acceptance](../evidence/test-reports/validation-matrix.json) · [Local workflow](../.github/workflows/ci.yml) · [Dependency records](dependencies.md)


## Part 12 decision for the current candidate

The source and private delivery audits passed. Mandatory validation remains blocked. Earlier hosted Ubuntu runs passed GCC and Clang, CTest, ASan/UBSan, pytest, the installed demo and report verification. Windows Debug passed in the same historical run. Windows Release rejected its configured fixture root. The current candidate uses a fixed NTFS fixture directory and includes additional link and isolation checks. Their hosted results remain unverified for the exact current SHA.

The local Windows candidate smoke test passed. Local Windows symlink creation is blocked by error 1314. OS-level egress isolation, full current platform evidence and independent signatures where applicable remain open. The local Part 12 Gitleaks checks passed. No final tag or release was created. [Final evidence](../evidence/release/final-status.md)

## Cloud remediation follow-up — 2026-12-02

PR #2 targets main at `72ccdf297da9b9e9857171a9dd8595e9dc95239a`. Its run `46937814005` used PR head `4125353fde360ad0991c953472debfa8ce9d49de`; Windows Debug passed, while Windows Release and Ubuntu GCC Release failed. The Windows Release failure is the missing Debug native helper: CTest passed 25/25, but `test_native_and_python_sizes_match` failed its Debug subtest because that job built only Release. `scripts/validate.ps1` now builds and checks both configuration binaries before running CTest in the requested configuration. A Windows rerun is still required.

The Cloud container is Debian 13, not Ubuntu. GCC 14.2.0 Debug and Release builds succeeded after CMake/CTest 3.31.6 and Ninja 1.11.1.4 were installed in the ignored project virtual environment from SHA-256-verified PyPI wheels. Cloud CTest's native CLI/unit subset passed 9/9. The broader suite is blocked by the container's `/workspace` mount boundary: the native reader's `RESOLVE_NO_XDEV` policy correctly rejects fixture paths crossing that boundary, producing 12 failures and 12 passes with one platform skip out of 25. Do not weaken that confinement for the Cloud container. Cloud Python core remains 63 passed, 21 failed, 23 errors and 1 skipped; native-backed operations encounter the same boundary.

POSIX report symlink/hardlink checks and process-group cleanup passed in the earlier recorded Cloud run. Network namespace isolation remains BLOCKED: `unshare --user --map-root-user --net` cannot access `/proc/self/uid_map` because it is read-only. The mandatory probe now fails CI when isolation is BLOCKED or FAIL. The PR run consequently failed Ubuntu GCC Release at this control; no egress-isolation PASS is claimed. Current detailed records: [Cloud validation](../evidence/release/cloud-validation-2026-12-02.json) and [remediation follow-up](../evidence/release/cloud-remediation-followup-2026-12-02.json). Release gate remains CLOSED.

PR #2 was merged by the repository owner at its earlier head (`4125353fde360ad0991c953472debfa8ce9d49de`) before the Windows helper correction was pushed. The remaining fix is in PR #3 at `a26657c3325009974345fe981fd163224a617e21`. Hosted run [46941195230](https://github.com/ArtiesXRyuu/defensive-rootkit-analysis-lab/actions/runs/46941195230) completed 6/7 jobs: both Windows jobs, Ubuntu GCC Debug, Ubuntu Clang Debug/Release, and Clang Sanitized passed. Windows Release local tests and the real report-link probe passed. Ubuntu GCC Release passed local tests and clean demo, then failed the mandatory OS-level network-isolation probe because the namespace is BLOCKED. Do not count that as an application regression or release PASS. PR #3 remains open, and release gate remains CLOSED.
