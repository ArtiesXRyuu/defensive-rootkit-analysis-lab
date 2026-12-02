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
