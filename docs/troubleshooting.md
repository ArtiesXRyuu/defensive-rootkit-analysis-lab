# Troubleshooting

Treat exit codes and diagnostics as observable outcomes. Use this guide inside the approved educational workspace.

| Symptom | Diagnostic | Safe resolution | Status | Evidence |
| --- | --- | --- | --- | --- |
| Native helper missing or at another path | READER_UNAVAILABLE or NATIVE_PROTOCOL | Check the exact libexec destination for an installed wheel. For source runs build the Release helper in the discovery directory. | Clean installed helper passed | [Details](installation.md) |
| Python runtime or dependency unavailable | DEPENDENCY_UNAVAILABLE | Select CPython 3.12 x64 for the Windows locks. Recreate the venv and install the verified wheels offline. | Primary and independent compatibility runs passed | [Details](toolchain-compatibility.md) |
| Wheel install fails | pip install diagnostic | Use the same venv for build and install. Check the ABI and the lock. Rebuild from the allowlisted source tree when necessary. | Fresh build and wheel install passed | [Details](installation.md) |
| Archive SHA-256 mismatch | pip hash rejection | Stop using that archive. Compare the digest with the verified publisher record and supply the exact expected wheel. | 72 archives verified | [Details](dependencies.md) |
| JSON invalid or duplicated keys | INVALID_JSON or DUPLICATE_KEY | Use UTF-8 JSON and the active contract. Reject ambiguous inputs before passing them to the CLI. | Negative tests passed | [Details](report-schema.md) |
| PE structure unsupported | PE_FORMAT_REJECTED | Verify the selected fixture. Compare the supported header families. Treat text and malformed PE as format errors. | Clean CLI rejected classroom text | [Details](usage.md) |
| Input exceeds limit | FILE_TOO_LARGE or RESOURCE_LIMIT | Choose a permitted smaller fixture or a smaller explicit selection. Preserve the original. | Security limits tested | [Details](evaluation.md) |
| Relative traversal or link rejected | UNSAFE_PATH | Use only relative paths under the dedicated benign root and select the real file directly. | Traversal, junction and hardlink checks passed | [Details](evaluation.md) |
| Rule missing or unsupported | FILE_NOT_FOUND, INVALID_RULE or UNSUPPORTED_RULE | Check the explicit rule path and metadata pair against the documented supported subset. | Real engines passed on approved fixtures | [Details](rule-support.md) |
| Invalid evidence reference | FORENSIC_REFERENCE_INVALID | Compare case identity, scope, referenced typed IDs and parent records. Keep logical and physical evidence IDs distinct. | Case validates after fixing demo IDs | [Details](report-schema.md) |
| Report output rejected | UNSAFE_REPORT_PATH or REPORT_ALREADY_EXISTS | Use the fixed separate report path and a fresh lowercase package ID. Keep prior outputs intact. | Overwrite rejection passed | [Details](usage.md) |
| Report or evidence bytes differ | REPORT_HASH_MISMATCH or EVIDENCE_HASH_MISMATCH | Verify against the original manifest. Preserve the altered copy for comparison. Regenerate separately from verified inputs. | Both controlled failures returned exit 3 | [Details](usage.md) |
| CLI deadline exceeded | COMMAND_TIMEOUT | Reduce the fixture or operation size. Use the documented supervisor path and retain the diagnostic. | Windows applies 30 s deadline | [Details](evaluation.md) |
| Windows creates no symlink | OS error 1314 | Record the local platform blocker. Validate on a pre-authorized test environment with actual link creation. | Local BLOCKED; hosted real link tests PASS | [Details](release-readiness.md) |
| CMake 3.20 fails in Unicode path | CMake/Ninja path or linker diagnostic | Use newer CMake in the current workspace. For minimum-version checks use a verified ASCII mirror. | CMake 3.20.5 ASCII passed | [Details](toolchain-compatibility.md) |
| Local Linux runtime unavailable | WSL unavailable | Use an approved Ubuntu 24.04 environment with GCC or Clang. Keep local results separate from hosted results. | Hosted core PASS; local WSL unavailable | [Details](release-readiness.md) |
| Windows Release Python integration cannot find Debug helper | WinError 2 | Use the updated validation script, which builds both required configurations before Python tests. | Hosted PASS after PR #3 | [Details](release-readiness.md) |
| Cloud mount boundary rejected | UNSAFE_PATH | Use an approved fixture environment compatible with the existing confinement policy; do not weaken it. | Debian Cloud full integration blocked | [Details](release-readiness.md) |
| OS network isolation unavailable | Namespace probe BLOCKED | Keep the mandatory check blocked until an approved environment can provide actual isolation. | Release gate CLOSED | [Details](release-readiness.md) |
| Ghidra or JDK cannot launch | GHIDRA_MISSING or launcher error | Use the verified Ghidra 12.2 and Temurin 25.0.5.1+2 x64. Use a dedicated ASCII staging path for affected launchers. | Headless passed. GUI screenshot blocked. | [Details](reverse-engineering-report.md) |
| Volatility prerequisites absent | OPTIONAL BLOCKED | Keep the exercise on authored observation tables. Advanced execution requires an approved image, matching symbols and isolated environment. | Actual execution NOT RUN | [Details](memory-education.md) |

