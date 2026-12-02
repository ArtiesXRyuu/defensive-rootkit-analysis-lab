# Part 10 evaluation

This is the historical Part 10 evaluation. Its measurements, acceptance matrix and statements about unavailable environments describe that stage, not the completed private source delivery. Later hosted Windows and Ubuntu core validation and demos passed, while mandatory OS-level isolation remains blocked. See [current release readiness](release-readiness.md). The [original acceptance matrix](../evidence/test-reports/validation-matrix.json) remains unchanged.

## Local test environment

| Environment | Result |
| --- | --- |
| Windows 11 x64 build 26300, MSVC 19.52.37029.0, SDK 10.0.26100, CMake 4.3.1-msvc1 | Clean Debug and Release builds. Each CTest configuration passed 22 tests with three restricted-host link skips. |
| Windows, CMake 3.20.5 and Ninja | Release build and 24 CTest passes in an ASCII temporary mirror of selected defensive sources. One symlink test was blocked. The original Unicode workspace required the newer CMake. |
| Windows, MSVC AddressSanitizer and static analysis | Release ASan CTest passed 22 tests with three restricted-host link skips. A separate `/analyze /EHsc` build passed. |
| Ubuntu 24.04 with GCC and Clang | BLOCKED locally. No Linux runtime was available. Linux builds, UBSan and Linux coverage remain unverified. |
| CPython 3.12.16 and pytest 9.2.0 | 117 distinct tests and 139 passing subtests. All 110 earlier tests were preserved and seven security tests were added. |

The public Python CLI supervises the complete invocation under a monotonic 30-second deadline. It enforces 2 MiB stdout and 64 KiB stderr limits and terminates the supervised workers through a Windows Job Object or POSIX process group. Native metadata operations launch the fixed helper without a shell, validate bounded UTF-8 JSON against local schemas and translate native errors. Security coverage includes traversal, input and output limits, malformed and deeply nested JSON, malformed synthetic PE, report boundaries and HTML escaping. The native and report-store tests exercised real NTFS junctions and hardlinks. Windows error 1314 blocked real symlinks on this host. Offline operation used local fixtures and wheel caches. Independent OS-level outbound isolation is unverified.

## Holdout

The [versioned protocol](../fixtures/holdout/protocol.json) freezes the expected labels and SHA-256 fingerprints for the fixtures, detection rules, application code and reserved Part 07 split before evaluation. The Part 07 evaluation runs all nine reserved cases once. The dataset contains newly written benign classroom files and events, including negative controls and intentionally ambiguous cases. No rule was adjusted using the holdout outcomes.

| Unit | Cases | TP | FP | TN | FN | Expected ambiguous | Precision / recall / F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| YARA-X file | 12 | 6 | 0 | 6 | 0 | 0 | 1.00 / 1.00 / 1.00 |
| Sigma event | 18 | 6 | 0 | 6 | 0 | 6 | 1.00 / 1.00 / 1.00 |
| Correlation case | 9 | 3 | 0 | 3 | 0 | 3 | 1.00 / 1.00 / 1.00 |

Metrics exclude expected ambiguous cases from binary denominators and report them separately. There were zero differences, errors and timeouts. The small synthetic holdout measures agreement with classroom labels. [Per-rule results and execution timings](../evidence/test-reports/holdout-results.json)

## Measurements and dependency checks

Coverage.py recorded 2,015 of 2,943 statements and 758 of 1,306 branches in the pytest process. The [module-level report](../evidence/test-reports/python-coverage.json) includes missing lines. Supervised subprocess behavior was also checked through its actual CLI. Combined line and branch coverage was 65.26%. Windows C++ coverage was 476 of 547 distinct measured lines (87.02%). The native report groups repeated source lines across three binaries and does not report branch coverage.

Twelve benign operations were measured on Windows with three fresh CLI starts per operation. Recorded medians ranged from 301 ms for three-event normalization to 1,441 ms for JSON and HTML case reporting. These timings include process startup and engine initialization. Peak memory was unavailable. [Performance data](../evidence/test-reports/performance.json)

All 32 schema definitions passed local meta-schema validation. Twenty-seven active schemas had actual valid and invalid examples checked. Offline wheel packaging included the Python CLI, rules and schemas. The installed CLI verified a SHA-256 result with the separately supplied native helper. The Windows validation environment passed the PyPI vulnerability query for 53 pinned distributions. A CycloneDX 1.6 strict local schema validation passed for the 53-component Python inventory. Native and platform tools have separate provenance. This advisory scope covers the audited Python dependencies. [Audit](../evidence/test-reports/pip-audit.json) · [SBOM](../evidence/test-reports/sbom.cdx.json)

## Reproduction

1. Use CPython 3.12, an out-of-source CMake build and the matching platform lock files. Acquire wheels separately with `pip download --only-binary=:all: --require-hashes`. Install from the verified cache with `pip install --no-index --find-links <cache> --require-hashes`.
2. Select the platform compiler and configuration. Run `scripts/validate.ps1 -Mode CI` on Windows or `scripts/validate.sh` on Linux with the CI environment variables and the locked `build/part10/ci-venv` in place. The clean Windows route compiles educational PE32 and PE32+ fixtures for the independent DUMPBIN comparison.
3. For the full local suite, set `PYTHONPATH=src`, `PART06_BASE_PYTHON` to the dependency-free interpreter and `COVERAGE_FILE` to a private build path. With the validation venv, run `python -B -m coverage run --branch --source=defensive_lab -m pytest -q --junitxml=build/part10/pytest-results.xml tests` and `python -B -m coverage json -o build/part10/coverage.json`. This suite reuses the verified Part 08 and 09 classroom evidence.
4. Run `python -B scripts/verify_schemas.py`, `python -B scripts/verify_package.py`, `python -B scripts/benchmark_validation.py`, `python -B scripts/dependency_inventory.py` `python -B scripts/verify_local_artifacts.py` and `python -B scripts/verify_workflow.py` using the existing verified local artifacts. Run the advisory stages separately from offline fixture processing. Use `python -B -m pip_audit --disable-pip --require-hashes --vulnerability-service pypi -r requirements/part06-windows-py312.lock -r requirements/part10-validation-windows-py312.lock` for an authorized refresh.
5. The preserved holdout result is immutable. For a new validation tree, run `python -B scripts/evaluate_holdout.py evaluate` against the frozen protocol. The script verifies the fingerprints before and after evaluation and protects the initial results. Run `python -B scripts/audit_validation_content.py` against the captured baseline and `scripts/validate.ps1 -Mode Record` to assemble sanitized acceptance records. Retain raw build and execution logs under the ignored `build/part10` directory.

The independent PSF CPython 3.12.10 archive matched the official SHA-256 and passed the CLI plus 12 targeted tests and 22 subtests. It is a compatibility check. Full validation used the security-maintained 3.12.16 runtime.

The CI matrix targets Windows Server and Ubuntu runners. The workstation's Windows 11 and NTFS link permissions differ from the hosted environment. Only sanitized JSON checks are selected for artifact upload. Hosted execution is NOT RUN. The activity stopped at Part 10.

