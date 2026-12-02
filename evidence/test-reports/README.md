# Part 10 validation evidence

The [acceptance matrix](validation-matrix.json) separates implementation, validation and release readiness. The sanitized evidence uses relative locations. Raw inputs, coverage XML, generated binaries and host logs are retained locally under the ignored build directory.

| ID | Platform and tool | Command reference | Outcome and evidence |
| --- | --- | --- | --- |
| P10-WIN-D / P10-WIN-R | Windows 11 x64, CMake 4.3.1-msvc1, MSVC 19.52.37029.0 | `cmake --build build/part10/native --config Debug` and `Release`, then `ctest --test-dir build/part10/native -C <configuration> --output-on-failure` | Exit 0. Both modes have 22 passed, 3 skipped. CTest 4.73 s Debug and 4.33 s Release. Clean source build and the previously verified educational PE input for DUMPBIN. |
| P10-MIN | Windows, CMake 3.20.5, Ninja and MSVC | Configure and build the selected defensive sources in an ASCII temporary mirror, then `ctest --test-dir <mirror-build> --output-on-failure` | Exit 0. 24 passed, 1 skipped. 3.73 s. |
| P10-ASAN | Windows, MSVC ASan | Build Release with `/fsanitize=address`, then run CTest | Exit 0. 22 passed, 3 skipped. 8.30 s. |
| P10-STATIC | Windows, MSVC | Configure `CMAKE_CXX_FLAGS=/analyze /EHsc`, build Release | Exit 0. Earlier flag configuration warning fixed. |
| P10-WORKSHEET | Windows, same CTest | `ctest --test-dir build/part08/sample -C <configuration> --output-on-failure` | Exit 0. Four cases in Debug and four in Release. |
| P10-PYTEST | Windows, CPython 3.12.16, pytest 9.2.0 and coverage.py 7.18.0 | `coverage run --branch --source=defensive_lab -m pytest -q --junitxml=build/part10/pytest-results.xml tests` | Exit 0. 117 tests and 139 subtests. 104.70 s. [Python coverage](python-coverage.json) |
| P10-NATIVE-COVERAGE | Windows, Microsoft.CodeCoverage.Console 18.12.0.0 | Build with `/PROFILE` and collect the CTest process using a local settings file with explicit include directory | Exit 0. CTest 24 passed and one skipped. [Windows line coverage](native-coverage.json) |
| P10-INDEPENDENT-PY | Windows, Python Software Foundation CPython 3.12.10 | `python -I -B -m defensive_lab --version` and `python -I -B -m pytest -q tests/security tests/unit/test_part04_cli.py` | Exit 0. 12 tests and 22 subtests. 4.86 s. [Archive provenance](independent-python.json) |
| P10-S02 | Windows NTFS, native CTest and CPython | `ctest -R 'static-(symlink|junction|hardlink)'` and `python -B scripts/probe_report_links.py` | Junction and hardlink PASS for native read and report store. Symlink BLOCKED by Windows error 1314. [Acceptance matrix](validation-matrix.json) |
| P10-SCHEMA | Windows, jsonschema 4.26.0 | `python -B scripts/verify_schemas.py` | Exit 0. 32 meta-schema checks and 27 active positive/negative checks. [Schema results](schemas.json) |
| P10-PACKAGE | Windows, build 1.6.1, setuptools 84.2.1 | `python -B scripts/verify_package.py` | Exit 0. Wheel and source archive built. Offline wheel installation, portable resources and independent working directory smoke test passed. |
| P10-HOLDOUT | Windows, YARA-X 1.25.0 and pySigma 2.2.0 | `python -B scripts/evaluate_holdout.py evaluate` | Exit 0. 39 labeled observations. [Results and timings](holdout-results.json) |
| P10-PERF | Windows, CPython 3.12.16 | `python -B scripts/benchmark_validation.py` | Exit 0. Twelve operations, three iterations each. [Performance](performance.json) |
| P10-AUDIT | Windows, pip-audit 2.10.1 | `pip_audit --disable-pip --require-hashes --vulnerability-service pypi` with both Windows locks | Exit 0. 53 pinned distributions, zero published matches. [Audit results](pip-audit.json) |
| P10-SBOM | Windows, cyclonedx-python-lib | `python -B scripts/dependency_inventory.py` | Exit 0. Strict local CycloneDX 1.6 validation. [SBOM](sbom.cdx.json) |
| P10-INPUT | Windows, CPython and SHA-256 | `python -B scripts/verify_local_artifacts.py` and `python -B scripts/audit_validation_content.py` | Exit 0. [Fixture and dependency fingerprints](local-artifacts.json) and [baseline and content audit](content-audit.json). |
| P10-CI | Windows, local runner tools | `python -B scripts/verify_workflow.py`, PowerShell parser, Git Bash `bash -n` and `python -B scripts/validate.py core` | Exit 0 for local checks. Hosted execution NOT RUN. [Workflow check](workflow-static.json) · [Core results](ci-summary.json) |
| P10-LINUX | Ubuntu GCC and Clang | `wsl.exe --list --verbose` and runtime availability checks | No local Linux runtime. Builds, CTest, UBSan and Linux coverage BLOCKED. |
| P10-NETWORK | Windows and Linux | Separate OS-level outbound isolation proof | BLOCKED. The exercised application analysis used local files and packages. |

Optional advanced Volatility remains BLOCKED and actual execution is NOT RUN. The debugger is OPTIONAL NOT RUN. The Part 08 GUI screenshot remains BLOCKED. These optional results are tracked separately from core release criteria.

