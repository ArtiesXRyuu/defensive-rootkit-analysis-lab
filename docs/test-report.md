# Part 01 validation report

This document preserves incremental historical validation reports. Results and environment restrictions below belong to their original Parts. For the final private delivery and later hosted/Cloud evidence, see [current release readiness](release-readiness.md) and [project handover](project-handover.md). No historical test outcome is replaced by a new claim here.

Windows 11 Pro 26H2 x64, build 26300. CMake and CTest 4.3.1-msvc1, MSVC 19.52.37029, SDK 10.0.26100.0, Codex-bundled Python 3.12.14. Commands ran only in the independent laboratory workspace.

| Check | Command or method | Exit | Result |
|---|---|---:|---|
| Native configure | `cmake -S . -B build/part01 -G "Visual Studio 18 2026" -A x64` | 0 | PASS |
| Native build | `cmake --build build/part01 --config Release` | 0 | PASS |
| Native CLI | `ctest --test-dir build/part01 -C Release --output-on-failure` | 0 | PASS, 5/5. Help and version exit 0. Unknown, extra, and empty arguments exit 2. |
| Python syntax | In-memory Python `compile` on 3 package sources and 1 test | 0 | PASS |
| Python import | Bundled Python `-B -c` imports, checking version and quiet output | 0 | PASS |
| Python CLI | Bundled Python `-B -m defensive_lab` with `PYTHONPATH=src` | 0, 0, 2 | PASS for help, version and unknown option |
| Python unit tests | Bundled Python `-B -m unittest discover -s tests/unit -v` | 0 | PASS, 3 tests including four invalid invocation subcases |
| Contract syntax | `json.loads` on five UTF-8 files, unique IDs, draft marker and required property alignment | 0 | PASS |
| Dependency declaration | `tomllib` review of `pyproject.toml` | 0 | PASS, no declared third party runtime dependencies. Packaging uses setuptools. |
| JSON Schema compliance | Full validator unavailable | — | BLOCKED |
| Packaging and independent interpreter | Wheel installation and independent Python installation | — | NOT RUN |
| Ubuntu and minimum CMake | Ubuntu 24.04 and CMake 3.20 runtime | — | NOT RUN |
| Dependency advisory audit | No advisory tool used | — | NOT RUN |

Both CLIs reported 0.1.0. The local CTest transcript is in `build/part01/Testing/Temporary/LastTest.log`. The checkout-independent workspace boundary and archive decision are documented in [F01](decisions/f01-archive-and-workspace.md).

## Content review

PASS. A PowerShell directory walk verified 34 exact authored paths, 91 locally generated files inside the ignored build tree, zero reparse entries and zero Git metadata entries. The authored files returned zero matches for common private key and service credential patterns. This was a targeted pattern check. Runtime dependency declarations were reviewed separately. No historical inputs or synthetic fixture files are present.

## Part 02 validation report

Date: 2026-12-01. Windows 11 Pro 26H2 x64, build 26300. MSVC 19.52.37029, SDK 10.0.26100.0, CMake and CTest 4.3.1-msvc1, Codex-bundled Python 3.12.14. Commands ran from the independent laboratory root. CTest generated fresh benign data in private temporary directories. Both CLI versions stayed at 0.1.0.

| Check | Command or method | Exit | Result |
|---|---|---:|---|
| Configure | `cmake -S . -B build/part02 -G "Visual Studio 18 2026" -A x64 -DPython3_EXECUTABLE=<bundled-python>` | 0 | PASS |
| Build | `cmake --build build/part02 --config Debug`, then `--config Release` | 0 / 0 | PASS |
| CTest | `ctest --test-dir build/part02 -C Debug --output-on-failure`, then `-C Release` | 0 / 0 | 14 registered per configuration. 11 passed, 0 failed and 3 skipped in each. |
| Python regression | `python -I -B -m unittest discover -s tests/unit -v` | 0 | PASS, 3/3 with bundled Python |
| Metadata JSON | CTest static-cli | 0 | PASS. Seven allowed file cases, rejected over-limit case, exact fields, strict UTF-8, repeated output equality, JSON parsing and focused schema keyword checks. |
| Input integrity | CTest static-integrity | 0 | PASS, 8/8 per configuration. SHA-256, sizes, last-write timestamps and device/inode identifiers matched before and after accepted and rejected calls. |
| Windows links | CTest static-symlink, static-junction and static-hardlink | 77 each | NOT RUN. Windows error 1314 for symlink creation, cmd exit 1 for denied junction creation, Windows error 5 for hardlink creation. A separate PowerShell junction attempt was also denied. |
| Full JSON Schema validation | No Draft 2020-12 validator available | — | BLOCKED |
| Ubuntu 24.04 and ASan/UBSan | No installed WSL environment | — | NOT RUN; deferred to Part 10 |
| CMake minimum 3.20 | Current installed toolchain used | — | NOT RUN |
| Content review | Exact path list and targeted credential-pattern scan | 0 | PASS, 49 project files, zero marker matches, zero reparse entries and zero Git metadata. Generated files were under ignored build/part01 and build/part02. |

Phase order and remediation:

1. Initial Debug build passed. CTest returned 8 with four fixture groups failing because the sandbox denied QueryDosDeviceW. Volume GUID and drive-root handle identity comparison replaced that query.
2. Second Debug build passed. CTest returned 8. Native tracing isolated invalid NT directory open options and restrictions on separately opening early drive ancestors. Root resolution now uses one volume-relative open with no reparsing. The no-recall flag is applied to the file open. An intermediate C++ separator-escaping build error was corrected.
3. Third Debug run passed the ordinary file groups and exposed a fixture setup failure from denied hardlink creation. Link tests were separated so an unavailable fixture is skipped explicitly and ordinary path tests still execute. The rejection assertions were preserved.
4. Final Debug and Release runs both completed. Help/version returned 0, usage errors 2 and input or sharing denials 3. Bounded read and overflow classifications were exercised by the native test driver. Short-read and I/O failure branches were exercised through synthetic backends without modifying input files.

Local evidence: build/part02/Testing/Temporary/Part02-Debug.log, Part02-Release.log, Part02-initial-debug.log, Part02-second-debug.log and Part02-third-debug.log.

S01 PASS. S02 BLOCKED for native link-object verification. All runnable lexical, sharing, type, size and reader boundary checks passed. S03 PASS. Part 03 entry is blocked pending the remaining S02 evidence and separate authorization.

## Part 03 validation report

Date: 2026-12-01. Windows 11 Pro 26H2 x64 (build 26300), MSVC 19.52.37029, Windows SDK 10.0.26100.0, CMake and CTest 4.3.1-msvc1, Codex-bundled Python 3.12.14. Parser version 0.1.0.

Before the interruption, the conditional entry decision, fixture source and project, two parser headers and Win32/x64 Release education executables were present. The main parser implementation, integration, expected metadata, test records and governance records were completed on resumption. The preexisting education artifacts were retained. Their integrity and metadata were rechecked through DUMPBIN and the native CLI. The initial resumed Debug build returned 1 due to a missing namespace closure in pe_metadata.cpp. After correction, both configurations rebuilt and completed all runnable tests without compiler warnings in the captured final output.

| Check | Command or method | Exit | Result |
|---|---|---:|---|
| Main configure | cmake -S . -B build/part03 -G "Visual Studio 18 2026" -A x64, with Python3_EXECUTABLE and the three LAB_PE cache paths | 0 | PASS |
| Main build | cmake --build build/part03 --config Debug and Release | 0 / 0 | PASS |
| CTest | ctest --test-dir build/part03 -C Debug and Release --output-on-failure | 0 / 0 | 25 registered per configuration, 22 PASS, 3 NOT RUN, 0 FAIL |
| Part 01/02 native regressions | CTest native-cli and static groups | 0 for 11 runnable groups | 11 PASS, 3 NOT RUN. Symlink error 1314, junction creation exit 1, hardlink error 5. |
| Python regression | python -I -B -m unittest discover -s tests/unit -v | 0 | PASS 3/3 |
| PE32 and PE32+ synthetic metadata | pe-pe32 and pe-pe32plus | 0 | PASS. Golden comparison covers exact end of headers, zero entry RVA, zero raw size, full-width and escaped names, and 64-bit base precision. |
| PE format and boundaries | pe-headers, pe-sections, pe-malformed, pe-endian, pe-json, pe-limits and pe-cli | 0 | PASS. 27 format rejections, file-size ceiling, 96-section output budget, checked decoding and arithmetic, UTF-8, controlled diagnostics and CLI path checks. |
| Independent inspection | DUMPBIN /HEADERS on each disposable self-compiled fixture, inside pe-independent | 0 on both | PASS. DUMPBIN 14.52.37029.0. See normalized records. |
| Input integrity | pe-integrity and pe-independent, Python hashlib with stat comparison | 0 | PASS. 31/31 synthetic fixtures and 2/2 compiled fixtures unchanged per configuration. Compiled inputs verified after PE CLI and after DUMPBIN. |
| JSON | Python json, exact keys, numeric constraints, fixed-width image base and section counts | 0 | PASS for syntax and selected contract assertions. Full Draft 2020-12 validation BLOCKED. |
| Ubuntu, ASan/UBSan and CMake 3.20 | Supported environment and versions pending | — | NOT RUN. See Part 10 backlog. |

Local CTest logs: build/part03/Testing/Temporary/Part03-Debug.log and Part03-Release.log. Independent normalized expected values: [compiled comparison](../tests/expected/pe-compiled-dumpbin.json). [Synthetic expectations](../tests/expected/pe-synthetic.json) and [synthetic file digests](../tests/expected/pe-synthetic-provenance.json).

P01, P02 and P03 are PASS on the tested Part 03 scope. Part 02 is IMPLEMENTED with CONDITIONALLY AUTHORIZED PROGRESSION. S02 remains BLOCKED; its three native link tests were skipped again on this host. Part 04 requires separate authorization.

Content audit PASS: 63 authored files matched the Part 03 path and file-type policy. All 654 generated files were under ignored build/. No reparse entries, Git metadata, cache entries or targeted credential-pattern matches were found. This was a scoped content review.

## Part 04 validation report

Date 2026-12-01. Windows 11 Pro 26H2 x64, build 26300. MSVC 19.52.37029, SDK 10.0.26100.0, CMake/CTest 4.3.1-msvc1, Codex-bundled Python 3.12.14. The Python launcher reported no independent installation. No package installation was needed. Version 0.1.0 was preserved.

| Check | Command or method | Exit | Result |
|---|---|---:|---|
| Configure | cmake -S . -B build/part04 -G "Visual Studio 18 2026" -A x64 with Python3_EXECUTABLE and the existing Part 03 LAB_PE cache paths | 0 | PASS |
| Build | cmake --build build/part04 --config Release and Debug | 0 / 0 | PASS |
| Native regression | ctest --test-dir build/part04 -C Release and Debug --output-on-failure | 0 / 0 | Per configuration 22 PASS, 3 NOT RUN, 0 FAIL, including PE and DUMPBIN regressions. |
| Python and integration | PYTHONPATH=src; bundled python -B -m unittest discover -s tests/unit -v | 0 | 26 PASS, including 3 previous Python tests and 23 Part 04 tests. |
| I01 vectors and limits | Empty, abc, single byte, UTF-8, binary and multi-chunk, exact 16 MiB and over limit | 0 | PASS. The four-file 64 MiB total is accepted and the fifth file is rejected. |
| I02 diff and preservation | Separate baseline/current directories, deterministic CLI and contract tests | 0 | PASS. One record per change category. Fixture and record signatures unchanged. |
| I03 catalog validation and matching | Normalized hashes, malformed and duplicate records, confidence, expiry and positive/negative CLI cases | 0 | PASS. Active match and expiry boundary results agree with the fixed evaluation time. |
| Native/Python boundary | Native metadata from both Debug and Release versus Python stream | 0 | PASS. Relative path and 76,800-byte size match. Independent test digest and file identity unchanged. |
| Reader failure paths | Real Windows sharing denial and controlled stream error and short/long payload simulations | 0 | PASS for the exercised cases. |
| Schema syntax and keys | Standard library json and application contract checks | 0 | PASS. Full Draft 2020-12 validation BLOCKED; jsonschema unavailable. |
| Runtime links and other platforms | S02 native symlink/junction/hardlink, Ubuntu, ASan/UBSan, CMake 3.20 minimum, independent Python | — | NOT RUN or NOT VERIFIED. See the Part 10 backlog. |

The first Python run passed 25 tests. The final run added an explicit simulated post-stream native mutation and I/O failure regression. The cases prove that a full payload alone cannot produce a successful hash after a failed native exit. The Windows sharing-denial test uses a real lock on a synthetic fixture. No application failure remained after final review.

Log evidence: build/part04/python-tests.log and build/part04/Testing/Temporary/Part04-Release.log and Part04-Debug.log. I01, I02 and I03 PASS. Part 02 remains IMPLEMENTED with CONDITIONAL PROGRESSION; S02 is BLOCKED.

Part 04 content audit PASS: 81 authored files, 890 generated files within ignored build/, zero reparse items, no Git metadata and zero matches in the targeted credential-pattern review.

## Part 05 validation report

Date 2026-12-01. Windows 11 Pro 26H2 x64, build 26300. Codex-bundled Python 3.12.14, CTest 4.3.1-msvc1. Existing Part 04 native binaries were compiled with MSVC 19.52.37029 and Windows SDK 10.0.26100.0. Application version 0.1.0, event schema 0.2.0.

| Check | Command or method | Exit | Result |
|---|---|---:|---|
| E01 normal JSONL, CSV and ordering | test_events and actual events-normalize integration | 0 | PASS. The 12 normal events retain their IDs. JSONL and CSV output bytes match with equivalent input. Reversing event input preserves output. |
| E02 malformed records and limits | test_events and actual CLI negative tests | 0 | PASS. Strict format, type, context, provenance, time, duplicate and resource controls. Invalid and oversized CLI inputs leave stdout empty. |
| E03 lifecycles, scope and snapshots | test_process_inventory and actual inventory/comparison integration | 0 | PASS. Six instances in the normal case. Independent snapshot counts 3/0/0/0 for agreement and 0/1/1/2 for discrepancy, in both/event_only/snapshot_only/uncertain order. |
| Python and regression suite | PYTHONPATH=src; bundled python -B -m unittest discover -s tests/unit -v | 0 | 48 PASS: 26 previous and 22 Part 05 tests. |
| Native regression | ctest --test-dir build/part04 -C Debug and Release --output-on-failure | 0 / 0 | Each configuration 22 PASS, 3 NOT RUN, 0 FAIL. Existing native outputs reused. |
| Input integrity | Independent hashlib.file_digest and stat before/after actual CLI | 0 | PASS. Six inputs in successful workflows and three rejected inputs match digest, size, mtime and file identity. |
| Schema syntax and application contract | json and version, shape, boundary and cross-record tests | 0 | PASS. Full Draft 2020-12 validation BLOCKED; jsonschema unavailable. |
| Fixture inventory | Authored scenario labels and test expectations | 0 | PASS. 34 cases: 10 normal, 14 malformed, 10 ambiguous. |
| Final content audit | Path policy and targeted credential markers | 0 | PASS. 99 authored files, 896 ignored build files, zero reparse, Git metadata or targeted credential matches. |

The initial Python run exited 1 with one failing fixture test. It added CR to a fixture already stored with CRLF and generated a malformed CRCRLF sequence. The test now constructs valid CRLF from logical rows. Rejection of bare CR was added, and invalid CSV framing reports INVALID_CSV. The final full test run passed with the original strict line rules preserved.

Evidence: build/part05/python-tests-initial.log, python-tests.log, ctest-debug.log and ctest-release.log. Native link fixtures are still skipped on this host: symlink Windows error 1314, junction creation exit 1, hardlink Windows error 5. S02 remains BLOCKED. No C++ source or CMake change required recompilation. Ubuntu, sanitizers, independent Python, wheel validation and remaining Part 10 checks remain open.

## Part 06 validation report

Recorded 2026-12-01 on Windows x64 with CPython 3.12.14, YARA-X 1.25.0, pySigma 2.2.0 and jsonschema 4.26.0. All 22 Windows wheel hashes matched official PyPI records. Offline hash-required installation and pip check passed.

| Check | Expected | Actual | Exit | Evidence under build/part06 |
|---|---|---|---|---|
| D01 | Compile and scan all three YARA-X rules with valid evidence | PASS. Six TP, six TN, zero FP/FN | CLI 0, suite 0 | python-detection.log |
| D02 | Parse and convert three Sigma rules and evaluate the normalized events | PASS. Six TP, six TN, six expected indeterminate, zero FP/FN | CLI 0, suite 0 | python-detection.log |
| D03 | Reject invalid data, unsupported syntax and excess resources. Classify deadlines and preserve inputs | PASS. Validation/limit 3, invocation error 2, dependency/timeout 4. Scanner deadline exercised using a real 0 s test budget and worker cleanup exercised with independent controlled jobs | Expected 2/3/4, suite 0 | python-detection.log |
| Detection contract | Draft 2020-12 validator accepts real CLI documents and rejects a Finding with empty evidence | PASS, included in 15 detection tests | 0 | python-detection.log |
| Prior Python regressions | 48 previous tests in both environments | PASS, 48/48 in each | 0 | python-base.log, python-venv-regression.log |
| Native Debug / Release | Match prior CTest baseline | PASS, 22 passed, three S02 skips, zero failures in each | 0 | ctest-Debug.log, ctest-Release.log |

Discovery commands with `PYTHONPATH=src` and the base interpreter in `PART06_BASE_PYTHON`:

```powershell
& build/part06/venv/Scripts/python.exe -B -m unittest discover -s tests/rules -v
& $env:PART06_BASE_PYTHON -B -m unittest discover -s tests/unit -v
& build/part06/venv/Scripts/python.exe -B -m unittest discover -s tests/unit -v
& $CTest --test-dir build/part04 -C Debug --output-on-failure -O build/part06/ctest-Debug.log
& $CTest --test-dir build/part04 -C Release --output-on-failure -O build/part06/ctest-Release.log
```

Successful and rejected CLI operations left 24 staged signatures unchanged across SHA-256, size, modification time and file identity. Test inputs include rule text, sidecar metadata, benign files, normalized data and a related manifest. No fixture bytes or absolute user paths appear in CLI diagnostics. Error tests are kept outside the 30 golden labels. In each engine precision, recall and F1 are 1.0 on the twelve eligible golden cases. The six Sigma indeterminate cases are tabulated separately. Holdout is untested.

Part 06 meets D01–D03 on the recorded Windows environment. The three S02 link cases remain blocked under the Part 02 conditional progression. Linux, independent Python, packaging, general schema coverage, aggregate deadline and broader advisory scanning retain separate status in the validation backlog.

## Part 07 validation report

Windows x64, 2026-12-01. The current bundled CPython 3.12.16 replaced the missing Part 06 bundled executable. The existing isolated environment was relinked with no package installation. Imports and versions were verified for YARA-X 1.25.0, pySigma 2.2.0, PyYAML 6.0.4 and jsonschema 4.26.0. CMake regenerated the existing native test registration with the new interpreter path. The same native binaries were reused.

| Acceptance | Expected | Observed | Exit |
|---|---|---|---|
| C01 | Stable results with permutations, exact window limits, late replay, scoped instances and no duplicate finding | PASS. Same case results were byte-identical. The 300 s distance matched and 299 s excluded that boundary fixture. Host/session separation and PID reuse were respected. | 0 |
| C02 | Valid typed references and traceable linkage of Parts 04, 05 and 06 evidence to the combined finding and ATT&CK | PASS. Real CLI pipeline yielded four findings and one T1014 mapping. Alias, path, digest and scope mismatches, forged findings and dangling references were rejected. | 0 on valid data, 3 on rejected data |
| C03 | Normal and incomplete data never imply a definitive security diagnosis | PASS. Normal CLI result had no findings. The unavailable-checkpoint CLI case had indeterminate rules and no findings. Controlled deadline, unsafe paths, malformed data and limits returned fixed errors. | 0 on valid data, 2/3/4 on controlled rejection |

Evidence is retained under `build/part07` in `C01-C02-C03-correlation.json`, `C02-attack-mapping.json`, the two `C03-*.json` outputs and the test logs. The end-to-end CLI test preserved 20 staged inputs across SHA-256, size, last-write time and identity. Actual CLI processes rejected case size, event count, registry count, and output size excesses. The zero-second cooperative deadline and reduced unit budgets were controlled test inputs. This does not benchmark the deadline under load.

Run with `PYTHONPATH=src`, the current base interpreter in `PART06_BASE_PYTHON` and an optional `PART07_EVIDENCE_DIR` pointing to the ignored evidence directory.

| Command | Result | Evidence under build/part07 |
|---|---|---|
| Base Python `-B -m unittest discover -s tests/unit -v` | 60 PASS, 0 FAIL, exit 0 | python-base.log |
| Isolated Python `-B -m unittest discover -s tests/unit -v` | 60 PASS, 0 FAIL, exit 0 | python-venv-unit.log |
| Isolated Python `-B -m unittest discover -s tests/rules -v` | 15 PASS, 0 FAIL, exit 0 | python-detection.log |
| Isolated Python `-B -m unittest discover -s tests/integration -v` | 8 PASS, 0 FAIL, exit 0 | python-integration.log |
| CTest 4.3.1-msvc1 `--test-dir build/part04 -C Debug --output-on-failure` | 22 PASS, 3 S02 NOT RUN, 0 FAIL, exit 0 | ctest-Debug.log |
| Same CTest command with `-C Release` | 22 PASS, 3 S02 NOT RUN, 0 FAIL, exit 0 | ctest-Release.log |

There are 83 distinct Python test records across the three suites. Development-only, case-level metrics were 6 TP, 7 TN, 0 FP, 0 FN and 8 separately expected ambiguous cases. Precision, recall and F1 were 1.0 on the 13 binary cases. Nine reserved cases were checked for isolation and schema only. The first unit run found a finding-index naming error. The first Debug CTest run could not launch the superseded Python path. Both issues were corrected and the corresponding suites rerun.

C01–C03 pass on the recorded Windows host. The Part 02 conditional progression and S02 block remain. Part 10 retains the platform, runtime, release dependency and independent holdout checks. The Part 12 history and publication audit remains pending.

## Part 08 validation report

Windows 11 x64, CPython 3.12.16, MSVC 19.52.37029.0, CMake/CTest 4.3.1-msvc1, Windows SDK 10.0.26100.0, DUMPBIN 14.52.37029.0, Ghidra 12.2 and Temurin JDK 25.0.5.1+2. The source, hashes, tool records and sanitized build invocations are in the [PE fixture manifest](../tests/fixtures/pe/manifest.json).

| Actual operation | Expected and observed | Exit | Evidence |
|---|---|---:|---|
| `python -B education/re/scripts/workflow.py build` | Debug and Release build, identical source signatures before and after, four worksheet CTest groups per configuration | 0 | build/part08/verified-build-*.log and verified-test-*.log |
| `python -B education/re/scripts/workflow.py analyze canonical-a` and `canonical-b` | Native and DUMPBIN both accepted both PE files, with matching normalized headers. Ghidra imported, analyzed and exported both artifacts in each run | 0 each | build/part08/runs/canonical-*/worksheet-*.log and completed.json |
| `python -B education/re/scripts/publish_evidence.py canonical-a canonical-b` | Schema-valid evidence, stable canonical output, artifact linkage and no personal paths | 0 | evidence/re and tests/fixtures/pe/manifest.json |
| Isolated Python `-B -m unittest discover -s tests/re -v` | 8 PASS, including actual evidence, schema and failure checks. Controlled timeout terminated a real descendant process | 0 | build/part08/python-re.log |
| Base Python `-B -m unittest discover -s tests/unit -v` | 60 PASS | 0 | build/part08/python-base.log |
| Isolated Python `-B -m unittest discover -s tests/rules -v` | 15 PASS | 0 | build/part08/python-rules.log |
| Isolated Python `-B -m unittest discover -s tests/integration -v` | 8 PASS | 0 | build/part08/python-integration.log |
| Main application CTest `--test-dir build/part04 -C Debug/Release --output-on-failure` | Per configuration, 22 PASS, three S02 NOT RUN, zero FAIL | 0 each | build/part08/main-ctest-*.log |

R01, R02 and R03 PASS. The main application's native binaries were reused. The 83 previous Python test records all passed. The optional debugger was NOT RUN. Ghidra GUI startup and opening the copied sample project were observed in the launcher log. CodeBrowser screenshots are BLOCKED because the Windows capture/activation helper failed to provide the Ghidra view. The capture attempt that returned another application was discarded. OS-level network isolation and Linux runtime remain unverified.

## Part 09 validation report

Windows 11 x64 and CPython 3.12.16. The existing isolated environment used YARA-X 1.25.0, pySigma 2.2.0, PyYAML 6.0.4 and jsonschema 4.26.0. No tool or dependency was installed for this Part. Reused CTest 4.3.1-msvc1 and the verified Part 04 and Part 08 builds.

| Criterion | Expected | Observed | Exit |
|---|---|---|---|
| A01 | Resolve manifest identities and links, verify provenance and produce a canonical UTC timeline | PASS. `case-validate`, `evidence-verify` and `timeline-build` verified 18 inputs, 40 registry nodes, 13 dated and 18 untimed observations. The report retained 38 actual processing operations. | 0 |
| A02 | Verify input integrity, generate matching JSON and HTML, independently verify the report and reject bad input without a package | PASS. Two packages each contained six evidence-linked findings and one T1014 educational mapping. Canonical reports matched. All 19 input signatures remained unchanged. Invalid digest returned EVIDENCE_HASH_MISMATCH without producing a package. | 0 on valid cases, 3 on invalid digest |
| A03 synthetic | Compare two independently authored tables and classify observations | PASS. Six outcomes covered agreement, two observation gaps, PID reuse, differing observations and ambiguity. | 0 |
| A03 advanced | Run only with approved image and environment | BLOCKED with missing prerequisites. Actual Volatility execution NOT RUN. | N/A |

The direct commands, expected and observed exit codes and output file names are in `build/part09/acceptance.json`. Before/after signatures are in `build/part09/input-integrity.json`. Read `build/part09/cases/accepted-a` for the complete verified package and `evidence/forensics` for its two publication-safe reports. The final JSON is 90,451 bytes and the HTML is 30,787 bytes. Integration tests checked digests, record and scope validation, independent report verification, no overwrite, safe HTML, and incomplete publication without a completion manifest. Controlled timeout and simulated write failure exercised failure paths separately from the successful workflow.

| Actual command | Result |
|---|---|
| Isolated Python `-B -m unittest discover -s tests/unit -v` | 72 PASS, exit 0 |
| Isolated Python `-B -m unittest discover -s tests/integration -v` | 15 PASS, exit 0 |
| Isolated Python `-B -m unittest discover -s tests/rules -v` | 15 PASS, exit 0 |
| Isolated Python `-B -m unittest discover -s tests/re -v` | 8 PASS, exit 0 |
| Base Python, existing unit test selection | 60 PASS, exit 0 |
| CTest `--test-dir build/part04 -C Debug/Release --output-on-failure` | Per configuration 22 PASS, 3 S02 NOT RUN, 0 FAIL, exit 0 |
| CTest `--test-dir build/part08/sample -C Debug/Release --output-on-failure` | Per configuration 4 PASS, exit 0 |

Across independent Python suites, 110 distinct tests passed, including all 91 prior tests. The chronological validation error uses INVALID_TIME for the malformed calendar date. Test expectations were aligned with that controlled diagnostic. The evidence reproduction runner stages its inputs within the same temporary session to avoid relying on a previously scoped fixture path. Part 07 reserved outcomes were not evaluated.

## Part 10 validation report

Windows clean Release and Debug builds passed. CTest returned 22 passes and three restricted-host skips per configuration. Separately, CMake 3.20.5 in an ASCII temporary source mirror returned 24 passes and one symlink skip. Real native and report-store junction and hardlink tests passed. Windows error 1314 blocked both symlink tests. The worksheet returned four passes per configuration. Windows ASan returned 22 passes with three skips, and MSVC static analysis completed.

Pytest returned 117 tests and 139 subtests passed. Python statement coverage was 68.47% and branch coverage was 58.04%. Independently verified PSF CPython 3.12.10 passed the CLI and 12 targeted tests with 22 subtests. Thirty-two schemas passed meta-validation, including concrete valid and invalid examples for 27 active definitions. The holdout had 39 observations, zero differences and nine expected ambiguous results. Local packaging, content checks, the 53-distribution advisory lookup and CycloneDX schema validation returned exit 0.

V01 and V02 remain BLOCKED. V03 is PASS. The release gate remains CLOSED. [Evidence and commands](../evidence/test-reports/README.md)
