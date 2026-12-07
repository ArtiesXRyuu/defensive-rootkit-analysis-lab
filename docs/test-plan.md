# Test plan

This is the preserved incremental test plan for Parts 01–10. Backlog and environment statements describe their original stages. Parts 11–12 and Cloud remediation have since completed private source delivery. Consult [current readiness](release-readiness.md) for the final observed hosted results and remaining mandatory limitations.

Configure and build C++ outside the source tree, using Windows x64 Release first. Use CTest to assert stdout, stderr and exit codes for help, version, unknown, empty and extra arguments. Check the shared version.

Compile Python sources in memory, import quietly and run unittest against fresh subprocesses. Parse five UTF-8 contracts with `json` and check draft metadata. Full schema validation is a separate check.

Check workspace containment, expected authored paths, credential markers and generated output boundaries. Record commands, versions, platform and actual results. Repeat platform-specific checks separately on Ubuntu.

## Part 02

Run CTest on Debug and Release with the explicitly selected Python interpreter. Cover checked arithmetic, escaped JSON and invalid encoding, exact read and EOF behavior, path attacks as rejected inputs, CLI exit and stream contracts, metadata accuracy, and unchanged fixture signatures. Use safe temporary locations and skip link creation when ordinary user privileges cannot create it. Distinguish executable test groups from unsupported subcases. Test timeouts are external. Preserve Linux, sanitizer and full JSON Schema checks as separate validation entries.

## Part 10 cross-platform validation backlog

Run the Part 02 suite on Ubuntu 24.04 x64 with GCC or Clang in ordinary and ASan/UBSan builds. Keep TMPDIR on a supported local root filesystem. Verify kernel-enforced confinement, actual symlink and hardlink rejection, FIFO rejection, and fixture integrity. Follow static-analysis.md for commands and record compiler, kernel, sanitizer and exit statuses. Ubuntu and sanitizer runs are NOT RUN on the current host.

## Part 03

Build the education fixture project in two local Release build trees:

```powershell
cmake -S tests/fixtures/pe -B build/part03/fixture-Win32 -G "Visual Studio 18 2026" -A Win32
cmake --build build/part03/fixture-Win32 --config Release
cmake -S tests/fixtures/pe -B build/part03/fixture-x64 -G "Visual Studio 18 2026" -A x64
cmake --build build/part03/fixture-x64 --config Release
```

Configure the main x64 build in build/part03 with Python3_EXECUTABLE set to an existing Python 3.12 interpreter. Set LAB_PE_DUMPBIN to the installed DUMPBIN path and LAB_PE_FIXTURE_X86 and LAB_PE_FIXTURE_X64 to absolute paths to the two generated education executables. Run CTest with both Debug and Release after building each configuration. The Windows independent test requires all three configured inputs. The synthetic test input paths are local and temporary. Review the PE metadata, malformed input, arithmetic, JSON limits, fixture integrity and independent comparison groups, then review the Part 01/02 regressions.

## Part 10 security and platform items carried forward

- Native symbolic link, junction and hardlink validation. S02 remains BLOCKED.
- Ubuntu 24.04 runtime validation for both native backends' shared contracts and the Linux backend, including GCC or Clang and ASan/UBSan.
- CMake 3.20 minimum compatibility and full Draft 2020-12 validation.
- Application runtime deadline enforcement. The current limit is enforced by the test harness.

## Part 04

Configure the C++ source in build/part04 with the Visual Studio 18 2026 x64 generator and the Python3_EXECUTABLE, LAB_PE_DUMPBIN, LAB_PE_FIXTURE_X86 and LAB_PE_FIXTURE_X64 paths used by the Part 03 CTest setup. Reuse the two Part 03 benign Release educational fixture binaries. Build Debug and Release, then repeat CTest in both configurations.

From the workspace root set PYTHONPATH to src and run Python 3.12 with -B -m unittest discover -s tests/unit -v. Use test directories created under the Part 04 temporary namespace. The native comparison test checks size/path on both built native binaries and compares the Python digest to an independent file_digest. Keep controlled short-stream and failed-completion simulations separate from actual Windows sharing-denial evidence.

Part 10 backlog additions: verify the new bridge on Ubuntu and validate its native file identity and linked-file behavior when the appropriate controlled fixture environment is available. Test an overall, multi-file command deadline separately from the current per-helper deadline.

## Part 05

Set PYTHONPATH to src and use the recorded bundled Python 3.12.14 (see [dependencies](dependencies.md)) with -B -m unittest discover -s tests/unit -v. The three Part 05 suites exercise encoding, canonical output, duplicate IDs, malformed input and limits; lifecycles, parent resolution and independent snapshot outcomes; and the actual CLI with unchanged-input evidence. The pure normalization test denies socket and subprocess use. New CLI tests use the same confined fixture reader as Part 04.

Reuse the unchanged native Debug and Release outputs from build/part04. Run CTest on both configurations and keep evidence in build/part05. The Part 10 backlog continues to track S02 link objects, Linux GCC/Clang and sanitizers, CMake 3.20, full schema validation, independent Python and wheel checks, full application deadlines, dependency security scanning, and the Part 12 prepublication history audit.

## Part 06

Run `unittest discover -s tests/rules -v` with the locked venv and `PYTHONPATH=src`. Set `PART06_BASE_PYTHON` to the dependency-free verified CPython executable. This discovery covers both real engines, deterministic decisions, the pre-labeled golden fixtures, Draft 2020-12 validation, rule and event limit checks, controlled CLI errors and unchanged file signatures. Reuse the Windows native Part 04 build outputs and run CTest in Debug and Release. Run the existing `tests/unit` suite with the bundled runtime and isolated runtime. Keep host link skips and broader platform checks recorded.

## Part 07

Run `unittest discover -s tests/unit -v` in both Python environments, `unittest discover -s tests/rules -v` in the isolated environment, and `unittest discover -s tests/integration -v` in the isolated environment. The integration suite generates Parts 04–06 evidence and checks real CLI output, schemas, scope rejection, input signatures, fixed limits and controlled timeout. Retain Debug and Release native CTest regression evidence. Evaluate only development labels. Check reserved partition disjointness and schema validity without evaluating their expected labels.

## Part 08

Run the worksheet CTest suite in Debug and Release, record sources and binaries, compare the secure PE reader with DUMPBIN, and run two analysis passes on the exact same bytes. Run `unittest discover -s tests/re -v` only after generating the two actual Ghidra runs and publication records. The dedicated tests check source/hash traceability, graph consistency, schema conformance and timeout cleanup. Re-run the 83 previous Python tests and both native CTest configurations.

## Part 09

Stage the original classroom case, run the six forensic commands as applicable and verify two packages with identical canonical content. Test linked findings, scope, bad hashes, missing data, HTML escaping, output policy, partial writes and digest tampering. Execute synthetic memory classification. Reuse the existing isolated Python and native and educational CTest builds, and retain the previous 91 Python test records.

## Part 10 validation plan

Build native Debug and Release from an empty build directory. In Windows, validate both classroom PE architectures using DUMPBIN. Validate GCC and Clang in Linux and record platform-specific CTest exclusions. Exercise actual link objects before closing S02. Run the Windows ASan and static-analysis suites and the Linux ASan/UBSan matrix where available. Measure application statement, branch and native line coverage where supported. Use the full pytest suite with locally verified educational evidence, validate every schema, and verify installation from the offline wheel. Preserve the frozen holdout before evaluating its labels. Record per-case outcomes, performance distributions and all environment blockers in the [evaluation guide](evaluation.md).
