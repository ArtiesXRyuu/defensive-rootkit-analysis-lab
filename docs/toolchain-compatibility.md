# Toolchain compatibility

The first two sections below record the original Part 01 and Part 10 environments and limitations. They are historical, not the current supported-platform verdict. See the final hosted and Cloud results at the end and [current readiness](release-readiness.md).

## Part 01 baseline

Windows 11 Pro 26H2 x64, build 26300. Visual Studio CMake and CTest 4.3.1-msvc1, MSVC 19.52.37029 and Windows SDK 10.0.26100.0. CMake 3.20 is the declared floor. Only 4.3.1-msvc1 with Visual Studio 18 2026 was exercised. Ubuntu 24.04 and the declared minimum remain unverified.

The recorded bundled Python 3.12.14 (see [dependencies](dependencies.md)) supports the local checks. Prior discovery found pip 26.2.2 and Git 2.53.0.windows.2. Independent Python and Python 3.13 remain unverified. pytest and jsonschema are unavailable. Use unittest and json for Part 01. The build backend requires setuptools when packaging. Wheel installation remains unverified.

Future candidates include pytest, JSON Schema Draft 2020-12, YARA-X 1.25.0 or YARA 4.6.0, Sigma with pySigma, ATT&CK v20.1, Ghidra 12.2 and optional Volatility 3 2.28.2. Verify licenses and platform compatibility before adoption, lock direct and transitive packages with hashes and keep rule revisions separately pinned. These candidates have no project runtime pins.

## Part 10 CMake and CPython compatibility

CMake 4.3.1-msvc1 was verified in the normal Windows workspace. CMake 3.20.5 with Ninja and MSVC passed a Release build and CTest in an ASCII temporary source mirror. This avoids the CMake/Ninja regeneration and MSVC wrapper Unicode path failures reproduced on this host. The PSF Windows embeddable CPython 3.12.10 archive matched the official SPDX SHA-256 and passed targeted project-local smoke tests. The security-maintained Codex CPython 3.12.16 ran the full suite. The older independent archive was used for compatibility only. Linux GCC and Clang runtime validation awaits an available Linux host.

## Final hosted and Cloud validation — 2026-12-02

Hosted Windows Server 2025 / MSVC and Ubuntu 24.04 GCC 13.3.0 / Clang 18.1.3 core tests and installed demos passed within the recorded scope. Both Windows configurations were built before the Python core suite; the Clang ASan/UBSan job passed. The separate Debian 13 Cloud environment used GCC 14.2.0, CPython 3.12.14, and verified CMake/CTest 3.31.6 and Ninja 1.11.1.4 wheels. Cloud builds passed, but mount confinement and namespace restrictions blocked full validation. Python 3.12 was exercised; do not infer an independent Python 3.13 test. YARA-X 1.25.0, pySigma 2.2.0, PyYAML 6.0.4 and jsonschema 4.26.0 are actual pinned analysis dependencies. See [installation](installation.md), [dependencies](dependencies.md) and [current release readiness](release-readiness.md).
