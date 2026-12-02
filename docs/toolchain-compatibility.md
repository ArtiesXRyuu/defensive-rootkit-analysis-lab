# Toolchain compatibility

Windows 11 Pro 26H2 x64, build 26300. Visual Studio CMake and CTest 4.3.1-msvc1, MSVC 19.52.37029 and Windows SDK 10.0.26100.0. CMake 3.20 is the declared floor. Only 4.3.1-msvc1 with Visual Studio 18 2026 was exercised. Ubuntu 24.04 and the declared minimum remain unverified.

Codex-bundled Python 3.12.14 supports the local checks. Prior discovery found pip 26.2.2 and Git 2.53.0.windows.2. Independent Python and Python 3.13 remain unverified. pytest and jsonschema are unavailable. Use unittest and json for Part 01. The build backend requires setuptools when packaging. Wheel installation remains unverified.

Future candidates include pytest, JSON Schema Draft 2020-12, YARA-X 1.25.0 or YARA 4.6.0, Sigma with pySigma, ATT&CK v20.1, Ghidra 12.2 and optional Volatility 3 2.28.2. Verify licenses and platform compatibility before adoption, lock direct and transitive packages with hashes and keep rule revisions separately pinned. These candidates have no project runtime pins.

## Part 10 CMake and CPython compatibility

CMake 4.3.1-msvc1 was verified in the normal Windows workspace. CMake 3.20.5 with Ninja and MSVC passed a Release build and CTest in an ASCII temporary source mirror. This avoids the CMake/Ninja regeneration and MSVC wrapper Unicode path failures reproduced on this host. The PSF Windows embeddable CPython 3.12.10 archive matched the official SPDX SHA-256 and passed targeted project-local smoke tests. The security-maintained Codex CPython 3.12.16 ran the full suite. The older independent archive was used for compatibility only. Linux GCC and Clang runtime validation awaits an available Linux host.
