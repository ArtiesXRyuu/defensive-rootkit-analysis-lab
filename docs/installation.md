# Installation

## Windows 11 x64

The clean Part 11 verification uses a fresh allowlisted source copy, a C++17-capable MSVC toolchain with Visual Studio 2026 C++ components, CMake 4.3.1-msvc1, and CPython 3.12.16 x64. The application metadata requires Python 3.12 or 3.13. This validation exercised 3.12. The independent PSF CPython 3.12.10 Windows **embeddable ZIP** matched the official SHA-256 and passed twelve targeted Part 10 tests. It has a restricted module path and was used for compatibility only.

CMake 3.20.5 and Ninja passed in an ASCII temporary source tree. The old CMake/Ninja path failed on the Unicode workspace. Use modern CMake on a Unicode path. The Visual Studio 18 2026 generator belongs to the newer CMake route.

From the active project root, provide a local cache that contains the locked wheel files for both Windows locks. The wrapper verifies SHA-256 during offline installation. Existing caches are used as input and stay outside staging.

```powershell
./scripts/demo.ps1 -BasePython (Get-Command python).Source -WheelCache <verified-wheel-cache>
```

The wrapper creates an out-of-source Release build, an isolated environment and a fresh Python wheel. It installs the native helper at `<environment>/libexec/defensive-lab/defensive-lab-native.exe`. Wheel resources install under `<environment>/share/defensive-lab`. The installed CLI uses the fixed helper path and is run from an empty working directory with `PYTHONPATH` cleared. The installed report root is derived from the installed `report_store` module and is separate from the temporary fixture root.

For manual builds from a source checkout the native helper is discovered under `build/part04/native/Release` on Windows and `build/part04/native` on Linux. Run from a dedicated fixture root under the OS temporary directory with prefix `defensive-lab-part04-`. The CLI expects relative fixture paths. See the [usage guide](usage.md) and the [demo](../examples/README.md).

For full validation use the [Part 10 test plan](test-plan.md). Optional Ghidra work uses Ghidra 12.2 and Temurin 25.0.5.1+2. Advanced Volatility requires a separately approved image and environment. Neither tool is a clean demo dependency.

## Ubuntu 24.04 x86-64

Use CPython 3.12 with venv support, CMake, Ninja and a C++17 GCC or Clang toolchain. Run `scripts/demo.sh` with an approved verified Linux wheel cache. It selects the Linux runtime and validation locks and places the native helper in the same fixed libexec directory with a Linux executable name. The hosted Ubuntu 24.04 GCC Release clean installed demo passed in run [46942756267](https://github.com/ArtiesXRyuu/defensive-rootkit-analysis-lab/actions/runs/46942756267); GCC/Clang core and Clang sanitizer jobs also passed. Mandatory OS-level isolation remained BLOCKED. Cloud Debian 13 is a distinct environment and its mount restrictions prevented full integration validation. [Platform evidence](release-readiness.md)

For failed installation or path discovery, consult the [troubleshooting guide](troubleshooting.md).

