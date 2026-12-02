# Part 08 reverse engineering report

Verification date 2026-12-01 UTC. Windows 11 x64, approximately 32 GiB available to the runtime, and approximately 202 GiB free on the development drive at discovery. CMake and CTest 4.3.1-msvc1, MSVC 19.52.37029.0, Windows SDK 10.0.26100.0, DUMPBIN 14.52.37029.0 and CPython 3.12.16 were used.

## Verified tools and build provenance

No compatible Java or Ghidra installation was found in the targeted discovery locations. The official Ghidra 12.2 and Temurin 25.0.5.1+2 archives were downloaded into the excluded project tool area. The full ZIP SHA-256 values matched the officially published digests before extraction. The pinned Ghidra release declares a minimum JDK of 25. The runtime reported a 64-Bit Temurin Server VM and javac 25.0.5.1. Detailed package evidence is in [dependencies](dependencies.md#part-08-tools). Ghidra and JDK stayed project-local.

Both configurations were built from the same recorded sources using the standalone CMake project. Debug used `/Od /Ob0 /Zi` and the linker used `/DEBUG`. Release used `/O2 /Ob2` and linked without `/DEBUG`. The [fixture manifest](../tests/fixtures/pe/manifest.json) carries actual commands, source and binary hashes, sizes and PDB policy. Four tests per configuration executed only the separate worksheet-test program.

| Measure | Debug | Release |
|---|---|---|
| Size in bytes | 54,784 | 11,776 |
| SHA-256 | `846417e8bf1a824d437fcd37b020aaaf9cbd238bff5df12890dbd5fc79e34cf6` | `b40f88253dacbc4dac1011b35e0a4a49b574df7c104e2b92dd96e316545e0ebb` |
| Native and DUMPBIN format | PE32+, AMD64 | PE32+, AMD64 |
| Sections | 8 | 6 |
| Entry point RVA | 0x1046 | 0x16a0 |
| Image base | 0x140000000 | 0x140000000 |
| PDB | Present, held out of Ghidra | Absent |
| Ghidra loader/language | Portable Executable (PE), x86:LE:64:default | Portable Executable (PE), x86:LE:64:default |
| Total Ghidra-discovered functions | 304 | 106 |
| Classroom functions exported/decompiled | 4 / 4 | 4 / 4 |

The native parser and DUMPBIN agreed on common fields including optional-header size, alignment, subsystem, section names, characteristics, raw-byte sizes and offsets. The Ghidra loader agreed on PE format, architecture and image base. PDB usage and CFG are outside the native PE metadata command's scope. Ghidra's displayed addresses are static image addresses. RVA is the difference from the image base.

## Actual Ghidra analysis and source comparison

Two clean project runs imported each explicit staged file and exported four selected functions. Each import, auto-analysis and Java post-script run succeeded. Both runs' sanitized records compared equal. The Java launcher operates from an explicit class path and uses a local logging configuration. On this host the distributed batch launcher failed on the Unicode workspace path and the default Log4j include could not resolve the Unicode URL. The direct Java entry point and standalone logging configuration restored the workflow. A Windows Job Object bounds the launcher tree. Heap is 4 GiB, analysis CPU count is 4, file analysis limit is 120 seconds, decompilation limit is 30 seconds per function, and launcher deadline is 300 seconds. The heap setting covers Java heap memory. The export cap is 2 MiB.

Debug export entry points are incremental linker jump thunks. Each was resolved to the corresponding real code body. Debug body names beginning with `FUN_` are Ghidra's inferred names. Release bodies use the export names directly. Runtime/startup routines are included in the total discovered count and excluded from the four selected functions. Ghidra reports `__fastcall` for these x64 bodies. Its parameter storage lists RCX, EDX and R8 for the three-argument function. Inferred names and types remain separate from the source declaration.

| Function | Debug export → body RVA | Debug instructions / nodes / edges | Release body RVA | Release instructions / nodes / edges |
|---|---|---:|---|---:|
| lab_sum | 0x1041 → 0x1710 | 41 / 13 / 18 | 0x1180 | 23 / 9 / 12 |
| lab_grade | 0x104b → 0x17b0 | 17 / 8 / 10 | 0x1140 | 13 / 5 / 4 |
| lab_valid_tag | 0x1186 → 0x1800 | 48 / 10 / 16 | 0x11c0 | 18 / 8 / 12 |
| lab_evaluate | 0x1104 → 0x18c0 | 25 / 6 / 7 | 0x10f0 | 26 / 3 / 2 |

- `lab_sum` checks pointer and count, bounds values and follows a back edge in both CFGs. Debug exhibits separate comparisons against -100 and 100. Release computes value plus 100 and checks the result with an unsigned comparison. The Release C-like reconstruction displays a zero-count branch inside a guard that excludes zero.
- `lab_grade` reaches each authored result string based on the sentinel and threshold checks. Release contains `CMOVL RAX,RDX` for the final selection. Its CFG records two conditional control-flow edges compared with three in Debug.
- `lab_valid_tag` checks the successive prefix characters and one digit. Release combines the digit range into a subtraction/comparison pattern. The decompiler displays a wide/inferred result. The caller tests the low byte. The source return type is bool.
- `lab_evaluate` calls the tag check and sum in both builds. The Debug body makes a third direct call to `FUN_140001930` at the source adjustment site. Release uses `LEA ECX,[RAX + 0x5]` and `CMOVZ ECX,EDX`. This is consistent with the five-point helper being folded into the caller through inlining.
- The output format string and four classification strings have recorded static references. `LAB7` did not appear as a defined string among the exported candidates in either build. String export is limited to candidates actually recognized as data.

The C-like output reconstructs control flow and infers types. Static CFGs model the discovered flows. These data do not establish every runtime path. Addresses and hashes are specific to these binaries. See [all observed instruction and block records](../evidence/re/README.md).

## Integrity, acceptance and GUI

Original binaries and their staged copies retained SHA-256, size, modification time and object identity. Debug PDB and authored source signatures were unchanged. The workflow only opened the targets as static input and wrote separate project databases. OS-level network isolation was not verified. The optional debugger was not run.

R01, R02 and R03 passed on Windows through actual build and headless execution. See [commands, exit codes and regressions](test-report.md#part-08-validation-report) and [reproduction instructions](../education/re/guide.md). GUI evidence has a separate status in the test report.
