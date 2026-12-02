# Part 03 PE metadata analysis

## CLI

```text
defensive-lab-native pe-metadata --fixture-root <approved-local-root> --file <relative-fixture>
```

The native metadata command uses the Part 02 path policy and read-only Reader. The fixture root must be dedicated, explicitly approved, local and under operator control. On Windows use a regular local NTFS path outside OneDrive if its ancestors carry Cloud tags. The existing help, version and basic metadata commands remain available.

A successful PE request writes one UTF-8 JSON document. A failure writes a fixed diagnostic to stderr. Exit 2 is usage, 3 input path or resource restriction, 4 read or I/O error, 5 internal error and 6 PE format or PE-specific resource error. Existing exit codes retain their meanings.

| PE diagnostic | Meaning |
|---|---|
| PE_TRUNCATED_DOS / PE_DOS_SIGNATURE | The 64-byte DOS header or its MZ signature is invalid. |
| PE_INVALID_OFFSET / PE_MISSING_SIGNATURE / PE_SIGNATURE | e_lfanew is inside the DOS header, negative or beyond the file, or the PE signature is incomplete or incorrect. |
| PE_TRUNCATED_COFF | The 20-byte COFF header does not fit. |
| PE_UNSUPPORTED_MACHINE / PE_UNSUPPORTED_FORMAT | Machine or optional magic is outside the supported subset. |
| PE_OPTIONAL_HEADER / PE_TRUNCATED_OPTIONAL | The declared optional header is too short or does not fit. |
| PE_INCONSISTENT_HEADERS | Machine and magic disagree, or SizeOfHeaders does not cover the section table within the file. |
| PE_SECTION_COUNT / PE_TRUNCATED_SECTIONS / PE_RAW_RANGE | Unsupported count, incomplete table, or nonempty raw range outside the file. |
| PE_RESOURCE_LIMIT | The PE result exceeds the documented metadata budget. |

## Format and bounds

The parser reads DOS MZ and signed-range e_lfanew, then the PE signature, 20-byte COFF header, the selected optional fields and the fixed-width section table. It decodes little-endian integers from checked byte ranges without depending on compiler or Windows structure packing. Supported image pairs are I386 (0x014c) with PE32 (0x010b) and AMD64 (0x8664) with PE32+ (0x020b). Unsupported machine and magic values have distinct diagnostics. This metadata subset accepts 1–96 sections.

The COFF size controls the optional-header access and the section table offset. The fixed part has a minimum declared extent of 96 bytes for PE32 and 112 for PE32+. The parser reads at most 70 bytes of those fields to reach the subsystem. It reports machine, section count, raw timestamp, characteristics, optional size, entry point RVA, image base, alignments, image/header sizes and subsystem. Timestamps are raw data, including reproducible-build stamps. A zero entry point and zero-length section data are accepted.

The section table uses 40 bytes per row. Count and byte ranges are checked before reading the table. Nonempty raw ranges are bounded against the file and section contents are left unread. Metadata includes virtual size/address, raw size/offset, and characteristics. Section names are the complete eight-byte field in hexadecimal plus a display name ending at the first NUL, or after all eight bytes. Printable ASCII is retained with backslashes escaped as byte labels. Other bytes are represented as \xNN, so control bytes and invalid UTF-8 stay unambiguous. The 64-bit image base is a 16-digit hexadecimal string.

The [Draft 2020-12 schema](../schemas/pe-metadata.schema.json) specifies the fields and ranges. The result array is built from the parsed section rows and its count is checked by tests. The JSON budget is 32 KiB to accommodate up to 96 sections, while basic metadata retains 8 KiB. Part 02 limits remain 16 MiB per file, 64 KiB per read and 1,024 UTF-8 bytes per path. The section table read is at most 3,840 bytes. Test processes have an eight-second external limit, and application deadline enforcement remains in the Part 10 backlog.

## Fixtures and independent comparison

The [fixture source](../tests/fixtures/pe/example.cpp) performs basic arithmetic. The fixture CMake project produces Win32 and x64 Release samples under the ignored build tree, with the MSVC reproducible link option. The harness copies those educational files into its private temporary directory and invokes the native parser and DUMPBIN /HEADERS. It compares the reported fields and section rows after normalizing hexadecimal values to integers, except for the lossless image base display. Before/after checks include SHA-256, size, last-write timestamp and file identity. The fixtures are used exclusively for static inspection.

The [synthetic fixture generator](../tests/fixtures/pe/synthetic.py) produces deterministic header-only bytes and zero padding. The test matrix uses fixture filenames as IDs. It covers both formats, zero raw size, a full-width label, abnormal name bytes, the 96-section limit and malformed ranges. [Synthetic expectations](../tests/expected/pe-synthetic.json) are separate from the DUMPBIN evidence. [Test results](test-report.md#part-03-validation-report) record tool versions, observations and limitations.

Metadata describes declarations in the input bytes. It gives no verdict on execution, loading, authenticity or safety. Alignments and virtual extents are descriptive, and the parser leaves data directories and RVA mapping to other scopes. Concurrent writes and application deadline enforcement remain operator and orchestration concerns. The supported Windows and Linux path constraints are in [the static analysis guide](static-analysis.md).

Reference: [Microsoft PE/COFF format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).
