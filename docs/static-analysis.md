# Part 02 static analysis core

## Interface

```text
defensive-lab-native --help
defensive-lab-native --version
defensive-lab-native metadata --fixture-root <absolute-root> --file <relative-file>
```

Supply an explicit, dedicated, locally available fixture directory approved by the operator and a slash-separated relative file name such as `cases/benign.bin`. The root has no default. The operator approves provenance. The CLI verifies containment and file properties. The supplied relative spelling appears in the output and can differ from the stored filename case on Windows. Output is one UTF-8 JSON document on success. Redirect stdout to a file or pipe to preserve UTF-8 even with a legacy Windows console code page. The CLI accepts the two option pairs in either order.

## Modules and file handling

`path_policy` validates UTF-8, absolute root syntax, relative components and length. It rejects empty segments, dots used for navigation, absolute file paths, UNC and device syntax, alternate streams, backslashes in relative paths, disallowed characters and Windows device aliases. Input exceptions are classified in `error` and use fixed messages without private path interpolation.

`Reader` owns the platform state with RAII. Windows anchors path resolution at a fixed local NTFS volume root, comparing volume and file identifiers from the drive root and volume GUID handles. It resolves the fixture directory in one kernel call relative to the volume handle with reparsing forbidden. It then walks each component within that fixture directory using relative directory handles. It validates each opened object and holds the fixture root and nested directory handles without delete sharing. It opens the final file for read access with read-only sharing and a no-recall flag. File attributes, type, link count and size come from the opened object. Opened fixture objects with reparse, offline or recall attributes are rejected. The kernel is asked to reject redirections encountered while resolving the fixture root. Use a separate non-OneDrive fixture location when OneDrive ancestors carry Cloud tags.

The Linux backend is implemented for the Ubuntu target. It starts on a supported local filesystem and uses `openat2` with beneath, no symlink, no magic link and no cross-mount resolution for both the root and the file. It pins the final object with `O_PATH`, checks that it is a regular file with one link, then opens the pinned object read-only through the process's own descriptor directory in verified procfs. Device, inode, type, link count and size are checked again. A separate mount anywhere on the fixture path is rejected. Unsupported environments fail closed. Linux behavior is unverified on the current host.

The file handle used for validation remains the handle used to read. The reader rejects multiply linked files on both platforms. This design protects against reopening an attacker-selected replacement by name. Input must stay under operator control. In particular, the reader does not establish a filesystem snapshot, attest to source provenance or defend against privileged mutation. Concurrent edits can invalidate the measured size. An unexpected EOF produces a short-read diagnostic. Use a single caller per Reader instance.

## Limits and data

The default and hard maximum is 16 MiB to cover small teaching fixtures, including empty files. A single call can request up to 64 KiB. The shared reader checks the offset, checked offset plus length, and maximum before allocation. A zero-length read is valid at any offset through EOF, and a positive read at EOF is rejected. File size must be nonnegative and representable. Partial backend reads loop within the allocation. Zero progress with bytes remaining is classified as short read.

Paths are capped at 1,024 UTF-8 bytes with 255 bytes per component. JSON output is capped at 8,192 bytes including its newline. Metadata uses only the open and size operations. Synchronous OS calls have no application deadline. Use an eight-second external process deadline for local fixture requests. The test harness enforces eight seconds per child and CTest limits of 10 or 90 seconds per group. The native executable itself does not enforce a wall-clock deadline.

The [metadata schema](../schemas/file-metadata.schema.json) uses JSON Schema Draft 2020-12. Success fields are schema version, relative path, size in bytes, regular file type, completed analysis status, tool version, errors and limitations. The success errors array is empty. A timestamp or evidence identifier would require provenance supplied by a later caller. JSON serialization preserves valid UTF-8 and escapes quotes, backslashes and control bytes. Invalid Unicode is rejected. No runtime hashing or content classification occurs.

| Exit | stderr diagnostic codes |
|---:|---|
| 0 | Success prints JSON for metadata, or text for help/version. |
| 2 | INVALID_ARGUMENTS |
| 3 | INVALID_FIXTURE_ROOT, PATH_OUTSIDE_ROOT, UNSUPPORTED_FILE_TYPE, UNSAFE_PATH, FILE_NOT_FOUND, ACCESS_DENIED, FILE_TOO_LARGE, INVALID_ENCODING |
| 4 | INVALID_OFFSET, INTEGER_OVERFLOW, OUT_OF_BOUNDS_READ, SHORT_READ, IO_ERROR |
| 5 | INTERNAL_ERROR |

Validation and input errors precede stdout serialization. A failure in the output transport itself can interrupt delivery, so callers should check the exit status and parse the complete document.

## Validation and Part 03 boundary

CTest exercises arithmetic, real file reads, simulated partial transfers and short EOF, restricted paths, serialization, CLI behavior and file integrity. The Python harness generates only deterministic benign bytes in private temporary directories, snapshots SHA-256, size, last-write time and identity around successful and rejected invocations and removes the temporary fixtures after checks. See [test evidence](test-report.md).

Part 03 can reuse `Reader::size()` and `Reader::read(offset, length)`. The parser should impose its own semantic field limits and preserve the path policy. The current contract reports generic metadata only.

For the deferred Ubuntu validation, use a dedicated temp location on the local root filesystem and the available Python 3.12 interpreter. For GCC or Clang with ASan and UBSan:

```sh
cmake -S . -B build/part02-linux -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" \
  -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"
cmake --build build/part02-linux
ctest --test-dir build/part02-linux --output-on-failure
```

Repeat without sanitizers in a separate Release build. Track both runs in Part 10. The CMake 3.20 lower bound remains unverified.

OS references: [Windows object attributes](https://learn.microsoft.com/en-us/windows/win32/api/ntdef/ns-ntdef-_object_attributes) and [Linux openat2](https://man7.org/linux/man-pages/man2/openat2.2.html).
