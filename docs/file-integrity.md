# Part 04 File integrity

## Local execution

Build the same native core in `build/part04`. For a source checkout, set `PYTHONPATH` to the workspace `src` directory before invoking Python. Windows CLI operations use the fixed Release helper under `build/part04/native/Release/`. Debug is exercised by the native comparison test. Linux development uses a single-config native build, which has not been tested here. See the [test plan](test-plan.md#part-04).

Create a dedicated directory in the local system temporary directory with a name such as `defensive-lab-part04-demo`. It may contain separate `baseline`, `current` and `records` directories. Supply an absolute path to one of those roots and name each approved benign file relative to it. fixture_io checks the dedicated temporary namespace and passes the request to the native reader. The native bridge independently requires the namespace component and applies the existing handle-based path policy. There is no project folder, home or disk default.

```text
python -m defensive_lab hash --fixture-root <baseline-root> --file known.txt
python -m defensive_lab manifest-create --fixture-root <baseline-root> --file known.txt --file old.txt --manifest-id before --scope-id exercise --source course-fixtures --fixture-label baseline
python -m defensive_lab manifest-diff --record-root <records-root> --baseline baseline.json --current current.json
```

Output goes to stdout. If retaining records, direct the output to a new path outside the file inputs, then explicitly place the records to be compared in the dedicated record directory. Shell redirection and its overwrite behavior are controlled by the operator. The application opens inputs read-only and has no file output option.

## Reader and integrity checks

The existing C++ Reader enforces native root and file confinement and excludes unsupported objects, unsafe reparse or cloud attributes, linked files and redirects. Windows opens without write or delete sharing for the file. Linux uses its existing pinned-object implementation. Python uses the project's fixed native executable, an argument vector, shell disabled, and a bounded stream. No Python native bindings are used. The helper reports byte count followed by binary data. It checks identity, link count, size and mutation timestamps on the open object before and after reading. Python uses hashlib.sha256 in 64 KiB chunks and verifies the declared length, EOF and helper completion before returning a result.

Python standard library path checks provide policy and syntax validation. Native handle checks enforce filesystem boundaries. Output has no absolute paths. This model assumes an operator-controlled temporary directory and trusted prebuilt helper. It does not certify the origin of input bytes, freeze a directory across a multi-file inventory, or guarantee that all concurrent changes can be observed. The wrapper enforces eight seconds per helper process; there is no aggregate command deadline. S02 link-object regression tests remain open on this host.

| Limit | Value |
|---|---|
| File / chunk | 16 MiB / 64 KiB |
| UTF-8 relative path / component | 1,024 / 255 bytes |
| Artifacts / bytes hashed per manifest | 256 / 64 MiB |
| Manifest or catalog document | 1 MiB input and output |
| Diff or match JSON | 2 MiB output |

## Artifacts and deterministic diff

The artifact fields are artifact_id, relative_path, size_bytes, sha256, provenance and synthetic. Provenance repeats the manifest source and fixture label with a fixed synthetic fixture kind. The manifest also carries explicit manifest and scope IDs, tool/schema versions and its limitation. JSON input is strict UTF-8 with duplicate object keys, invalid constants and unknown fields rejected. Artifact sizes require true integers. Paths must be NFC and slash separated. Comparison and duplicate detection use a conservative Unicode NFC casefold identity on both platforms, rejecting case collisions within an inventory. The artifact ID is the lowercase SHA-256 of UTF-8 scope ID, a NUL separator and the normalized path, prefixed with artifact-. It identifies the scope and path, independent of content and filesystem object identity.

Comparable manifests share scope and source IDs. Changes are sorted within added, modified, removed and unchanged. Different hashes mark a modification. An equal digest accompanied by different sizes is an integrity contradiction, including across manifests. Results show previous and current digest and size where applicable. Case-only changes compare under the normalized identity. Other renames are represented as removal and addition. Timestamps do not affect the diff. A valid empty manifest is comparable. Generation requires at least one explicit path, and an unreadable input prevents a successful manifest.

Use the [manifest schema](../schemas/manifest.schema.json) and [diff schema](../schemas/manifest-diff.schema.json). ID derivation, relationships among provenance fields, normalized uniqueness, aggregate bytes and summary consistency are enforced by application code. Full Draft 2020-12 validation remains open.

Exit codes are 0 for success, 2 for usage, 3 for validation, scope, permissions and limits, 4 for I/O and stream errors, and 5 for internal errors. Diagnostics are fixed strings on stderr. See [recorded tests](test-report.md#part-04-validation-report).
