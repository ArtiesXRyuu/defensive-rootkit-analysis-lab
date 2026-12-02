# Threat model

Trust boundaries include CLI arguments, future fixture inputs, subprocesses and report destinations.

| Risk | Control | Current state | Validation |
|---|---|---|---|
| Untrusted input | Admit approved fixture types only | CLI accepts options only | Part 02 |
| Malformed metadata | Checked bounds and clear errors | Planned | Parts 02–03 |
| Path traversal | Resolve and enforce fixture containment | Workspace verified | Part 02 |
| Symlinks and junctions | Reject redirects at input and output | Workspace checked | Part 02 |
| Resource consumption | Bound time, memory and output | Planned | Parts 02 and 10 |
| Sensitive data | Synthetic inputs and local redacted output | Policy recorded | Parts 05 and 10 |
| Unsafe subprocesses | Fixed argument vectors, no shell, deadlines | Application starts none | Parts 02 and 10 |
| Supply chain | Trusted sources, reviewed hash locks | Strategy documented | Parts 06 and 10 |
| Incorrect detection | Labeled fixtures and FP/FN checks | Planned | Parts 06–07 |
| Evidence integrity | Read-only inputs, digest and provenance | Contract draft | Parts 04 and 09 |
| Historical content inclusion | Authored file allowlist and review | Policy recorded | Parts 01 and 12 |
| Unauthorized publication | Explicit authorization and history review | No local remote | Part 12 |

## Part 02 controls and residual risks

The native implementation enforces explicit root selection, handle-relative confinement, regular file and single-link checks, a fixed size ceiling, checked bounded reads, and controlled errors. Windows forbids reparsing during fixture root resolution and rejects inspected objects with reparse attributes. OneDrive fixture paths can be rejected. The Linux implementation remains unverified at runtime. Short reads are detected. A concurrent writer can still affect snapshot consistency where the operating system or existing mappings permit it. Use a dedicated fixture directory under operator control and an external process deadline. These controls do not attest to fixture provenance. The CLI emits only relative paths on success and fixed diagnostics on failure.

## Part 03 PE input

PE parsing checks signed-range offsets, declared header extents, machine/magic consistency, table length and each nonempty section raw range before use. Section names remain bounded and untrusted. Exact bytes are represented as hex and nonprintable display bytes are escaped. Supported format checks do not model every Windows loader rule. Only temporary benign fixtures are passed to the independent header tool. The Part 02 link-object evidence remains open.

## Part 04 integrity and IOC inputs

The native bridge preserves the Part 02 file safety policy and checks file identity, size, link count and mutation timestamps after streaming. Python requires a dedicated temporary namespace, fixed helper and strict JSON, enforces byte, artifact and indicator limits, and rejects ambiguous manifest scope and duplicate normalized identities. Error text omits supplied paths and file contents. The helper deadline is per request. A manifest is not a filesystem snapshot and synthetic provenance remains an operator assertion. The existing S02 runtime link tests remain open.

## Part 05 synthetic observations

Limit raw bytes, physical rows, CSV fields, nesting, record count and output size. Closed contracts and deterministic ordering prevent type coercion errors and reuse of event IDs. Context keys isolate host and session. Equal timestamps and incomplete process observations are exposed as uncertainty. Provenance flags are synthetic declarations and operators remain responsible for authorized origin. The native reader and S02 runtime validation status are unchanged.

## Part 06 rule and worker boundaries

Treat rule text as data. A narrow YARA-X source allowlist and a bounded safe YAML pass constrain input before using the installed engine API. The system rejects includes, imports, YAML tags, aliases, anchors and unsupported Sigma operators. The native reader controls all rule, metadata and evidence reads. Launch only the fixed local worker. Limit input, output, result counts and wall time. Avoid exposing scanned bytes or engine error text. The worker audit guard constrains Python APIs. OS-level containment for native dependencies and application-wide time limits are separate verification topics. A lab header and synthetic flags require operator-controlled provenance.

## Part 07 evidence validation

A case may contain conflicting or fabricated derived inputs. Recompute manifest diff, IOC matching, inventory and snapshot comparison. Check detection evidence and finding identities before allowing associations. Keep graph parents inside the case registry and bound the relationship counts. The reviewed T1014 metadata applies only to the combined synthetic rule. Deferring OS-level isolation is tracked in the platform backlog.

## Part 08 analysis inputs

Only locally built benign PE artifacts with verified build signatures and staged SHA-256 enter Ghidra. Pin, hash and inspect archive entries before extraction. Disable PDB analyzers for the run, avoid network symbol services and keep project output separate. A Windows Job Object bounds launched processes. Native OS-level network isolation remains an open validation item.

## Part 09 reporting and evidence boundaries

Reject paths outside the approved input and output namespaces, altered hashes, dangling references, conflicting IDs and case-scope changes. Escape report text and enforce an offline content policy. Check report hashes after writing and before treating a package as complete. Windows output directory handles and POSIX directory-relative opens reduce redirection risks. The output area is intended for local operator control. Synthetic history and matching digests do not establish acquisition authenticity.

## Part 10 limits and remaining threat checks

Untrusted fixture content is bounded by size and JSON depth. The supervisor limits subprocess lifetime and output. File access and report storage check actual link objects where supported. This host verified real junction and hardlink rejection in the native and report paths. Actual Windows symlink and operating-system outbound isolation checks remain blocked, along with Linux runtime security validation.
