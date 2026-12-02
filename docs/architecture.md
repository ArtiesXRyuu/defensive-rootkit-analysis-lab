# Architecture

The C++17 CLI implements the read-only file metadata boundary in Part 02. Part 03 adds bounded PE/COFF metadata. Python implements hashing, manifests and synthetic IOC matching in Part 04. Part 05 adds synthetic event normalization, process inventory and independent snapshot comparison. Part 06 adds offline file and event detection. Part 01 implements the CLI options and errors. Both version commands use `src/defensive_lab/__init__.py` as their version source.

The components exchange versioned UTF-8 JSON over a CLI boundary. Reserve stdout for machine output and stderr for diagnostics. Use fixed argument vectors with time and output limits. Keep native bindings outside the design. See the [ADRs](adr/) and [active and archived contracts](report-schema.md).

The native static library separates path policy, platform reader backends, common read bounds, error classification and metadata serialization. The CLI owns argument parsing and output channels. The Python package continues to be a separate entry point. See the [Part 02 contract and architecture](static-analysis.md).

The PE parser uses the same Reader for every requested header range. It decodes little-endian fields and emits a separate schema through the native CLI. The Python harness generates fixtures and compares results with an independent static tool. See [PE analysis](pe-analysis.md).

Python contracts enforce bounded JSON, input schemas and deterministic output. The Part 04 Python layer streams approved bytes from the fixed native Reader subprocess and hashes them with hashlib. The protocol checks byte count and process completion, while the Reader maintains its file handle and samples object stability. No Python bindings are required. See [file integrity](file-integrity.md).

Part 05 separates strict normalization and artifact reference lookup from scoped process lifecycles and snapshot comparison. The pipeline uses the Part 04 read-only access and JSON interfaces. See [event model](event-model.md).

## Part 06 detection

The CLI sends securely read rule and fixture data to a fixed isolated Python worker through a bounded protocol. YARA-X compiles and scans byte data. pySigma provides the postprocessed AST that the local evaluator translates into a narrow predicate tree for a single normalized event. Shared result code produces deterministic positive Findings and evidence references. Correlation and reporting consume those typed results. See [rules and contracts](rule-support.md).

## Part 07 correlation

The correlation evidence module verifies and indexes scoped Part 04–06 records. The rule evaluator joins the keyed evidence, applies UTC windows and emits Finding 0.3.0. A separate offline command verifies the correlation result before adding educational ATT&CK metadata. See [correlation methodology](detection-methodology.md).

## Part 08 reverse engineering

The classroom worksheet builds as a standalone C++17 project. Reuse the native reader and PE parser for staged input integrity. A project-owned Java GhidraScript extracts bounded observations into JSON. A separate publication step validates artifact linkage, evidence schema, repeat-run consistency and content constraints.

## Part 09 forensic case pipeline

The evidence module registers and checks exact input bytes. The case and adapter modules validate typed references, prior schemas and source relationships. The UTC timeline implementation keeps missing times separate. JSON and HTML share a single report model. The report store writes and verifies an exclusive output package. Fictional process table comparison is a separate command. See the [workflow guide](forensics-guide.md).

## Part 10 runtime boundary

The Python console entry point supervises an isolated worker process with a monotonic deadline and separate capped streams. The worker launches the fixed C++ helper with an argument array. Native output is decoded as strict UTF-8 and validated against its local schema before it enters Python analysis. On Windows the worker is attached to a job before work starts. On Linux the worker starts in its own process group. The same absolute deadline is threaded through analysis operations.

## Current component map

| Boundary | Implementation | Evidence or further reading |
| --- | --- | --- |
| Native analysis | Reader backends pin read-only inputs. Path policy, checked spans and bounded buffers constrain file and PE parsing. | [Native design](static-analysis.md) · [PE checks](pe-analysis.md) |
| Orchestration | The CLI supervisor starts a bounded Python worker. The worker invokes the fixed helper, validates local JSON and derives hashes, manifests and IOC results. | [CLI examples](usage.md) |
| Telemetry and detection | Event normalization accepts authored JSONL and CSV. Process inventory and independent snapshots give distinct views. YARA-X works on files. pySigma parses the supported Sigma subset for the local evaluator. | [Event design](event-model.md) · [Rules](rule-support.md) |
| Correlation | Typed evidence, case scope, host/session, instance identity and UTC windows produce traceable findings and educational ATT&CK context. | [Correlation](detection-methodology.md) |
| Forensic reporting | The evidence graph binds source hashes and provenance to a case manifest, operation history and canonical UTC timeline. JSON and escaped HTML share a model. A separate report root uses exclusive creation and verification. | [Forensics](forensics-guide.md) · [Clean demo](../examples/README.md) |
| Education | The independently compiled Debug and Release worksheets have distinct Ghidra evidence. Memory education uses fictional tables. Advanced Volatility is optional and blocked. | [Ghidra evidence](reverse-engineering-report.md) · [Memory education](memory-education.md) |
| Delivery | CTest, pytest, security negatives, coverage, holdout and CycloneDX evidence record scoped results. The hosted workflow is unexecuted and the release gate is closed. | [Evaluation](evaluation.md) · [Release readiness](release-readiness.md) |

The Windows Job Object execution is verified. POSIX process group behavior still needs Linux runtime evidence. The public supervisor uses a 30-second deadline, 2 MiB stdout and 64 KiB stderr. The application uses approved local inputs and separate outputs. OS-level egress isolation remains unverified. [Editable diagrams](diagrams/flows.md)
