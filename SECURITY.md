# Security policy

Use offline, unprivileged workflows with synthetic or approved benign inputs. Report concerns privately to the project owner through the channel agreed with them. Include the affected version and reproduction using benign fixtures. Remove credentials, private logs, historical samples and personal identifiers from reports.

See [laboratory safety](docs/laboratory-safety.md) and the [threat model](docs/threat-model.md).

Use the Part 02 metadata CLI only with a dedicated local fixture directory controlled by the operator. The native reader verifies file type, bounds and path confinement. The operator controls provenance and write access to the fixture directory. Set an external process deadline for automation. See the [platform and resource limits](docs/static-analysis.md).

For Part 03, use the same approved local fixture root and input policy as for Part 02. Keep the fixture directory under operator control and apply an external process deadline. PE results describe bounded header metadata and should not be used to decide if a file can safely be loaded or executed.

Part 04 uses a dedicated Part 04 subdirectory of the system temporary directory for approved fixture and JSON inputs. Keep baseline, current and record roots under operator control. Keep redirected output away from inputs. Treat a helper error or timeout as a failed read and discard interim data.

Part 05 uses the same controlled Part 04 input root. Stage only project-generated synthetic JSONL, CSV and snapshot data. Provenance labels cannot attest to origin. Treat missing, overlapping and simultaneous observations as uncertainty and keep outputs separate from source fixtures.

Part 06 stages rules and benign evidence in the dedicated Part 04 temporary-root namespace. Restrict YARA-X inputs to authored text fixtures and Sigma inputs to the normalized synthetic contract. Keep engine packages in the hash-verified isolated environment. The fixed detection worker uses bounded channels and timeouts, and blocks Python-level network and process-launch events. Preserve the S02 runtime backlog. See [supported rule and fixture constraints](docs/rule-support.md).

Part 07 accepts one explicit synthetic case through the existing native reader and resolves only inline case evidence. Keep case, host and session boundaries explicit. Invalid upstream references or conflicting derived documents fail validation. The mapping command recomputes the case result and uses fixed local taxonomy metadata.

Part 08 imports only the current provenance-checked Debug and Release worksheet builds. The Ghidra launcher uses a restricted local project and a bounded Windows process tree. Keep the verified tool archives, extracted tools, PDBs, raw logs and Ghidra project databases in the excluded output area.

Part 09 consumes only explicitly declared evidence through the native read-only fixture bridge. Verify source digests before interpreting a document and again after processing. Create reports in a separate pinned project directory, with exclusive files and a verified completion index. Keep advanced memory analysis behind the approved image and environment gate.

## Part 10 validation boundary

The CLI invocation has a 30-second monotonic deadline and bounded standard streams. Real NTFS junction and hardlink rejection passed for native input and forensic report storage. Actual symlink creation was blocked by Windows error 1314. Linux and independent OS-level network isolation checks remain open. The release gate is closed.
