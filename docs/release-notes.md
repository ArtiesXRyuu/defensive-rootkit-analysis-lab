# Unreleased candidate notes

Application **0.1.0** is the tested version. **v1.0.0** is the target. The proposed branch name does not change the package version or create a tag. JSON schema versions follow their own contracts.

The laboratory combines bounded C++17 file and PE metadata with Python SHA-256, synthetic detection, scoped correlation and explainable forensic reporting. The native helper builds separately from the Python-only wheel. Use the [installation guide](installation.md) and [clean demo](../examples/README.md) with verified cached wheels.

Part 10 measured Python statements **68.47%**, Python branches **58.04%**, and Windows native lines **87.02%**. Its 39 synthetic observations had nine expected ambiguous outcomes and no false positives or false negatives among binary-eligible examples within each evaluation unit. Part 11 later changed only report presentation and verification and reran all 117 Python tests. The historical coverage and holdout values apply to the recorded Part 10 snapshot.

The release candidate preserves the 30-second public CLI deadline, file-root confinement, fixed helper, absent live endpoint collection and separate output directory. Actual Windows symlink, Linux runtime and OS-level egress controls require their own evidence. Optional advanced Volatility, debugger work and Ghidra GUI imagery remain tracked separately. The project licensing decision remains pending. See [readiness](release-readiness.md), [third-party licenses](references.md) and the [artifact record](../evidence/release/artifact-manifest.json).

