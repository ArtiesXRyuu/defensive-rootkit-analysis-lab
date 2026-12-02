# Classroom worksheet demo

The demo uses the authored correlation integration fixture generator. It materializes a benign PE header fixture and copies the synthetic memory observation schema example and local ATT&CK mapping. The independent reserved Part 07 cases remain outside this demo. The historical Part 08 Ghidra files have a distinct provenance chain and are presented separately.

Follow the [installation guide](../docs/installation.md). The runner uses the installed CLI from a separate working directory. Real commands produce manifest deltas, IOC and rule results, normalized events, scoped correlation, a UTC timeline and a verified JSON/HTML report. Controlled cases attempt a report overwrite, traverse outside the fixture, parse a non-PE file, change a report copy and supply an incorrect evidence hash. The [CLI reference](../docs/usage.md) shows the inputs and expected outcomes.

[Case summary](../evidence/demo/demo-summary.md) · [Installed CLI transcript](../evidence/demo/cli-transcript.txt) · [Validation](../evidence/demo/demo-validation.json)

