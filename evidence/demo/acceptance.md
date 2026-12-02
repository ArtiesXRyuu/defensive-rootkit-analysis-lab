# Part 11 acceptance

| Criterion | Result | Method and expected behavior | Observation and exit |
| --- | --- | --- | --- |
| G01 Reproducible documented demo | PASS on Windows. Linux BLOCKED / NOT RUN. | Run `scripts/demo.ps1` on allowlisted source with verified cached wheels and use the installed CLI outside the source tree. | Fresh MSVC Release build, CPython 3.12.16 venv, offline hash-locked dependencies, built wheel and fixed installed helper. Wrapper exit 0. The run logged 31 invocations, including 24 distinct successful documentation examples and five intended exit-3 outcomes. |
| G02 JSON/HTML consistency and safety | PASS | Generate two packages, compare canonical content, parse report tables, verify the report and alter one disposable copy. | Six finding identities, severities and confidence values match. Fourteen evidence IDs and the 12 timed and 15 untimed observations match. T1014 and memory status match. Escaping and absence of external resource loads passed. Report verification exit 0. Tamper detection exit 3. Legacy Part 09 package verifies with exit 0. |
| G03 Evidence-backed academic and career documentation | PASS | Compare metrics with preserved evidence, evaluate the package, render the saved PPTX and verify notes and references. | Editable 18-slide EN PPTX and 18 native TR notes. Render and structural inspection passed. Forty interview questions, six CV/portfolio formats in each language and 12 mapped claim records. The ten-slide historical work is protected under the existing controls. |

The clean install console record remains under the ignored build directory. The current [execution transcript](cli-transcript.txt), [demo verification](demo-validation.json), [documentation tests](documentation-validation.json), and [content audit](publication-audit.json) are sanitized. The genuine [Edge report capture](screenshots/report-overview.png) was inspected at 1440 × 1080. Original inputs were read-only for analysis and the runner tracked SHA-256 at first use and after processing.

The Part 11 decision does not change the [Part 10 acceptance matrix](../test-reports/validation-matrix.json). V01, V02 and S02 remain BLOCKED. V03 remains PASS. Release gate CLOSED. Part 12 requires separate authorization.

