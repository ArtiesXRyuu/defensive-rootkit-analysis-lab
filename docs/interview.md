# Technical interview preparation

Describe the project as AI-assisted development. Discuss the design decisions you can explain, the trade-offs you reviewed, and the test evidence you can reproduce. Attribute implementation and validation work accurately.

## C++ systems programming

### 1. Why use RAII around native handles?

Bind handle lifetime to object lifetime, including exception or early-return paths. The native reader confines acquisition and closes handles after bounded reads. [Implementation and evidence](static-analysis.md)

### 2. How does read-only access affect evidence?

It limits application privileges and avoids direct writes through the evidence handle. The lab compares SHA-256 around processing. Read-only access alone cannot prevent another process from changing a file. [Implementation and evidence](static-analysis.md)

### 3. Why enforce path confinement using handles?

A string prefix alone can miss a linked or replaced filesystem object. The reader validates fixture roots and rejects unsafe link objects. Windows symlink execution remains blocked by 1314. [Implementation and evidence](static-analysis.md)

### 4. How do you avoid integer overflow in a parser?

Validate a span before adding offsets or multiplying table widths. The PE parser checks ranges and section limits. Synthetic boundary cases run through CTest. [Implementation and evidence](static-analysis.md)

### 5. What is a bounded read?

A read that checks both the requested span and the maximum permitted data. The native transfer exposes a length-prefixed record and Python enforces the count again. [Implementation and evidence](static-analysis.md)

### 6. How do you represent native error outcomes?

Use a small documented status and diagnostic vocabulary. The Python bridge maps expected helper errors to controlled exits and discards untrusted diagnostic text. [Implementation and evidence](static-analysis.md)

## PE and reverse engineering

### 7. How do you find PE headers?

Read the DOS header first and validate the offset to the PE signature. The synthetic tests include truncation, missing signatures and out-of-range offsets. [Implementation and evidence](reverse-engineering-report.md)

### 8. How does an RVA differ from a file offset?

An RVA identifies an address relative to the image load base. A file offset identifies byte position on disk. Section ranges determine whether a requested RVA has file-backed bytes. [Implementation and evidence](reverse-engineering-report.md)

### 9. How do PE32 and PE32+ differ?

The optional-header layout and address field widths differ. CTest validates both shapes and compares benign compiled fixtures with DUMPBIN. [Implementation and evidence](reverse-engineering-report.md)

### 10. Why compare Debug and Release?

Compiler, debugger and linker choices alter the emitted artifact and available metadata. The Part 08 binaries measured 54,784 and 11,776 bytes. Size alone cannot isolate optimization effects. [Implementation and evidence](reverse-engineering-report.md)

### 11. How does disassembly differ from decompilation?

Disassembly describes machine instructions. Decompilation reconstructs a higher-level interpretation. The verified Ghidra results show selected listings and reconstructed C, with original C++ kept as a separate source reference. [Implementation and evidence](reverse-engineering-report.md)

### 12. What does a CFG show?

Nodes represent basic blocks and edges represent possible control transfers. The four selected functions totaled 37 Debug and 25 Release blocks. Those totals describe only the selected functions. [Implementation and evidence](reverse-engineering-report.md)

## Python integration

### 13. Where should the native/Python trust boundary sit?

Use fixed executables, explicit arguments, bounded output and contract validation. The metadata bridge rejects malformed output before analysis consumes it. [Implementation and evidence](architecture.md)

### 14. Why use JSON Schema and semantic checks?

A schema validates structure. Semantic checks resolve identity, scope and digest relationships. The forensic adapter verifies the referenced evidence graph and rejects conflicting sources. [Implementation and evidence](architecture.md)

### 15. How do you map error codes?

Define stable command-line categories and preserve observable failure distinctions. Input rejection uses exit 3. Invalid arguments use exit 2. The usage guide lists observed diagnostics. [Implementation and evidence](architecture.md)

### 16. What makes timeout supervision effective?

Use an absolute deadline and clean up the supervised process tree. The 30-second cap was verified on Windows with a Job Object. A later Cloud POSIX process-group cleanup probe passed; full Linux acceptance remains open. See [release readiness](release-readiness.md). [Implementation and evidence](architecture.md)

### 17. How do you test deterministic serialization?

Compare canonical payloads from repeated runs and isolate runtime-only metadata. The demo compares repeated reports and checks the actual generated HTML against the renderer. [Implementation and evidence](architecture.md)

### 18. How is the installed wheel different from a source checkout?

Package resources resolve under the installed prefix and the native helper is provisioned separately. The clean demo installed the wheel and ran its console entry point outside the source tree. [Implementation and evidence](architecture.md)

## Defensive detection

### 19. What can a SHA-256 digest establish?

It establishes strong byte-equality evidence for the compared payloads. The case records declared hashes and verifies them again before output. Trust in provenance is independent. [Implementation and evidence](detection-methodology.md)

### 20. What does a synthetic IOC mean here?

It is a scoped lookup record with value, provenance and expiry. Exact SHA-256 matching is evaluated as of a declared UTC time. [Implementation and evidence](detection-methodology.md)

### 21. What is YARA-X used for?

It evaluates pattern conditions against explicit file data. The lab scans one selected benign file with a restricted fixture rule. A hit is a classroom result. [Implementation and evidence](detection-methodology.md)

### 22. What is Sigma used for?

It describes event detection conditions that can be validated and converted. pySigma handles rule parsing and the local evaluator deliberately supports a bounded subset. [Implementation and evidence](detection-methodology.md)

### 23. Why use synthetic telemetry?

It provides controlled inputs with known labels and makes observations reproducible. Events represent authored classroom activity, with no live endpoint acquisition. [Implementation and evidence](detection-methodology.md)

### 24. How do false positives and false negatives differ?

An FP flags an eligible negative. An FN misses an eligible positive. The frozen evaluation reports each unit separately and excludes expected ambiguity from the binary denominator. [Implementation and evidence](detection-methodology.md)

## Correlation and forensics

### 25. Why constrain a correlation window?

A bounded time window limits spurious relationships and keeps computation tractable. The project default is 300 seconds and supports an upper limit of 900 seconds. [Implementation and evidence](forensics-guide.md)

### 26. How do you handle reused PIDs?

Key a process instance by host, session and process start context. An overlapping lifecycle remains ambiguous rather than silently choosing an instance. [Implementation and evidence](forensics-guide.md)

### 27. What is evidence provenance?

It describes origins, acquisition context and relationships to derived records. Available evidence includes declared byte counts, hashes and source identifiers. [Implementation and evidence](forensics-guide.md)

### 28. How are references verified?

Reconcile typed IDs against a verified graph and enforce scope boundaries. Dangling, duplicated and cross-scope references produce a controlled rejection. [Implementation and evidence](forensics-guide.md)

### 29. How do you represent an untimed observation?

Retain it separately with a clear time type. The UTC timeline separates events, case metadata and untimed context. [Implementation and evidence](forensics-guide.md)

### 30. What separates observation from inference?

An observation records the traceable input. Inference explains a conclusion from that input. The report links both to evidence and preserves limitations. [Implementation and evidence](forensics-guide.md)

### 31. What does report verification cover?

Verify artifact hashes, validate the data model and regenerate its deterministic representation. The demo altered a disposable report copy. Verification rejected it with REPORT_HASH_MISMATCH. [Implementation and evidence](forensics-guide.md)

### 32. Why is T1014 educational context?

ATT&CK describes a technique taxonomy and its defensive implications. The mapping is attached to a verified classroom finding and does not establish actual host compromise. [Implementation and evidence](forensics-guide.md)

## Testing and DevSecOps

### 33. What differs between unit and integration testing?

Unit tests isolate functions. Integration tests exercise reachable components together. CTest and pytest cover the native and Python workflow, including CLI launches. [Implementation and evidence](evaluation.md)

### 34. What do ASan and UBSan check?

ASan instruments memory access. UBSan checks selected undefined operations. Windows MSVC ASan passed its executed suite. Linux UBSan remains blocked. [Implementation and evidence](evaluation.md)

### 35. What can branch coverage tell you?

It shows exercised decisions within measured code. Python branch coverage was 758 of 1,306. Native Windows measured lines only. [Implementation and evidence](evaluation.md)

### 36. Why separate a holdout from development?

Freeze labels and inputs to limit test-set tuning and make the estimate reproducible. Part 10 froze code, rules and case fingerprints before evaluating 39 observations. [Implementation and evidence](evaluation.md)

### 37. What does a dependency lock add?

It pins exact artifacts and lets the installer reject digest mismatches. Windows and Linux wheels were verified. Linux installation remains unexecuted. [Implementation and evidence](evaluation.md)

### 38. What does a CycloneDX SBOM capture?

It describes components and dependency relationships in a structured form. The project validated a CycloneDX 1.6 document for 53 Windows Python distributions. [Implementation and evidence](evaluation.md)

### 39. What do CI pinning and least privilege achieve?

They bound action revisions and workflow token privileges. The workflow uses full commit SHAs and contents read. Remote execution is pending. [Implementation and evidence](evaluation.md)

### 40. When does the release gate close?

Required platform or security evidence can block a release despite working features. V01/V02 and S02 are blocked, V03 passed, and the release gate remains closed. [Implementation and evidence](evaluation.md)

## 60-second introduction

I worked on an AI-assisted defensive security lab that processes approved classroom data offline. The C++17 reader bounds native file and PE access, and the Python CLI validates the outputs and combines synthetic evidence. I can demonstrate the link from a worksheet change through detection and correlation to a verified report. The Windows evidence includes clean builds and regression results. Linux runtime and remaining release checks are still open.

## Three-minute technical explanation

Spend 45 seconds on the fixture confinement and bounded native parser. Use the next minute to trace a SHA-256 match and one synthetic event from input through schema validation and correlation. Spend 45 seconds on provenance and report verification, including the controlled tampering example. End with the measured holdout scope and the difference between local validation and a release gate.

## Ten-minute architecture walkthrough

Use minutes 0–2 for the educational problem and trust boundary. In minutes 2–4, walk through the C++/Python interface. In minutes 4–6, demonstrate synthetic telemetry, rule evaluation and a scoped case. Use minutes 6–8 for the UTC report and the separately verified Ghidra artifacts. Reserve minutes 8–10 for tests, holdout limitations, and the outstanding release gate.

