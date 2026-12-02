# Part 09 synthetic memory education

Memory forensics examines captured volatile evidence in appropriate authorized environments. The classroom exercise reads small synthetic JSON process and artifact tables authored independently for one host and session. The observations represent fictional snapshots and carry stable observation IDs, host/session scope, observation time, PID, parent ID, process instance, classroom process name and documented artifact references.

Compare instance IDs within scope before associating PIDs. An absent record can reflect a coverage difference. A repeated PID with distinct instances at distinct times illustrates PID reuse. Missing instance identifiers and same-time identity disagreements remain ambiguous. A changed artifact reference on the same instance describes a difference between observations. These outcomes do not imply a hidden process or rootkit.

Stage [the fictional data](../fixtures/forensics/memory/observations.json) inside a dedicated Part 04 fixture root and run the local command:

```powershell
& $py -B -m defensive_lab memory-education --fixture-root $root --file memory.json
```

The expected exercise covers agreement, left-only and right-only observations, PID reuse, artifact disagreement and ambiguity. It does not process RAM images, access live systems or generate Volatility results.

## Advanced analysis gate

The plan names Volatility 3 **2.28.2**. The tool provides a framework for processing supported memory images and resolving OS structures using matching symbols. Volatility advanced analysis is **BLOCKED** and actual execution is **NOT RUN**. This exercise has no approved benign memory image, verified image rights and provenance, sensitive-data assurance, approved isolated analysis environment or confirmed matching OS and offline symbol metadata. The candidate package was kept outside the application dependencies and was not installed. [Volatility 3 release 2.28.2](https://github.com/volatilityfoundation/volatility3/releases/tag/v2.28.2) · [Volatility 3 documentation](https://volatility3.readthedocs.io/)

Synthetic education is verified separately in the [Part 09 test report](test-report.md#part-09-validation-report).
