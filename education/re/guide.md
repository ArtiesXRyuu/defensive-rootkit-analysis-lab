# Static reverse engineering of the classroom worksheet

Reverse engineering examines an executable representation to infer how it behaves. Start with [pre-build expectations](benign_sample/tests/expectations.md). The sample uses fixed arithmetic and text comparisons. Build output contains the compiled instructions, constants, import/export information and optional debugging metadata. The corresponding C++ source gives the meaning of the original types, control structures and comments.

## Read the PE before opening the listing

The PE header records the AMD64 machine, image base, entry point RVA and section layout. The entry point RVA describes offset from the preferred base. A file offset addresses bytes on disk. Ghidra displays static virtual addresses based on the loader's image base. Execution can use a different address due to relocation. Compare [the native and DUMPBIN observations](../../evidence/re/pe-comparison.json) before interpreting the listing.

## Follow a function

Open the locally generated project, then locate the export `lab_sum`. In Debug, follow the export's jump to the actual analyzed body. In Release, the export and body have the same RVA. Find the input checks, the loop back edge and the return. Then compare `lab_grade` with the pre-build table of boundary values. A control-flow graph uses blocks of contiguous instructions and directed flow edges. A static graph is limited to flows the analysis modeled.

Inspect arguments and returns in the listing. On the Windows x64 sample, the disassembly provides register and stack cues. A decompiler's types and names are inferences. For example, its Release rendering of `lab_valid_tag` exposes a wider value while its caller tests only the low byte. Read the conditional edges, instructions and source behavior together.

The exported strings include the fixed format string and four classification labels. Their references locate actual code uses. The PDB exists for Debug. Both runs used named exports and resolved body listings with PDB analyzers disabled. The Release `lab_evaluate` body uses an immediate addition of five after the sum call and a conditional move for the sentinel. The Debug body has a third direct call where the source invokes the adjustment helper. These are examples of observed build differences.

## Reproduce the static workflow

Use Windows x64 with the recorded Visual Studio 18 toolchain, the project-local verified tools and the existing native PE reader. The fixed [tool lock](scripts/tool-releases.json) records official URLs, byte counts and SHA-256. Put the exact verified official ZIPs in the ignored `build/part08/tools` directory and run the extractor once per tool. Installation extracts bounded, checked ZIP entries into that area. Analysis writes its own project database and logs in a fresh output directory and leaves sample bytes unchanged.

```powershell
& $VerifiedPython -B education/re/scripts/install_archives.py jdk > build/part08/install-jdk.json
& $VerifiedPython -B education/re/scripts/install_archives.py ghidra > build/part08/install-ghidra.json
& $VerifiedPython -B education/re/scripts/workflow.py build
& $VerifiedPython -B education/re/scripts/workflow.py analyze canonical-a
& $VerifiedPython -B education/re/scripts/workflow.py analyze canonical-b
& build/part06/venv/Scripts/python.exe -B education/re/scripts/publish_evidence.py canonical-a canonical-b
& $VerifiedPython -B education/re/scripts/draw_cfg.py
& build/part06/venv/Scripts/python.exe -B -m unittest discover -s tests/re -v
```

For an existing checkout, reuse current built inputs and choose fresh analysis run IDs. Build provenance and publication files use exclusive creation. Generate new publication outputs in a fresh working copy or explicitly archive the old outputs first. Binary hashes can change on recompilation because of PE and linker metadata. Reanalysis stability was measured on identical binary bytes.

The local Ghidra launcher uses the verified release's Java entry point with an explicit JDK. The analysis script only reads a known imported static sample. It exports up to four selected functions, with bounded instructions, decompilation and JSON. Start with the [actual analysis records and graph](../../evidence/re/README.md) and the [technical result](../../docs/reverse-engineering-report.md).
