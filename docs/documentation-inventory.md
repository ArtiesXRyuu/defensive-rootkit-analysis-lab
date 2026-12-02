# Part 11 documentation audit

The [per-file inventory](documentation-inventory.json) records each document's purpose, current relevance, referenced commands and versions, local schema and evidence links, and maintenance disposition. Current installation, usage and architecture guides supersede dated instructions in the preserved Part 01–10 records.

| Area | Finding | Resolution |
| --- | --- | --- |
| Entry points and setup | Earlier guides focused on the source checkout. | Added an offline clean install guide and launched the installed wheel from an empty working directory. |
| Architecture | Some component paragraphs still described completed integrations as future work. | Updated current component relationships and added nine editable flow diagrams. |
| Data contracts | Active schemas and archived drafts coexisted. | Documented actual schema versions and verified 16 complete objects with negative cases. |
| Report parity | Part 09 HTML showed finding severity and omitted the confidence value that JSON already carried. | New HTML includes confidence. Both legacy and new HTML encodings remain verifiable against the corresponding canonical model. |
| Historical evidence | Part 10 validation numbers required traceable denominators and statuses. | Cross-checked historical results against preserved machine evidence. The 289-candidate number belongs to the Part 10 scope. Part 11 records its own publication count. |
| Platform claims | Configured CI and intended Linux support require independent runtime proof. | Windows results and Linux/hosted statuses are separated in the current release readiness page. |

Part 11 did not rerun the frozen holdout. The exact Part 10 renderer and reporting files were preserved in the private validation snapshot. The two current report-only edits have separate regression evidence. Earlier Ghidra and forensic publications are preserved. The historical ten-slide presentation remains governed by the existing source-protection records. Part 11 did not reopen it or perform a new independent hash audit of that presentation.

[Documentation validation](../evidence/demo/documentation-validation.json) · [Claim-to-evidence matrix](claim-evidence-matrix.md) · [Acceptance](../evidence/demo/acceptance.md)

