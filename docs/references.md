# Technical references and licensing

Official pages checked on 2026-12-02. The version column distinguishes the project pin from moving documentation. The versioned classroom ATT&CK fixture is preserved as historical evidence. Part 11 independently confirmed the T1014 technique and MITRE catalog 20.1.

| Publisher | Official source | Version or date | Project use |
| --- | --- | --- | --- |
| Microsoft | [PE Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) | Living PE/COFF reference | Headers, offsets and PE32/PE32+ fields |
| Kitware | [CMake Reference](https://cmake.org/cmake/help/v3.20/) | 3.20 series | Build and CTest minimum |
| Python Software Foundation | [Python Documentation](https://docs.python.org/3.12/) | 3.12.16 | Primary test interpreter |
| JSON Schema | [Draft 2020-12](https://json-schema.org/draft/2020-12) | 16 June 2022 | Local contract vocabulary |
| VirusTotal | [YARA-X](https://virustotal.github.io/yara-x/) | Project pin 1.25.0 | Benign file pattern evaluation |
| SigmaHQ | [pySigma Documentation](https://sigmahq-pysigma.readthedocs.io/en/latest/) | Project pin 2.2.0 | Sigma validation and conversion |
| MITRE | [ATT&CK version history](https://attack.mitre.org/resources/versions/) | Enterprise 20.1 | Catalog provenance |
| MITRE | [Rootkit T1014](https://attack.mitre.org/techniques/T1014/) | Technique pinned in local fixture | Theoretical taxonomy and defensive context |
| NSA | [Ghidra 12.2 release](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build) | 12.2 | Headless classroom analysis |
| Eclipse Adoptium | [Eclipse Temurin](https://adoptium.net/temurin/) | Project pin 25.0.5.1+2 | Ghidra runtime |
| NIST | [Virus glossary](https://csrc.nist.gov/glossary/term/virus) | Living glossary | Replication terminology |
| NIST | [SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) | Revision 3 | Incident-response framing |
| NIST | [SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final) | SP 800-86 | Forensic process context |
| Volatility Foundation | [Volatility 3](https://volatility3.readthedocs.io/en/latest/) | Documentation checked | Optional prerequisites |
| pytest contributors | [pytest documentation](https://docs.pytest.org/en/stable/) | Project pin 9.2.0 | Regression discovery and reporting |
| Ned Batchelder and contributors | [Coverage.py](https://coverage.readthedocs.io/en/latest/) | 7.18.0 | Python statement and branch coverage |
| CycloneDX | [CycloneDX 1.6 JSON Reference](https://cyclonedx.org/docs/1.6/json/) | 1.6 | SBOM contract |
| GitHub | [GitHub-hosted runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) | Living documentation | Windows and Linux CI target selection |

## License inventory

The project's licensing and publication decision is pending. The local deliverable includes its [Python distribution license inventory](../evidence/test-reports/dependency-inventory.json), [external tool inventory](../evidence/test-reports/external-tools.json), and [CycloneDX SBOM](../evidence/test-reports/sbom.cdx.json). Review license terms and required notices for the exact artifacts proposed for distribution. Private visibility does not waive third-party terms. Tool archives, binaries, and original academic materials are excluded from the publication candidate.

