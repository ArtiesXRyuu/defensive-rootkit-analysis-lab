# Part 06 verified dependencies

The test environment uses a project-local Windows x64 venv in ignored `build/part06/venv`. The base executable is the bundled CPython 3.12.14 (Codex distribution) (AMD64, 64 bit, pip 26.2.2). The venv seeded pip 25.0.1. CPython 3.13 and an independent CPython installation were not exercised.

| Package | Verified release and wheel | Upstream and provenance |
|---|---|---|
| YARA-X | 1.25.0, `cp39-abi3-win_amd64`, Python >=3.9 | VirusTotal, tag `v1.25.0` at `ae2d36586f36726d268d634437ec23c701d941f2`. PyPI publishes a GitHub attestation for its release workflow. [PyPI](https://pypi.org/project/yara-x/1.25.0/) · [Release source](https://github.com/VirusTotal/yara-x/tree/v1.25.0) · [Python API](https://virustotal.github.io/yara-x/docs/api/python/) |
| pySigma | 2.2.0, universal `py3-none-any`, Python >=3.11,<4 | SigmaHQ, annotated tag `v2.2.0` with tag object `26533cd8fe03f060fd46cb65334fc273ae88e104`. PyPI publishes a GitHub attestation for its release workflow. [PyPI](https://pypi.org/project/pySigma/2.2.0/) · [Release source](https://github.com/SigmaHQ/pySigma/tree/v2.2.0) · [Sigma documentation](https://sigmahq.io/docs/) |
| PyYAML | 6.0.4, CPython 3.12 Windows x64 | Safe YAML prevalidation dependency, also required by pySigma. [PyPI](https://pypi.org/project/PyYAML/6.0.4/) |
| jsonschema | 4.26.0, universal wheel | Used only by the detection contract tests. [PyPI](https://pypi.org/project/jsonschema/4.26.0/) |

YARA-X uses the planned primary version. pySigma was selected after the 2.2.0 release metadata, Windows wheel resolution, imports and postprocessed condition APIs were verified. Classic YARA remains an unused alternative candidate. Neither analysis command needs to resolve an online package or rule.

The [Windows CPython 3.12 lock](../requirements/part06-windows-py312.lock) pins 22 distributions including transitive and test dependencies. Each selected wheel's SHA-256 was independently recomputed and matched its exact official PyPI release filename and digest. The wheel install used `--no-index --require-hashes`, and `pip check` reported no broken requirements. The wheel reports and official API data are retained locally under `build/part06` as `install.json`, `distribution-evidence.json`, `*-attestation.json`, and `tag-*.json`. PyPI provenance publication was checked. Independent signature verification was not performed. A query of PyPI release vulnerability fields found zero reported entries for the 22 distributions. A dedicated dependency/advisory scan remains in Part 10.

Official PyPI metadata lists a compatible Linux x86-64 `cp39-abi3-manylinux_2_28_x86_64` YARA-X wheel. pySigma itself is platform independent. Its native transitive distributions require a separate resolution and lock on the Linux target. The Windows lock is tested for CPython 3.12 x64 only.

## Reproduce the tested installation

Run using a verified Windows x64 CPython 3.12 executable from the project directory. The first pip command is for dependency acquisition. Installation and analysis operate offline.

```powershell
& $VerifiedPython -m venv build/part06/venv
$py = 'build/part06/venv/Scripts/python.exe'
$lock = 'requirements/part06-windows-py312.lock'
$wheels = 'build/part06/wheels'
& $py -m pip --isolated --disable-pip-version-check --no-cache-dir download --index-url https://pypi.org/simple --only-binary=:all: --require-hashes --dest $wheels -r $lock
& $py -m pip --isolated --disable-pip-version-check --no-cache-dir install --no-index --find-links $wheels --require-hashes -r $lock
& $py -m pip --isolated --disable-pip-version-check check
```

The base project can run Parts 01–05 through `PYTHONPATH=src` with no detection packages installed. Part 06 uses the explicit platform lock for dependency resolution rather than unrestricted project installation extras. Local wheels, installed dependency code, caches and build artifacts are excluded from repository content.

## License inventory

The following records summarize official wheel and upstream metadata and concern dependencies only.

| License | Locked distributions |
|---|---|
| BSD-3-Clause | yara-x, google-re2, idna, jinja2, markupsafe |
| BSD-2-Clause | jq |
| LGPL-2.1-only | pysigma |
| MPL-2.0 | certifi |
| Apache-2.0 | diskcache-community, requests, types-pyyaml |
| Apache-2.0 OR BSD-2-Clause | packaging |
| MIT | attrs, charset-normalizer, jsonschema, jsonschema-specifications, pyparsing, pyyaml, referencing, rpds-py, urllib3 |
| PSF-2.0 | typing-extensions |

YARA-X's license was checked from the [tagged upstream license](https://github.com/VirusTotal/yara-x/blob/v1.25.0/LICENSE). pySigma declares LGPL-2.1-only in the wheel and [upstream license](https://github.com/SigmaHQ/pySigma/blob/v2.2.0/LICENSE). Preserve applicable notices and license texts if dependencies are redistributed. Review LGPL source and relinking requirements and MPL-covered source requirements before a distribution containing dependent artifacts. The repository carries the project's authored rules and source with a dependency specification. Dependency licenses do not select the project's license.

## Part 08 tools

Verification date 2026-12-01 UTC. The two archives were fetched from official project release sources using HTTPS and installed by checked extraction into the ignored Part 08 area. Their actual SHA-256 matched the expected hash in the [pinned release metadata](../education/re/scripts/tool-releases.json).

| Tool | Release tag and archive | Bytes | Expected and matching actual SHA-256 | Signature |
|---|---|---:|---|---|
| Ghidra 12.2 | Ghidra_12.2_build, ghidra_12.2_PUBLIC_20261016.zip | 569712708 | `2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67` | Independent signature verification NOT VERIFIED. |
| Eclipse Temurin JDK 25.0.5.1+2 x64 Windows HotSpot | jdk-25.0.5.1+2, OpenJDK25U-jdk_x64_windows_hotspot_25.0.5.1_2.zip | 141295462 | `849d380ab0a64d9098e7d3a2de28beb73841c3b255c8284f019ccd8748c5eb5b` | Official detached signature is listed. Independent verification NOT VERIFIED. |

Ghidra declares a minimum JDK of 25. Its packaged license is Apache-2.0 with separate bundled component notices. The Temurin archive contains GPLv2 with the Classpath Exception where indicated, plus individual component notices. Retain applicable notices and review distribution obligations before redistributing tool binaries. These tool licenses leave the project's license decision open. [Ghidra release](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.2_build) · [Ghidra 12.2 requirements](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.2_build/GhidraDocs/GettingStarted.md) · [Temurin release](https://github.com/adoptium/temurin25-binaries/releases/tag/jdk-25.0.5.1%2B2)

Windows x64 runtime PASS for java, javac and Ghidra headless import, analysis and script output. Installation used no package manager or global environment modifications. Ubuntu runtime and OS-level network isolation are open. Distribution archives and third-party files are excluded from project content.

## Part 10 validation dependencies

The Windows validation lock adds pinned test, coverage, package build and advisory tooling to the Part 06 Windows analysis lock. Separate hash-pinned Linux x86-64 runtime and validation locks target CPython 3.12. Linux platform wheels were verified against PyPI metadata on Windows. The Linux installation and runtime checks remain pending. Offline build and verification use a local wheel cache. The [Windows license and dependency inventory](../evidence/test-reports/dependency-inventory.json) derives from installed wheel metadata and verified archive hashes. The PyPI advisory query covers that pinned environment. The [CycloneDX 1.6 SBOM](../evidence/test-reports/sbom.cdx.json) was checked using the bundled strict schema. Ghidra, Temurin and platform tools are listed separately in the [external tooling inventory](../evidence/test-reports/external-tools.json).
