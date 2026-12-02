# Content allowlist and exclusions

Allow newly authored, reviewed project configuration, native and Python source and tests, draft JSON schemas, and English documentation. Part 01 has no fixture files. Permit disposable local build output only under ignored `build/`. Exclude it from release and repository contents.

Exclude historical executable, library and object files, archives, private logs, memory images, real user data, credentials, tokens, keys, IDE state, virtual environments and caches. Reject links and unexpected reparse points. Review an explicit file inventory and run secret checks before staging or publication. Git ignore rules supplement this review.

A future benign fixture exception requires documented approval, provenance, usage rights, expected SHA-256 and test purpose for that path. Unverified or suspicious material has no exception.

## Part 02 additions

Allow the native core headers and sources, CMake changes, the C++ test driver and Python fixture generator under native/, the metadata schema and the linked technical records. The fixture generator itself is reviewed source. Its disposable files remain outside authored content. Require build output and test logs to stay under the ignored build/ tree. Keep any manually retained local fixture directories out of authored content, including fixtures/local/ and fixtures/tmp/.

## Part 03 additions

Allow the reviewed C++ PE metadata code, PE test harness, metadata schema, English technical records, and the source-only fixture project and zero-padding generator under tests/fixtures/pe/. Allow clean expectation and provenance JSON under tests/expected/. Keep generated educational executables, temporary inputs and tool transcripts out of publishable content. Store local build artifacts under ignored build/ or a disposable test directory.

## Part 04 additions

Allow the reviewed integrity and IOC modules, four versioned schemas, English guides, CLI and unit tests, and the project-authored JSON catalogs under fixtures/manifests/. The invalid and duplicate catalogs are deliberate benign validation fixtures. Keep generated baseline/current files, oversized test cases and transient JSON in dedicated temporary paths. Keep test/build transcripts under ignored build/.

## Part 05 additions

Allow the reviewed telemetry and inventory modules, the versioned event contracts, their tests, and the authored synthetic text fixtures and scenario inventory under fixtures/events/. Fixture labels are test expectations. Exclude collected logs, live inventory exports, temporary copies and generated outputs.

## Part 06 additions

Allow the reviewed detection Python package, six original source rules and their two sidecars, twelve authored classroom text files, the synthetic event stream and golden labels, the detection tests and schema, the Windows hash lock and the technical records for this Part. Keep generated normalized collections, manifests, error fixtures, wheel files, venv files and install or test evidence under ignored build paths or the dedicated temporary test area.

## Part 07 additions

Allow the reviewed correlation and mapping Python sources, versioned JSON contracts, thirty original synthetic cases, the split manifest, the reviewed MITRE metadata, tests and project documentation. Keep generated CLI outputs, source snapshots created during tests, test logs and temporary inputs outside authored content.

## Part 08 additions

Allow the original benign worksheet sources, tests, local automation, tool release metadata, guides, versioned PE fixture manifest and sanitized Ghidra JSON and vector graph. Exclude all downloaded archives and extracted third-party files, analyzed executables, import libraries, PDBs, Ghidra databases and unsanitized logs. Audit authorized project content separately from ignore patterns.

## Part 09 additions

Allow reviewed case, evidence, timeline and report modules, versioned contracts, authored scenario expectations, synthetic process tables and the sanitized example report pair. Keep staging copies, generated package indexes, unsanitized logs, binaries and all actual memory images outside publication content.

## Part 10 publication-candidate audit

Run the explicit text allowlist and targeted secret checks with `scripts/audit_validation_content.py --publication-only`. The full local mode also compares the SHA-256, size, modification time and identity of the initial approved inputs. It rejects link objects, unsafe types and oversize artifacts. Publishable reports live under `evidence/test-reports`. Local logs, executable builds, wheels, downloaded tool archives, memory images and private data remain excluded from publication. Git history and comprehensive secret scanning are separate release audit work.

## Part 11 presentation and demo artifacts

The two named binary exports allowed by the content audit are the independent classroom PPTX and the actual report screenshot. Both must satisfy explicit format and size checks. The documentation verifier separately opens the PPTX container and checks relationships, media, editable slide text and notes. The screenshot metadata has its own check. No other binary presentation artifact is included by the allowlist.

Part 11 preserves prior validation data and records current documentation evidence under the demo directory. The release gate remains closed. [Documentation results](documentation-inventory.md) · [Release readiness](release-readiness.md)
