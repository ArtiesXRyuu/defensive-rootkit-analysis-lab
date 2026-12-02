# Release checklist

| Check | Required evidence |
| --- | --- |
| Source and history | Allowlisted relative inventory, SHA-256 transfer and exact staged blob bytes, Git object integrity and comprehensive scanner results for accessible refs |
| Provenance and licensing | Benign fixture documentation, component license notices, lock hashes, validated CycloneDX 1.6 and separate user licensing decision |
| Windows and Linux | Clean build, installed CLI, tests, actual link objects, sanitizers and documented supported environment |
| Offline security | OS-level egress negative and normal runs in an authorized environment. Keep sandbox coverage distinct from a proven egress restriction. |
| Reproducibility | Clean checkout of the verified candidate SHA, exact version and demo report checks |
| Artifacts | Platform and architecture labels, source commit or explicit staged status, byte size, SHA-256 and smoke result |
| Repository delivery | Verified PRIVATE identity, authorized branch-only push, draft PR and actual CI tied to the commit |
| Final acceptance | L01, L02 and L03 requirements, prior validation gates, approved merge target and explicit final publication authorization |

Final gate **CLOSED**. Component checks and candidate delivery can proceed within the documented scope. [Readiness](release-readiness.md) · [Acceptance](../evidence/release/acceptance.json)

