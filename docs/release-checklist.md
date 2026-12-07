# Release checklist

| Check | Required evidence |
| --- | --- |
| Source and history | Allowlisted relative inventory, SHA-256 transfer and exact staged blob bytes, Git object integrity and comprehensive scanner results for accessible refs |
| Provenance and licensing | Benign fixture documentation, component license notices, lock hashes, validated CycloneDX 1.6 and separate user licensing decision |
| Windows and Linux | Clean build, installed CLI, tests, actual link objects, sanitizers and documented supported environment |
| Offline security | OS-level egress negative and normal runs in an authorized environment. Keep sandbox coverage distinct from a proven egress restriction. |
| Reproducibility | Clean checkout of the verified candidate SHA, exact version and demo report checks |
| Artifacts | Platform and architecture labels, source commit or explicit staged status, byte size, SHA-256 and smoke result |
| Repository delivery | Verified historical PRIVATE identity, authorized pushes, reviewed merge records and actual CI tied to the tested commit |
| Final acceptance | L01, L02 and L03 requirements, prior validation gates, approved merge target and explicit final publication authorization |

Historical private source delivery completed on 2026-12-02; the repository is now public; PRs #1–#3 merged. Final gate **CLOSED**: mandatory OS-level isolation and remaining formal acceptance are outstanding. No new development is scheduled. [Current readiness](release-readiness.md) · [Historical acceptance](../evidence/release/acceptance.json)

