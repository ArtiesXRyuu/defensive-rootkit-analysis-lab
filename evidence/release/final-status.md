# Part 12 final status

Application **0.1.0** is delivered as an unreleased private candidate. **v1.0.0** is the target. The final release gate is **CLOSED**.

| Status | Result |
| --- | --- |
| Core development | IMPLEMENTED. Prior Part 10 and 11 results remain historical. |
| Private GitHub delivery | PASS. The existing repository remains PRIVATE. The local and remote release branch and existing open Draft PR #1 agree at `9fd278a39a432492d3ef0100452d883d74692925`. |
| Mandatory validation | BLOCKED. No hosted run could be confirmed for this exact SHA, and full link security and operating-system egress proof are outstanding. |
| Final release | NOT RUN. No merge, tag or GitHub Release. |

The preserved hosted runs demonstrate the original shell line-ending failure, the later five Ubuntu job passes, and the Windows Debug pass and Release fixture-root failure. New verification selects an ordinary fixed NTFS volume, exercises linked directories, and adds a separate Linux child cleanup plus isolation probe. The GitHub connector returned no run for the current head or synthetic PR merge SHA after rechecking the push and editing the existing draft. Do not apply previous hosted results to this exact SHA.

The clean Windows build and demo used the immediately preceding candidate with byte-identical build and demo inputs. The final fresh checkout matched all 362 Git blob identities. Gitleaks passed the candidate working files, staged content, changed blobs and accessible seven-commit history. The Windows wheel, source archive and separately built native helper were verified using [SHA-256 checksums](SHA256SUMS.txt).

- [Acceptance](acceptance.json)
- [Repository state](repository-state.json)
- [Source inventory](final-source-inventory.json)
- [Hosted CI history](ci-results.json)
- [Platform validation](platform-validation.json)
- [Secret scan](secret-scan-summary.json)
- [Git history](git-history-audit.json)
- [Artefacts](artifact-manifest.json)
- [Dependency check](dependency-summary.json) and [SBOM validation](sbom-validation.json)
- [Readiness](../../docs/release-readiness.md) and [handover](../../docs/project-handover.md)

Execution receipts issued after the last push are retained in the active workspace. They are separate from the immutable branch snapshot. The earliest published source manifest never contains ignored builds or acquisition artifacts.

