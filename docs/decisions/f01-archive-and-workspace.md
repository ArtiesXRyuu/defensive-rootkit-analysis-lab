# F01 archive preservation and workspace decision

The user explicitly revised the original mandatory F01 condition for the independent local laboratory. Development may start once F01.7 passes. F01.5 and the technical verification in F01.6 remain open, user-accepted and non-blocking for this scope.

| Control | Result | Evidence |
|---|---|---|
| F01.1 User authorization | PASS | Explicit Part 01 and controlled revision authorization. |
| F01.2 Local backup coverage | PASS | Prior comparison of six trees, 1,992 of 1,992 paths and sizes. |
| F01.3 Local SHA-256 integrity | PASS | Prior check returned 1,992 matches, zero mismatches and skips, exit 0. |
| F01.4 Separate file identity | PASS | Distinct NTFS file identities in the prior check. |
| F01.5 Independent storage and disaster recovery | NOT VERIFIED | Shared C: volume and OneDrive root. |
| F01.6 External backup confirmation | USER CONFIRMED / NOT VERIFIED | Google Drive backup existence confirmed by user. Technical coverage and integrity open. |
| F01.7 Safe independent workspace | PASS | Target initially absent. Strict Windows realpath matched the expected parent and target. The new empty target had no reparse flag. Known Microsoft Cloud tags were confined to the OneDrive and Desktop ancestors. |

The revised development gate passed. Historical preservation checks remain separately recorded.
