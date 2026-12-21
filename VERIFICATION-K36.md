# RC5 – full removal and ISE clarification (K36)

**NOT RELEASE-APPROVED.** Server 3.3.0; signed agent package 3.2.3; Linux runtime, Windows runtime and Guard components 3.2.0; API 1. The package increment is required for the local signed upgrade path. The historical server baseline 3.2.3 is a different version namespace.

## Finding and correction

A practical RC4 Linux test selected menu option 9, confirmed FULL, removed the runtime and received the server uninstall acknowledgement. Pin retirement failed because the protected temporary maintenance bundle did not include manifest.json. The maintenance command had already been removed, so the interactive menu could not be reopened. The same missing-manifest failure was reproduced in a disposable Linux chroot with the RC4 source.

RC5 copies the exact original manifest bytes after verifying the local approval and verifies the hashes of the maintenance scripts before removing the runtime. No agent credential or private signing material is copied into the maintenance bundle. The shared setup lock covers the verified removal/retirement transaction; offline repair and rollback use it too. Both the installed maintenance path and the independently verified ZIP path preflight retirement conflicts. An interrupted upgrade blocks removal until repaired. Failed destructive menu operations propagate their exit status. Guard, trust store, replay protection, local permission boundaries and uninstall receipt semantics are unchanged.

On Windows the existing full-removal path moves the complete shared Guard directory instead of performing Linux-style retirement with a copied manifest. RC5 checks for a known conflicting archive before removal of the last channel, rechecks whether either dedicated channel or its exact root scheduled task remains, and moves the protected directory only when both channels are absent. A post-removal failure explicitly reports that Guard retirement did not complete. Windows Update and WinGet remain independent. Existing deployment mutex and local confirmation are retained.

The GUI and README/compatibility documentation explicitly support the interactive menu in the elevated 64-bit Windows PowerShell 5.1 console and PowerShell 7 console, not Windows PowerShell ISE. The RC4 practical observation was that the two console hosts worked, while ISE was rejected. No interactive-host protection was removed.

## Local verification and limitations

| Check | Result |
|---|---|
| New Linux integration test against RC4 | FAIL as expected: missing temporary manifest after runtime removal |
| Fixed Linux full removal through CLI and real pseudo-terminal menu | PASS in disposable chroot; exact pins, approval, Guard binary, retained policy/trust/history; no active runtime or credential; no temporary copy |
| Linux negative cases | PASS in chroot: wrong confirmation, archive conflict including verified setup path, tampered manifest, interrupted upgrade, busy setup lock |
| Local RECOVER and CLEAN inventory re-enrollment | PASS in chroot with synthetic signed fixtures and replay evidence retained |
| Pinned 3.2.3 migration, verified upgrade, repair, rollback and policy protection | PASS in chroot |
| Signed package build, online/enrollment/receipt tests, local policy, build simulation, release gate and static CI checks | PASS locally |
| Node test suite | 136 PASS; SMTP test file could not load because nodemailer was unavailable locally. No new SMTP changes. Full CI is required. |
| Windows task-policy static checks and PowerShell structure | PASS (static only; 30 PowerShell files) |
| Windows full-removal fixture | Added to mandatory Windows CI in both PowerShell editions. It exercises production helper functions and real fixture directory moves; scheduler and ACL checks are isolated substitutes. Not executed locally. |
| Native Windows full removal, native Go toolchain builds, Docker final-image smoke | Not executed locally; required before approval |

The isolated Linux fixture uses synthetic keys and binaries. It is not a substitute for signed native package acceptance. Neither historical RC4 CI results nor previous native RC4 acceptance results are evidence of RC5 execution.

## Required RC5 acceptance

1. Preserve the existing repository history and run the complete CI workflow at the new main commit. Run the RC5 lab image workflow only after CI passes. The distinct Synology derivative continues to be isolated-test-only.
2. Upgrade installed RC4 packages to 3.2.3 using the existing trusted signing key and local maintenance flow. Confirm reported enrollment, local permissions, and ordinary patch and restart behavior have not changed.
3. On a disposable Linux host, select menu option 9, type FULL and confirm successful retirement, removal of the runtime and credential, retained protected history, and Uninstalled status when the server acknowledges the receipt. Confirm a fresh-code installation with RECOVER and CLEAN.
4. On a disposable Windows host with both channels, exercise Full removal of one channel in an elevated console. Confirm that the other keeps reporting, its task and local permissions remain unchanged, and shared Guard remains active. Remove the last channel, confirm retired Guard and both uninstall statuses, then re-enroll. Repeat with the opposite order and both supported PowerShell consoles. ISE is not part of the interactive acceptance matrix.
5. The strict image must retain every kernel boundary; the separate Synology lab derivative does not qualify as production evidence. The release gate and signing requirements remain unchanged.

Do not upload host-specific configurations, private release keys, tokens, private email addresses, or raw acceptance logs containing sensitive values to the repository.
