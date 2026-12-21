# Patchplan Home 3.3.0 RC4 – K33–K35

**Development candidate. NOT RELEASE-APPROVED.** Server 3.3.0, signed package release 3.2.2, Linux/Windows runtime 3.2.0, Guard 3.2.0, API 1. RC3 practical acceptance observations are historical evidence, not approval of RC4. The previous official baseline is unchanged.

## Changes

- K33: Windows root scheduled task lookup no longer sends an empty TaskPath or masks a failing scheduler/CIM provider as a missing task. Exact root task identity is matched after an unfiltered terminating query. Task settings normalization runs before transactional replacement, while channels are idle. Disabled tasks stay disabled; missing runtime/task combinations keep the existing repair/removal safeguards. Added mocked and native scheduler tests. Native tests register a unique disabled inert fixture and remove it in finally.
- K34: Agent management presents separate per-channel contact and runtime information, enrollment and revocation, installation, local maintenance and signed package downloads. Credentials and local removal are distinct. Offered package version is not proof of the installed package version. Enrollment and downloads are administrator-gated; local permissions remain read-only on the server. Closing the dialog clears its transient credential content.
- K35: Linux `sudo patchplan-home-maint menu` and Windows elevated `& 'C:\Program Files\Patchplan Home Guard\Maint-Windows.ps1' -Operation Menu`. Both require a local terminal and dispatch existing commands. They never provide confirmation bypass parameters or shell-evaluate user text. Upgrade/download, local ZIP verification and upgrade, rollback, repair, local hold status, removal and full removal are available. The menu closes after attempted mutation; reopening uses the currently installed tool. Windows channel selection is explicit. Upgrade/rollback affect both installed channels because the package and Guard are shared. Permission and token changes use the established local enrollment/cleanup procedure; hold release, trust rotation and interrupted-upgrade recovery retain their explicit CLI commands. No new dependencies.
- RC4 isolated lab workflows build and sign using the existing restricted lab key secret. Strict image and isolated reduced-kernel Synology derivative remain separate. Neither is release approved.

## Local verification

| Check | Result |
|---|---|
| Pinned 3.2.3 migration, signed fixture 3.2.2 to 3.2.3, same-version/downgrade refusal, rollback and offline recovery | PASS (isolated fixture; not native systemd or package manager) |
| Node suites | 135 passed, SMTP suite could not load (missing nodemailer in this environment) |
| K34 render and role/channel assertions | PASS |
| K35 Linux menu dispatch/confirmation refusal and Windows static adapter checks | PASS |
| Release gate, home build, online bootstrap, enrollment, uninstall receipt, Guard policy, migration test helpers, CI workflow, Windows task policy static checks, Docker build simulation | PASS |
| PowerShell structural balance, shared source checks, Synology overlay unit test | PASS |
| Reproducible build and Go release verification | BLOCKED: Go toolchain unavailable |
| Native Windows tests / PSScriptAnalyzer, actual Docker final image smoke, real browser interaction | NOT RUN locally; GitHub CI and host testing required |
| Strict server security boundary, agent executors, Guard runtime sources | Unchanged relative to RC3 |

## Practical menu observations

The operator reported that the RC3-to-RC4 Ubuntu agent upgrade and menu worked. On Windows, the package 3.2.2 menu opened successfully in both the Windows PowerShell 5.1 console and the PowerShell 7 console. The ISE host was rejected by the existing interactive-terminal check. This is expected: ISE is not supported by the interactive menu. The GUI and README now explicitly specify the supported consoles. These observations do not constitute full native acceptance or release approval.

## Required RC4 re-test

1. Merge/push the complete source tree to main (do not replace sanitized Git history). Confirm every mandatory CI job, including migration and both PowerShell editions. The new native scheduler test must pass in both.
2. Run RC4 lab image (not release-approved) on the same successful main commit. Run RC4 Synology Lab only for the isolated DSM acceptance environment. Verify archive checksums, source commit, signing trust and image metadata before loading.
3. Strict host: fresh Windows Update registration; install WinGet alongside an existing Windows Update task (Ready and Disabled cases); install in reverse order; verify task state, local permissions, repair, reporting, and removal in each channel. Repeat native paths with Windows PowerShell 5.1 and PowerShell 7. Upgrade 3.2.1 to 3.2.2 with both channels installed and verify shared Guard pin, task identity, no duplicate tasks, correct retained disabled state, and subsequent repair. Do not remove active jobs to make tests pass.
4. Exercise GUI workflow as an administrator and a read-only role: channel selection, first enrollment, channel-specific removal receipt, re-enrollment, credential revocation, no enrollment/code exposure in background refresh, unavailable signed package state, separate downloads and local command guidance.
5. On each supported Linux platform and Windows, install the signed 3.2.2 package, open the interactive menu, test status, invalid input/cancel, repair while idle, verify a local ZIP (also tampered ZIP refusal), normal uninstall and reinstall. Verify local confirmations remain required, Inventory-only patch/restart denials remain unchanged, and the menu refuses noninteractive execution. Use disposable test hosts for rollback/hold/full removal.
6. Re-run the remaining release acceptance plan, including native tests, build provenance, scanning, production signing and final gate. Green CI alone is not release approval. Legacy/Synology production policy is not implemented by RC4.

## Publication hygiene

The source archive is generated from tracked files only. Private signing keys, deployment settings, generated images, runtime data, credentials, local logs and Git metadata are not release inputs. Use only independently verified lab signing material in CI. The audit covers the locally retained sanitized history and this candidate; remote GitHub objects are not independently verified here.
