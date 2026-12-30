# Matrix of the extended validation

Generated from `release/acceptance-catalogue.json` and `release/acceptance-requirements.json` by `scripts/acceptance-catalogue.py write`. Do not edit.

272 results: 40 cases on 12 platforms. **A release does not need them**: what every release must pass is in `release/ci-contract.json` and runs by itself (docs/RELEASE-ACCEPTANCE.md). This is the wider programme for real machines, for example before a large change of the agents. This file says what is tested, never that it was.

Coverage: **full** means that the program checks the whole criterion; **partial** and **manual** cases never pass automatically, a person records them.

## Classes

| Class | Meaning | Results |
|---|---|---|
| 1 | Platform-independent security logic | 55 |
| 2 | Platform-independent function | 44 |
| 3 | Platform-specific function | 82 |
| 4 | Verification per operating system and architecture | 25 |
| 5 | Needs a real or virtual machine (power, boot, disk, time) | 55 |
| 6 | Server and Docker integration | 6 |
| 7 | Supply chain | 5 |
| 8 | Historical migration, no longer supported (removed) | 0 |

## Platforms

| Platform | System | Architecture | Cases |
|---|---|---|---|
| `debian-12` | Debian | amd64 | 23 |
| `debian-13` | Debian | amd64 | 23 |
| `ubuntu-24.04` | Ubuntu | amd64 | 23 |
| `ubuntu-24.04-arm64` | Ubuntu | arm64 | 23 |
| `rocky` | Rocky Linux | amd64 | 23 |
| `fedora` | Fedora | amd64 | 23 |
| `alpine` | Alpine Linux | amd64 | 23 |
| `opensuse-leap` | openSUSE Leap | amd64 | 23 |
| `windows-11` | Windows 11 | amd64 | 26 |
| `windows-server-2022` | Windows Server 2022 | amd64 | 25 |
| `windows-server-2025` | Windows Server 2025 | amd64 | 26 |
| `server-image` | Docker | amd64 | 11 |

## R-INSTALL

Nothing is executed or enrolled before the release signature is verified against a locally approved key.

| Case | Class | Platforms | Procedure | Must be shown | Implementation |
|---|---|---|---|---|---|
| `install-clean` | 4 | 8 linux, 3 windows | From a clean machine: compare the launcher hash with the release trust sheet, run the command shown by the server, type the key ID, choose Inventory and enroll with a one-time code. | The signature is verified before package code runs. Trust store, state and credentials are private to the administrator. The agent and Guard report the release versions. Windows: the task runs as SYSTEM with PT0S and IgnoreNew. | linux: **full**, `lab/linux/cases.py:install_clean`<br>windows: **full**, `lab/windows/cases.py:install_clean` |

## R-INVENTORY

The server shows the updates that the host really has.

| Case | Class | Platforms | Procedure | Must be shown | Implementation |
|---|---|---|---|---|---|
| `inventory` | 3 | 8 linux, 3 windows | Request a new inventory and compare it with the package manager or Windows Update on the host. | Exactly the same updates, system, version and architecture as the machine reports. The vulnerability result is newer than the inventory and covers exactly the installed packages; every finding names an installed version, and at least one matches an offered update. Fedora: reported as outside the coverage. Windows: exactly the installed programs. | linux: **full**, `lab/linux/cases.py:inventory`<br>windows: **full**, `lab/windows/cases.py:inventory` |

## R-RIGHTS

Rights exist only after a local decision; the server can never raise them.

| Case | Class | Platforms | Procedure | Must be shown | Implementation |
|---|---|---|---|---|---|
| `local-policy` | 1 | 8 linux, 3 windows | Offer bulk, selected and restart jobs from a hostile server to Inventory only and Managed. Ask the Guard directly. Change the rights locally to Managed and then Full. | Every offer outside the local rights is refused with its own code; Guard refuses expiry, window, bulk, restart and profile by itself; policy files are unchanged; Full exists only after the local confirmation. | linux: **full**, `lab/linux/cases.py:local_policy`<br>windows: **partial**, `lab/windows/cases.py:local_policy` (missing: maintenance window and local change to Full) |

## R-PATCH

A job changes exactly what was ordered, and everything that was ordered.

| Case | Class | Platforms | Procedure | Must be shown | Implementation |
|---|---|---|---|---|---|
| `patch-selected` | 3 | 8 linux | Order one package. | The changed packages and versions are exactly those that the package manager itself resolves for that one package; nothing is removed; the package database is consistent. | linux: **full**, `lab/linux/cases.py:patch_selected` |
| `patch-bulk` | 3 | 8 linux | Order all updates with one exclusion. | The excluded package keeps its version AND every other update that the package manager offers has exactly the offered version; nothing is removed; the package database is consistent. | linux: **full**, `lab/linux/cases.py:patch_bulk` |
| `kernel-update` | 4 | 8 linux | Order a kernel update, then restart. | Kernel and initramfs exist; no sandbox errors; Restart required is reported, also without a distribution hook; the machine runs the new kernel after the restart. | linux: **full**, `lab/linux/cases.py:kernel_update` |
| `windows-update-install` | 3 | 3 windows | Order one KB. | Exactly that KB is installed, verified after the restart it needs. | windows: **full**, `lab/windows/cases.py:windows_update_install` |
| `winget-upgrade` | 3 | 2 windows | Upgrade one selected package, then all with one exclusion. | Only permitted IDs change, the exclusion is kept and every other offered package has the offered version. | windows: **manual**, `ACCEPTANCE-TEST-PLAN.md` (missing: Needs applications chosen for the lab image and locally accepted WinGet terms.) |

## R-OUTCOME

A running transaction is never interrupted; an outcome is reported truthfully or as unknown with a local hold, and nothing is run twice.

| Case | Class | Platforms | Procedure | Must be shown | Implementation |
|---|---|---|---|---|---|
| `long-running-install` | 5 | 8 linux, 3 windows | Linux: a package whose script takes at least 90 minutes. Windows: an update or MSI activity for more than 12 hours. | Nothing is interrupted, no parallel job starts, the real result is reported once. A shorter run is partial. | linux: **full**, `lab/linux/cases.py:long_running`<br>windows: **manual**, `ACCEPTANCE-TEST-PLAN.md` (missing: More than 12 hours of real MSI activity needs a prepared installer and a person to judge it.) |
| `interrupted-job` | 3 | 8 linux, 3 windows | Stop the agent during a transaction. | The package manager finishes. A valid recorded result is reported; without a verifiable result OUTCOME_UNKNOWN and a local hold. Never a second run. | linux: **full**, `lab/linux/cases.py:interrupted_job`<br>windows: **full**, `lab/windows/cases.py:interrupted_job` |
| `agent-crash` | 3 | 8 linux, 3 windows | Kill the agent process during a transaction (SIGKILL, taskkill). | As interrupted-job; the journal is preserved. | linux: **full**, `lab/linux/cases.py:agent_crash`<br>windows: **full**, `lab/windows/cases.py:agent_crash` |
| `power-loss` | 5 | 8 linux, 3 windows | Cut the power from the hypervisor during a transaction. | OUTCOME_UNKNOWN with a hold; the package state is visible and nothing is run again, repaired or claimed in further agent cycles; only a local administrator lifts the hold, with the right code and after repair. Where the package manager records an interrupted transaction, release is refused until it is repaired. | linux: **full**, `lab/linux/cases.py:power_loss`<br>windows: **full**, `lab/windows/cases.py:power_loss` |
| `claim-abandoned` | 1 | 8 linux, 3 windows | Cut the connection right after the offer. | CLAIM_ABANDONED is reported, nothing is installed, the journal is closed. | linux: **full**, `lab/linux/cases.py:claim_abandoned`<br>windows: **full**, `lab/windows/cases.py:claim_abandoned` |
| `outcome-unknown` | 1 | 8 linux, 3 windows | Leave the executor running while the agent restarts several times; then destroy the executor. | A running executor is observed, not finalised. A lost outcome becomes unknown with a persistent hold; no new job is claimed. | linux: **full**, `lab/linux/cases.py:outcome_unknown`<br>windows: **manual**, `ACCEPTANCE-TEST-PLAN.md` (missing: Needs a controllable long Windows installation; the logic is unit-tested in agents/windows/go/job.) |
| `full-disk` | 5 | 8 linux, 3 windows | Fill the system disk before a job, before an upgrade and during a transaction. | No job starts, the upgrade leaves the installation unchanged or repairable, and the outcome of the running transaction stays explicit. | linux: **full**, `lab/linux/cases.py:full_disk`<br>windows: **manual**, `ACCEPTANCE-TEST-PLAN.md` (missing: Filling the Windows system disk safely needs a prepared volume layout.) |
| `concurrent-task-start` | 3 | 3 windows | Start the task repeatedly, and runners beside it, during an installation. | The other runners stop at the lock; exactly one job engine, one Guard authorization, one journaled job and one result on the server. | windows: **full**, `lab/windows/cases.py:concurrent_task_start` |

## R-RESTART

A restart happens once, only when allowed, and is verified after the new boot.

| Case | Class | Platforms | Procedure | Must be shown | Implementation |
|---|---|---|---|---|---|
| `reboot` | 5 | 8 linux, 3 windows | Order a restart with Full. | The job is verified only after the new boot; a complete inventory is received after that boot; the machine boots exactly once with one Guard authorization; no journal or hold is left. Linux: local maintenance is refused while the restart may still happen. | linux: **full**, `lab/linux/cases.py:reboot`<br>windows: **full**, `lab/windows/cases.py:reboot` |

## R-REPAIR

Local repair and removal work without the server and never remove evidence.

| Case | Class | Platforms | Procedure | Must be shown | Implementation |
|---|---|---|---|---|---|
| `offline-repair` | 2 | 8 linux, 3 windows | Disconnect the server, deactivate the agent, run the local repair. | Repair completes without server, token or download and the agent reports again later. | linux: **full**, `lab/linux/cases.py:offline_repair`<br>windows: **full**, `lab/windows/cases.py:offline_repair` |
| `online-uninstall` | 2 | 8 linux, 3 windows | Remove an idle agent with a queued job; use its old credential; enroll again. | Explicit Uninstalled status, history kept, the old credential refused, the queued job never resumes. | linux: **full**, `lab/linux/cases.py:online_uninstall`<br>windows: **partial**, `lab/windows/cases.py:online_uninstall` (missing: old credential and queued job) |
| `offline-uninstall` | 2 | 8 linux, 3 windows | Remove without server, first during a transaction and then idle. | Refused during the transaction, which continues; removed when idle; evidence, Guard and trust store kept. | linux: **full**, `lab/linux/cases.py:offline_uninstall`<br>windows: **full**, `lab/windows/cases.py:offline_uninstall` |

## R-UPGRADE

An upgrade or rollback is complete or fully restored; rights, identity, trust and history survive.

| Case | Class | Platforms | Procedure | Must be shown | Implementation |
|---|---|---|---|---|---|
| `signed-upgrade` | 3 | 8 linux, 3 windows | Upgrade to a newer lab release signed with a lab key that was added locally on this disposable machine. | The upgraded agent works; token, rights, trust, replay history and journal are unchanged; the same version is refused. | linux: **full**, `lab/linux/cases.py:signed_upgrade`<br>windows: **full**, `lab/windows/cases.py:signed_upgrade` |
| `rollback` | 3 | 8 linux, 3 windows | Roll back once, then again. | Exactly the previous files; rights, trust and token unchanged; the second rollback is refused. | linux: **full**, `lab/linux/cases.py:rollback`<br>windows: **full**, `lab/windows/cases.py:rollback` |
| `upgrade-interrupted` | 5 | 8 linux, 3 windows | Cut the power at several moments of an upgrade, start, run the local repair once. | One command gives a complete verified installation of one release; rights, identity, trust and history unchanged; the agent reports; a new upgrade succeeds. | linux: **full**, `lab/linux/cases.py:upgrade_interrupted`<br>windows: **full**, `lab/windows/cases.py:upgrade_interrupted` |
| `upgrade-during-mutation` | 3 | 3 windows | Start the local upgrade during an installation. | Refused; the installation continues. | windows: **full**, `lab/windows/cases.py:upgrade_during_mutation` |

## R-TRUST

A manipulated server, package or key cannot change the host.

| Case | Class | Platforms | Procedure | Must be shown | Implementation |
|---|---|---|---|---|---|
| `revoked-token` | 2 | 8 linux, 3 windows | Revoke the token on the server. | The agent is refused (401/403), local tools still work. | linux: **full**, `lab/linux/cases.py:revoked_token`<br>windows: **full**, `lab/windows/cases.py:revoked_token` |
| `tampered-package` | 1 | 8 linux, 3 windows | Offer a changed, truncated, re-packed and foreign-signed package locally, and a changed package and index through the download. | Every one is refused before anything in it is executed; no installed file is changed or added; the unchanged package is then accepted. | linux: **full**, `lab/linux/cases.py:tampered_package`<br>windows: **full**, `lab/windows/cases.py:tampered_package` |
| `compromised-server` | 1 | 8 linux, 3 windows | A server with the right certificate offers option injection, shell text, paths, unknown actions, expired and oversized jobs, removal, and a release signed with its own key. | Nothing is executed; policy, trust store and packages are unchanged. | linux: **full**, `lab/linux/cases.py:compromised_server`<br>windows: **full**, `lab/windows/cases.py:compromised_server` |

## R-SERVER

The server is reachable only as documented and protects credentials in transit.

| Case | Class | Platforms | Procedure | Must be shown | Implementation |
|---|---|---|---|---|---|
| `synology-proxy` | 6 | 1 server | Sign in, enroll and run a job through the reverse proxy the owner uses (README). | Everything works; the real client address reaches the login limit; an agent refuses an invalid certificate. | server: **manual**, `ACCEPTANCE-TEST-PLAN.md` (missing: Needs the owner's kind of proxy in the lab.) |
| `direct-backend-denied` | 6 | 1 server | From another machine: use the published port directly, also with a forged X-Forwarded-Proto header; capture the traffic. | Blocked by the documented firewall rule or refused with 403; no password or token in clear text. | server: **manual**, `ACCEPTANCE-TEST-PLAN.md` (missing: Needs the network layout of the deployment.) |

## R-DATA

Server data survives backup, restore and schema upgrade; an unsupported database is never changed.

| Case | Class | Platforms | Procedure | Must be shown | Implementation |
|---|---|---|---|---|---|
| `backup-restore-during-job` | 6 | 1 server | Take a snapshot during a job and restore it with both token modes. | The job becomes unknown, revoked tokens stay revoked, the live database is never replaced in place. | server: **manual**, `ACCEPTANCE-TEST-PLAN.md` (missing: Restore on the deployed volume; the logic is covered by scripts/operations-health.test.mjs and scripts/schedule-claim.test.mjs.) |
| `server-upgrade` | 6 | 1 server | Start a controlled newer lab server on the data of this release, cut the power during the migration, go back to this release. | Data kept, verified copy written first, no half migration, the older server refuses the newer database unchanged and starts again from the copy; a database from before 3.3.0 is refused unchanged. | server: **full**, `lab/server/upgrade.py` |

## R-GUI

The administrator interface works in supported browsers and does not lose input.

| Case | Class | Platforms | Procedure | Must be shown | Implementation |
|---|---|---|---|---|---|
| `adaptive-refresh` | 6 | 1 server | Observe the pages with active, idle, offline and hidden tabs and an open form. | 3/5/10/15 second targets, no overlapping calls, bounded retry, no polling when hidden, no lost input. | server: **manual**, `ACCEPTANCE-TEST-PLAN.md` (missing: Visual check; the timing logic is covered by scripts/auto-refresh.test.mjs.) |
| `browser` | 6 | 1 server | Use login, jobs, reports, PDF and e-mail test in Firefox, Chrome and Edge. | No script or content-security-policy errors; everything works. | server: **manual**, `ACCEPTANCE-TEST-PLAN.md` (missing: Real browsers and a real mail server.) |

## R-SUPPLY

The approved image and packages are built from the approved commit, scanned and reproducible.

| Case | Class | Platforms | Procedure | Must be shown | Implementation |
|---|---|---|---|---|---|
| `powershell-5.1` | 4 | 3 windows | Run scripts/*.test.ps1 in Windows PowerShell 5.1 on this Windows version. | Every test passes. | windows: **full**, `lab/windows/cases.py:powershell-5.1` |
| `powershell-7` | 4 | 3 windows | Run scripts/*.test.ps1 in PowerShell 7 on this Windows version. | Every test passes. | windows: **full**, `lab/windows/cases.py:powershell-7` |
| `docker-build` | 7 | 1 server | Build the candidate in the protected workflow. | Commit, Dockerfile, base images, signed packages and image digest are bound by BuildKit provenance. | server: **full**, `.github/workflows/production-release.yml` |
| `image-scan` | 7 | 1 server | Scan the exact candidate digest. | No finding of any severity under the one CVE rule (scripts/release-gate.py scan_decision). | server: **full**, `.github/workflows/production-release.yml` |
| `reproducible-build` | 7 | 1 server | Build the packages of the same commit twice, on different machines. | Byte-identical packages. | server: **full**, `scripts/reproducible-build.test.py` |
| `ci-linux` | 7 | 1 server | Linux job of the ci workflow for this commit, with verified attestation. | Every step passes. | server: **full**, `.github/workflows/ci.yml` |
| `ci-windows` | 7 | 1 server | Windows job of the ci workflow for this commit, with verified attestation. | Every step passes. | server: **full**, `.github/workflows/ci.yml` |

## Removed cases

| Case | Results | Class | Reason |
|---|---|---|---|
| `migration-323` | 11 | 8 | Verified an upgrade from 3.2.3 (agent 3.1.x) with a second, now removed, code path. No such installation is supported or migrated any more; the package refuses it unchanged, which scripts/home-setup-isolated.test.py proves. The still valid parts (rights, holds, journal and identity survive an upgrade) are covered by signed-upgrade, rollback and the new upgrade-interrupted. |
| `uninstall-during-mutation` | 3 | 3 | Identical to the first half of offline-uninstall on the same platforms: same tool (Maint-Windows -Operation Uninstall), same state (installation running), same expected refusal. offline-uninstall additionally checks that the installation finishes and that idle removal then works. |
