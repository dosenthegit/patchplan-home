# Answer to the independent review of 3.3.0

> **Historical development record.** This report describes an earlier 3.3.0 work round, not the final release status or current mandatory acceptance procedure. See the [official release record](RELEASE-READINESS.md) and [current release procedure](../PRODUCTION-RELEASE.md). Original findings and results are preserved below.

A second round of corrections to G5–G8 is described in `CHANGE-REPORT.md`. Where the two differ, that one applies.

Every point was first tested as a claim. "Confirmed" means that the fault was reproduced or shown in the code before it was changed.

| Point | Finding | Result |
|---|---|---|
| G1 | Confirmed | Corrected |
| G2 | Confirmed | Corrected |
| G3 | Confirmed in part | Corrected; every class has a reason |
| G4 | Confirmed: the rollback copy was lost silently | Corrected on Linux and Windows |
| G5 | Confirmed: maintenance was allowed while the restart could still come. Four related faults | Corrected; Windows part not run on Windows |
| G6 | Confirmed as you described | Corrected |
| G7 | Confirmed | Corrected |
| G8 | Confirmed for all five cases | Corrected; Linux part run, Windows part not |

## G1. An observation belongs to one artifact set

**Fault:** a native log named commit and case only. Logs of two package sets built from one commit could be combined.

**Now:** each native log starts with commit, platform, case, release index digest, candidate manifest digest and one line per tested package and launcher. `observation_header` in `scripts/release-gate.py` is the only definition. The tools write it, and the gate computes it again from the approved release. `scripts/acceptance-evidence.py` and `scripts/native-acceptance.py` need `--packages` and `--candidate` and refuse to continue in a directory with observations of another set. Evidence schema is v3; v1 and v2 are refused. `LAB_REUSE` stops a formal run at once, in the harness and again in the lab.

**Tested in the lab too:** the server must distribute exactly the index under test, in formal runs the server must be the candidate image, and the installed manifest, agent and Guard must equal the bytes in the package. The first run after this change failed on this check because of an error in the lab's own request; that was corrected, not relaxed.

**Tests:** `release-gate.test.py` and `risk-release.test.py` (other index, other candidate, other package, missing header, mixed set, old schema).

## G2. A published package version is immutable

**Fault:** only the product version was compared. Product 3.3.1 could have contained packages called 3.3.0 with other contents.

**Now:** `release/published-packages.json` lists product version, package version and index digest. The gate refuses the same package version with another index digest, an older package version, and an entry that was removed or changed in Git history. Candidate and publication also compare with the GitHub releases that exist, so a forgotten entry is found. The ledger is empty: nothing of this generation is published.

**Limit:** someone who can rewrite `main` and delete GitHub releases can remove the history. That is what branch protection is for.

## G3. Risk classes

`docs/RISK-BASED-RELEASE.md` shows the reason for each class; it is generated from `release/risk-policy.json`.

| Was too narrow | Now |
|---|---|
| Reports, PDF, demo, export, central Trivy, sign-in, backup, server lock: server image only | Also Ubuntu 24.04 and Windows Server 2025, because this code runs in the process that answers agents |
| Node.js and Trivy references of the image | Compared as `server-runtime`: server image and the same two platforms |
| `home-https` | Everything: it carries the agent traffic |
| Dependencies | Everything |

Documentation, interface and configuration files still keep the evidence of the native platforms. Regression tests and the release chain cannot change a package, but a weaker test can hide a fault, so their digest counts as described there.

## G4. The rollback copy after an upgrade

**Fault:** between removing the marker and moving the backup to its final place, a power loss left a complete backup that the next cleaning removed. Rollback was then impossible and nothing said so.

**Now:** the copy is never removed before it has been put in place. `status` says that the step is unfinished, and `repair` or `rollback` completes it. `scripts/upgrade-recovery.test.py` stops at 60, 68 and 71 points and again during the recovery, and now also requires a verified rollback copy at the end of each.

## G5. Restarts

| Question | Answer |
|---|---|
| Time limit | **Fault.** Maintenance was refused for two minutes (Linux: three), but the engine itself waited ten, and Windows can delay a restart for much longer. Time no longer decides. Until a new boot is seen, upgrade, repair and removal are refused |
| After ten minutes | **Fault.** The server got `unknown`, but on Windows the host was free for a new job. Now `RESTART_NOT_OBSERVED` holds the host. A new boot lifts the hold by itself, also a late one. An administrator can release it; the tool first cancels a waiting restart (`shutdown /a`, `shutdown -c`) and keeps the hold if that fails |
| Locks | **Fault.** The two Windows channels have separate locks: a restart of one could interrupt an installation of the other. The engine now takes the other channel's journal lock while it asks, and an open restart is visible to both |
| Unknown outcome | **Fault on Linux.** A restart command that timed out was reported as failed, although it may have been accepted. It now stays open. On Windows, a failure *before* the request is now a clear refusal; only a request that may have reached Windows stays open |
| Repeated request | No fault found. The journal is written first and a restart is never asked for twice |
| Boot identity | Read by the engine itself (boot counter and monotonic uptime), no longer with two different methods |

**Tests:** `TestUnobservedRestartBlocksUntilBootOrRelease`, `TestUnobservedRestartHoldsHost`, `TestRestartIsRequestedAtMostOnce`, `scripts/windows-restart-worker.test.ps1`. The code for locks and registry on Windows is compiled and vetted only.

## G6. SQLite side files

**Fault:** reproduced. A read-only connection creates `-shm` beside a WAL database, and an empty `-wal`.

**Now:** identity and schema are read from an immutable connection, which creates nothing. If a log with content exists (after an unclean stop), that connection would not see it, so a temporary copy with its log is read and removed. A refused database keeps its bytes, its log and its folder exactly. `scripts/database.test.mjs` compares the folder before and after for foreign, old and newer databases, with and without a log; it fails with the previous code.

## G7. The lab tool

| Requirement | Now |
|---|---|
| Identity | One UUID, reported by the hypervisor before every operation and by the guest before the first command after every start |
| Snapshot | Must exist and have the same name, tag, bridge and UUID as the machine |
| Network | Only the lab bridge, no passed-through device, and the guest must fail to reach the listed addresses of your own network |
| SSH target | Pinned host key per machine; the configuration cannot switch it off |
| Locks | `--skiplock` is gone. A locked VM is refused |

`scripts/lab-driver.test.py` checks every refusal for every operation, with a simulated hypervisor and guest. In the real VM the check stopped the first run: the guest could reach an address on the list. The address was one that the sandbox network answers for everybody; another one is used here. No Proxmox was contacted.

## G8. Acceptance cases

| Case | Was not checked | Now |
|---|---|---|
| `patch-selected` | Which other packages may change | Exactly the packages and versions that the package manager itself resolves for this one |
| `reboot` | An inventory from before the restart was accepted (one hour of slack) | Inventory received after the boot, complete and equal to the local list; one boot; one authorization; maintenance refused while waiting |
| `tampered-package` | Re-packed archive, download path, added files | Five bad packages and two bad downloads; content, owner and mode of every file; a trap that shows execution; the good package is accepted afterwards |
| `concurrent-task-start` | A runner beside the task; more than "at least one" authorization | Four direct starts stop at the lock; exactly one engine, authorization, job and result |
| `power-loss` | rpm and apk, Windows package state, later cycles | State recorded and unchanged after three more cycles, no claim, wrong code refused, release only after repair |

`rpm` and `apk` do not record an interrupted package script. For them the program shows the state and requires the administrator's confirmation; it cannot prove the repair.
