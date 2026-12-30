# Implementation report 3.3.0

> **Historical development record.** This report describes an earlier 3.3.0 work round, not the final release status or current mandatory acceptance procedure. See the [official release record](RELEASE-READINESS.md) and [current release procedure](../PRODUCTION-RELEASE.md). Original findings and results are preserved below.

Base: commit `94c2e77284646c32b69aedf47295cd9c1f20cbd8` (K38, unchanged and still `origin/main`). Work: branch `k38-final`. Nothing was pushed, signed with a production key, published, or changed in an official baseline.

## Brief to implementation

| Task | Status | Where |
|---|---|---|
| F1 waivers | Done | `scan_decision`, `verify_scan_exceptions` in `scripts/release-gate.py`; called by candidate, gate and publication |
| F2 interrupted upgrade | Done on Linux and Windows; Windows not run on Windows | `packaging/upgrade-linux.py`, `maint-linux.py`, `setup.sh`, `configure-guard-linux.py`, `Maint-Windows.ps1`, `Windows-Deployment.ps1`, `Upgrade-Windows.ps1` |
| F3 archive | Done | `pruneArchives` in `agents/go/jobstate.go`, `agents/windows/go/job/state.go` |
| F4 remaining risks | Done, see below | |
| Server, database, protocol | Done | `database.mjs`, `database/schema-1.sql`, `schedule.mjs`, `docs/AGENT-PROTOCOL.md` |
| One Windows job engine | Done; not run on Windows | `agents/windows/go/job`, `agents/windows/Runner.ps1` |
| A1–A6 release chain | Done | `SIMPLIFICATION-REPORT.md` |
| Bounded E/F | Done: read-only Guard status, strict JSON helpers, unused paths. Large rewrites deferred | `guard/main.go` |
| Versions | Done | `docs/COMPATIBILITY.md` |
| Acceptance matrix | Done | `release/acceptance-catalogue.json`, `ACCEPTANCE-MATRIX.md`, `scripts/acceptance-catalogue.py` |
| Automated lab | Linux run on Ubuntu 24.04; other systems and Windows written, not run | `lab/` |
| Evidence reuse | Done | `release/risk-policy.json`, `scripts/risk-release.py` |
| Final candidate | BLOCKED | Needs GitHub, GHCR and the owner's keys |

`FORENKLING-K38.md` was not among the files. The decisions A1–A6 were taken from the brief itself.

The points of the independent review (G1–G8) are answered in `REVIEW-RESPONSE.md`; the corrections after that are in `CHANGE-REPORT.md`.

## Faults that were found and corrected

| Fault | Effect | Correction |
|---|---|---|
| Upgrade marker could point to a backup that had already been moved | Repair, rollback and removal all refused after a power loss | Close the transaction before the backup becomes the previous release; the marker is closed without a backup only when the installed release verifies as the new one |
| `repair` reported success and then failed on the agent's lock (exit 1) | The recovery looked complete but was not | The tools wait for the running agent and finish in one command |
| A leftover temporary file kept a directory alive after recovery | The next step refused | Remove own temporary files first |
| `RecoverUpgrade` on Windows took no lock | Could run while an upgrade ran | Deployment mutex and both channel locks |
| Failure to keep the previous release was hidden | The administrator believed that rollback was possible | `PPH_ROLLBACK_UNAVAILABLE` |
| Unlimited archive of rejected results | A hostile server could fill the disk | 50 files and 16 MiB |
| Three different CVE rules | A signed waiver could be valid in the gate and refused when publishing; a zlib finding passed without its waiver being read | One rule |
| Alpine always reported "restart required" after a job; minimal Debian and Ubuntu never did | Wrong status | A kernel image placed after the last boot decides |
| `.dockerignore` still admitted `drizzle/` and not `database/` (introduced in this work) | The image build would have failed | Corrected; a test compares every `COPY` source with the build context |
| The Linux executor still asked Guard for the modes `patch` and `bulk` after they were replaced by `status` (introduced in this work) | Every Linux package job was refused (`GUARD_DENIED`). Unit tests and chroot passed; the real VM found it | Corrected; a test compares the modes that callers use with those that Guard has, and another finds PowerShell calls to missing functions |
| The executor could open the job journal in the moment the agent replaced it, and took the replaced file for an unsafe one (link count 0; also in K38) | Rarely an admitted Linux job was refused with `LOCAL_POLICY_DENIED`. Nothing ran wrongly. Found when the VM case `kernel-update` failed once | The complete earlier version is read; the agent no longer writes the journal again without a change. `TestStateFileIsReadableWhileItIsReplaced` fails without the correction |
| A damaged or truncated package was refused with a Python stack trace (also in K38). Found by the extended VM case `tampered-package` | Safe, but unclear to the administrator | "The package is damaged or incomplete"; tested in `release-verify.test.py` |
| The demo enrolled sample agents with version 3.1.7 (broken by the new minimum in this work) | Every demo page failed | Corrected; `scripts/demo.test.mjs` |

## F4 in detail

| Risk | Result |
|---|---|
| Go and PowerShell validate journals differently | PowerShell no longer reads or writes a job journal |
| Installation, restart, upgrade and removal at the same time | One deployment lock per host, agent locks held during replacement, and a requested restart counts as running maintenance until a new boot or a local release |
| Inconsistent versions | One number for the first release, bound to source by the build |
| Login behind a proxy | No new authentication. The condition is documented in README and `docs/SECURITY-MODEL.md`: not on the internet, forwarded address configured and checked |

## Discontinued compatibility

Agents before 3.3.0 (426), packages and rollback to before 3.3.0, migration from 3.2.3, databases from before 3.3.0, WinGet user mode, TUF, `PATCHMON_*`, DNS enrollment. Old installations and databases are recognized and refused unchanged. Nothing deletes or resets them.
