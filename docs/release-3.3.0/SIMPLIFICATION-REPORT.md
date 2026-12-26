# Simplification report 3.3.0

> **Historical development record.** This report describes an earlier 3.3.0 work round, not the final release status or current mandatory acceptance procedure. See the [official release record](RELEASE-READINESS.md) and [current release procedure](../PRODUCTION-RELEASE.md). Original findings and results are preserved below.

324 tracked files became 254 before the reports; 10,300 lines were removed and 6,600 added, about 1,400 of them the new lab.

## Classification of the code

| Class | Examples | Decision |
|---|---|---|
| A. Needed function | scheduler, inventory, package executors, launchers, GUI | Kept |
| B. Defensive control | Guard, strict JSON, replay floor, path and owner checks, network boundary, image seal, refusal of unknown installations | Kept |
| C. Needed for future upgrades | schema version and migrations, journal version, signed upgrade, rollback, key rotation, tolerant reading of server replies | Kept, tested with a controlled newer release |
| D. Historical compatibility only | old journal formats, agents 2.x–3.2.x, migration from 3.2.3, Drizzle migrations, bootstrap endpoints | Removed. Replaced by a refusal that changes nothing |
| E. Dead code | TUF client, WinGet user mode, Enterprise and DNS options, `export-server-policy`, PowerShell upgrade probe | Removed after checking that no path reached them |
| F. Duplicate | PowerShell job engine, three CVE rules, separate Guard questions, two package inspections in tests | One of each |
| G. Candidate | Dockerfile reader, build simulator, risk classifier, diagnostics, documents | Simplified |

## A1–A6

| | Before | Now | Safety |
|---|---|---|---|
| A1 | Three rules | One function, one policy | Stricter |
| A2 | Special review of zlib/MiniZip | Alpine 3.25: the package is not affected and not present in that form. Public counts for the base image: 0 CRITICAL, 23 HIGH (mostly npm, which the build removes); Debian 13 slim: 2 CRITICAL, 24 HIGH | Cause removed. The finding is treated like any other if it returns. The scan of the finished image is BLOCKED here |
| A3 | Simulator of `docker build` | Real builds in CI in both modes; negative cases run the Dockerfile's own commands (`scripts/image-packages.test.py`) | Refusals of links, directories, special files and wrong index hash kept. New: `COPY` sources against the build context |
| A4 | Interpreter of much of the Dockerfile language | Reads only what is used, refuses the rest | Stricter. Provenance and digest checks unchanged |
| A5 | List of allowed diffs | Digest of all files that can affect a platform | Same conditions and more; 180 instead of 365 days |
| A6 | Diagnostics and names per iteration, retired workflows, iteration reports | Fixed-field diagnostics with checkpoint, gate and scan decision | A refused build can still be explained |

## Removed tests

| Test | Why |
|---|---|
| `ci-migration*`, CI job `migration-323` | Tested the removed migration. `home-setup-isolated` now proves the refusal, and a signed upgrade and rollback to the exact files |
| `windows-runtime-upgrade` | Tested the PowerShell probe for old runtimes; the code is gone |
| `windows-signing` | Tested an Authenticode option that Home never used; package signatures are tested in `release-verify`, `windows-release-components` and Guard |
| `docker-build-sim` | See A3 |
| `home-windows-acceptance`, `windows-acceptance-token` | Simulated the server on a disposable VM. `lab/windows/cases.py` does the same with a real server |
| `synology-lab/overlay` | The variant without seccomp is gone |

Removed acceptance cases, with reasons: end of `ACCEPTANCE-MATRIX.md`. 274 results became 272: `migration-323` (11) and `uninstall-during-mutation` (3, identical to the first half of `offline-uninstall`) out, `upgrade-interrupted` (11) and `server-upgrade` (1) in.

## Shared modules between the agents

Evaluated. `shared_strict.go` (JSON and package names) stays shared as identical copies checked by CI, so that Guard has no dependency on an agent. Job state, journal and delivery are similar in the Linux and Windows engines but differ in executor, locks and boot identity. Sharing them now would change tested code for little gain; deferred.

## Deferred on purpose

- Server architecture, database layer, GUI, authentication, and a common signature verifier: excluded by the brief.
- `centralTrivy=false` in `schedule.mjs`: unreachable in production, used by tests. Removing it touches the vulnerability module.
- Unused positional arguments of the schedule API (certificate, fingerprint).
