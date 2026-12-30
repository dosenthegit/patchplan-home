# Test results 3.3.0

> **Historical development record.** This report describes an earlier 3.3.0 work round, not the final release status or current mandatory acceptance procedure. See the [official release record](RELEASE-READINESS.md) and [current release procedure](../PRODUCTION-RELEASE.md). Original findings and results are preserved below.

Only tests that were really run are PASS. None of this is release evidence. Three sources are kept apart: this round (local), CI run `138229672076` (commit `0e65e519`, before the corrections), and the earlier VM round.

## Verified in this round, on Linux

| Test | Status |
|---|---|
| Go: 4 modules, `go vet` also for Windows | PASS |
| Node: 139 tests, 0 skipped, as root and as an ordinary user | PASS |
| Database checks again as root, with the source below a home directory closed to others | PASS, 7 of 7, 0 skipped |
| Python: all 20 suites, including installation in a chroot and interrupted Linux upgrades | PASS |
| PowerShell 7.5 on Linux: the 8 of 17 suites that can run there | PASS |
| Same 8 suites in PowerShell 7.0 with two properties of 5.1 copied | PASS (simulation, not 5.1) |
| Maintenance entry points: 34 of 34 refusals | PASS in both |
| Interrupted Windows upgrade: 39 interruptions, 9 in a row, unexpected ends detected | PASS in both |
| Release gate against manipulated evidence, 15 scenarios with fixtures | PASS |
| Workflow syntax (actionlint) | PASS |

Both Windows faults were first reproduced with the old tests: `Provider DLL failed to initialize correctly`, and `A parameter cannot be found that matches parameter name 'PathType'`. The corrected upgrade test with only the old `Test-Path` replacement put back stops with that second message instead of counting it.

### CI steps that GitHub never reached

Run here with the commands from `ci.yml`, in a fresh clone, as an ordinary user like the runner's, Ubuntu 24.04, Python 3.12, Node 26, Go 1.27.5.

| Step | Status |
|---|---|
| Install `qemu-utils` | PASS for the script; the package was already present, so the download itself was not tested |
| Release security, risk classification and upgrade recovery | PASS |
| Python suites | PASS |
| BuildKit provenance | PASS with a local BuildKit; the separate builder that CI creates needs Docker Hub |
| Installation flows in a chroot | PASS |
| Suites of the image build (Node, Python), with exactly the files that enter each stage; Python 3.11 and Node 18 for the Python stage | PASS outside the container |
| Both image builds and both starts of the finished image | BLOCKED (no registry) |

## Verified on GitHub before the corrections

Run `138229672076`, commit `0e65e519`. These are the first results of this code on real Windows.

| Test | Status |
|---|---|
| Windows Server 2025: Go vet and tests, PSScriptAnalyzer | PASS |
| PowerShell 7: 17 of 17 suites | PASS |
| Windows PowerShell 5.1: 15 of 17 suites | PASS |
| 5.1: `windows-maintenance-entry`, `windows-upgrade-recovery` | FAIL, corrected here |
| Linux: actionlint, Go, Node (138 passed, 1 skipped), `npm audit`, script syntax | PASS |
| Linux: installation of `qemu-utils` | FAIL, corrected here |
| Every later Linux step, release readiness | NOT RUN |

## Not yet verified

| Test | Status |
|---|---|
| The corrected workflow on GitHub | NOT RUN. Not pushed |
| The two corrected tests in real Windows PowerShell 5.1 | NOT RUN |
| The two corrected tests in PowerShell 7 on Windows | NOT RUN (the versions before passed) |
| PSScriptAnalyzer on the changed tests | NOT RUN (PowerShell Gallery not reachable); they parse in both versions used here |
| Image builds, image start, CVE scan, SBOM | BLOCKED |
| Agent lab on Windows and on the 10 other machines | NOT RUN |
| Production signature, full gate on real evidence | BLOCKED |

## Earlier round: Ubuntu 24.04 in QEMU

Not run again. No agent, package or server file has changed since.

Commit `3da4446f97522b18d9799c9c931c7c664670397c`. Every case started from a clean snapshot. Emulated processor, therefore slow.

| Case | Status | Time | Note |
|---|---|---|---|
| `install-clean` | PASS | 148 s |  |
| `inventory` | NOT RUN | 147 s | Only in part: updates, system, version, architecture and package list are those of the machine; the findings could not be checked, because the lab server has no Trivy database |
| `local-policy` | PASS | 655 s |  |
| `patch-selected` | PASS | 304 s | changed set equals the one that apt resolves itself |
| `patch-bulk` | PASS | 1166 s | all 128 due updates have the offered version, the excluded package was kept |
| `kernel-update` | NOT RUN | 647 s | Only in part: installed, "Restart required" reported without a distribution hook; this VM gets its kernel from the hypervisor and cannot start the new one |
| `reboot` | PASS | 642 s | inventory after the boot equals the local list; maintenance refused while the restart was pending |
| `long-running-install` | PASS | 5870 s | a real transaction of 90 minutes; the agent came and went, one result |
| `interrupted-job` | PASS | 576 s |  |
| `agent-crash` | PASS | 610 s |  |
| `power-loss` | PASS | 484 s | unknown with a hold; nothing changed in three more cycles; released only after repair |
| `claim-abandoned` | PASS | 220 s |  |
| `outcome-unknown` | PASS | 457 s |  |
| `offline-repair` | PASS | 300 s |  |
| `online-uninstall` | PASS | 536 s |  |
| `offline-uninstall` | PASS | 750 s |  |
| `signed-upgrade` | PASS | 515 s |  |
| `rollback` | PASS | 373 s |  |
| `revoked-token` | PASS | 228 s |  |
| `tampered-package` | PASS | 295 s | five bad packages and two bad downloads; every file compared; the good package accepted afterwards |
| `compromised-server` | PASS | 233 s |  |
| `full-disk` | PASS | 1188 s |  |
| `upgrade-interrupted` | PASS | 923 s | power cut in the open transaction, one repair command each time, rights and token unchanged |

Raw logs of this round, of the round for commit `4faf8c70` and of the runs that failed or were stopped: `patchplan-home-3.3.0-vm-logs.zip`. Its README says what each directory is.

One more observation outside the matrix, with the same packages: a requested restart was cancelled on the host. Removal and repair stayed refused after four minutes and after ten, also with the server unreachable and the result still waiting. The hold was released locally and did not come back when the result was delivered; the server showed `unknown` with `RESTART_NOT_OBSERVED`. PASS.
