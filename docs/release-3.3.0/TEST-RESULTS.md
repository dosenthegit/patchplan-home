# Test results 3.3.0

Only tests that were really run are PASS. A test that was run in part is NOT RUN, with a note. None of this is release evidence: the packages were signed with lab keys.

## Summary

| Area | Status |
|---|---|
| Regression on Linux: Go (4 modules), Node (139 tests), Python (20 suites), static checks | PASS |
| PowerShell suites that can run on Linux with PowerShell 7 (8 of 17) | PASS |
| PowerShell suites on Windows, 5.1 and 7 | NOT RUN |
| Native cases on a real Ubuntu 24.04 VM | 21 PASS, 2 NOT RUN |
| Native cases on the other 10 machines | NOT RUN |
| Server upgraded to a controlled newer release (Node processes, not images) | PASS |
| Release gate against manipulated evidence, 15 scenarios with fixtures | PASS |
| Workflow syntax (actionlint) | PASS |
| `docker build`, start of the image, CVE scan, SBOM, GitHub Actions | BLOCKED (no registry, no GitHub) |
| Production signature, full gate on real evidence | BLOCKED |

REUSED: none.

## Regression

Go 1.27.5: `agents/go`, `agents/windows/go`, `guard`, `tools/release-sign`, plus `go vet` for Windows. Node.js 26 on Debian, and on musl (Alpine 3.25 file system) for the server part before the last documentation changes. Python: all `scripts/*.test.py`, including installation, upgrade, rollback and removal in a chroot, and a stop at every step of an upgrade, a rollback and their recovery (60, 68 and 71 points, and about 1,000 stops during the recovery itself). The suites that the image build runs were also run with exactly the files that `.dockerignore` admits.

`TestStateFileIsReadableWhileItIsReplaced` had failed twice on a loaded machine. The agent now reads the complete earlier version instead of trying again; the test is back in its harder form and passed 150 of 150 times under load.

PowerShell 7 on Linux: local profile, restart worker, command policy, uninstall receipt, upgrade recovery, local maintenance entry points, Guard input, defined commands. Two more need Windows and stop at once here.

## Ubuntu 24.04 in QEMU

Commit `3da4446f97522b18d9799c9c931c7c664670397c`. No agent, package or server file changed after that commit. Every case started from a clean snapshot. Emulated processor, therefore slow.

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

## Not run, and what that means

- **Windows:** the new job engine for restarts, the recovery with the deployment lock, the read-only Guard call and the whole Windows lab. The code is compiled, vetted, parsed and partly tested with replacements. That does not show that it works.
- **Debian, Rocky, Fedora, Alpine, openSUSE, arm64:** product code for them is unchanged in principle and unit-tested; the lab code for dnf, zypper, apk and OpenRC has never run.
- **Finished image:** Alpine was chosen from public figures and a test run on musl. The first real build is CI.
