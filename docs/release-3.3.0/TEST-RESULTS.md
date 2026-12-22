# Test results 3.3.0

Only tests that were really run are PASS. A test that was run in part is NOT RUN, with a note. None of this is release evidence: the packages were signed with lab keys.

## Summary

| Area | Status |
|---|---|
| Regression on Linux: Go (4 modules), Node (137 tests), Python (19 suites), static checks | PASS |
| PowerShell suites that can run on Linux with PowerShell 7 (7 of 16) | PASS |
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

`TestStateFileIsReadableWhileItIsReplaced` failed once in the last full run, on a loaded machine. Its writer replaced the file without any pause and beat all 21 attempts of the reader; the agent syncs to disk at every replacement. The test writer now pauses for 20 microseconds. It still fails every time without the product correction (5 of 5) and passed 100 of 100 times under load. If it happened on a host, the agent would refuse the job, not run it wrongly.

PowerShell 7 on Linux: local profile, restart worker, command policy, uninstall receipt, upgrade recovery, Guard input, defined commands. Two more need Windows and stop at once here.

## Ubuntu 24.04 in QEMU

Commit `4faf8c70ad71f2f2aeff28d6b3cffa03c3148fdd`. No agent, package or server file changed after that commit. Every case started from a clean snapshot. Emulated processor, therefore slow.

| Case | Status | Time | Note |
|---|---|---|---|
| `install-clean` | PASS | 148 s |  |
| `inventory` | NOT RUN | 188 s | Only in part: the lists of updates are identical; the lab server has no Trivy database |
| `local-policy` | PASS | 601 s |  |
| `patch-selected` | PASS | 254 s | changed set equals the one that apt resolves itself |
| `patch-bulk` | PASS | 1148 s | all 128 due updates have the offered version, the excluded package was kept |
| `kernel-update` | NOT RUN | 756 s | Only in part: installed, "Restart required" reported without a distribution hook; this VM gets its kernel from the hypervisor and cannot start the new one |
| `reboot` | PASS | 577 s | inventory after the boot equals the local list; maintenance refused while the restart was pending |
| `long-running-install` | PASS | 5899 s | a real transaction of 90 minutes; the agent came and went, one result |
| `interrupted-job` | PASS | 559 s |  |
| `agent-crash` | PASS | 566 s |  |
| `power-loss` | PASS | 426 s | unknown with a hold; nothing changed in three more cycles; released only after repair |
| `claim-abandoned` | PASS | 198 s |  |
| `outcome-unknown` | PASS | 511 s |  |
| `offline-repair` | PASS | 234 s |  |
| `online-uninstall` | PASS | 434 s |  |
| `offline-uninstall` | PASS | 678 s |  |
| `signed-upgrade` | PASS | 532 s |  |
| `rollback` | PASS | 336 s |  |
| `revoked-token` | PASS | 186 s |  |
| `tampered-package` | PASS | 288 s | five bad packages and two bad downloads; every file compared; the good package accepted afterwards |
| `compromised-server` | PASS | 284 s |  |
| `full-disk` | PASS | 1183 s |  |
| `upgrade-interrupted` | PASS | 841 s | power cut in the open transaction, one repair command each time, rights and token unchanged |

Two earlier rounds found product faults (executor asked Guard for a removed mode; journal read during its replacement; an unclear message for a damaged package). They are described in `IMPLEMENTATION-REPORT.md`. The table is the round after the corrections. Three cases failed once because of the lab, not the product. Each cause was found and corrected, and the case was then run again from the clean snapshot:

- `reboot`: the lab counted Guard's lock file as an authorization.
- `offline-repair`: QEMU did not start, most likely because the machine that had just been killed still held its port. The driver now waits for that.
- `online-uninstall`: the agent's own timer had installed the queued update 42 seconds before the removal, so nothing was left to cancel. The case now stops the timer first and requires that the server cancels the waiting job.

Files under `lab/` changed after the commit above for the last two.

One more observation outside the matrix, with the same packages: a requested restart was cancelled on the host. Maintenance stayed refused after four minutes and after ten; the server showed `unknown` with `RESTART_NOT_OBSERVED`; the hold was released locally and maintenance worked again. PASS.

## Not run, and what that means

- **Windows:** the new job engine for restarts, the recovery with the deployment lock, the read-only Guard call and the whole Windows lab. The code is compiled, vetted, parsed and partly tested with replacements. That does not show that it works.
- **Debian, Rocky, Fedora, Alpine, openSUSE, arm64:** product code for them is unchanged in principle and unit-tested; the lab code for dnf, zypper, apk and OpenRC has never run.
- **Finished image:** Alpine was chosen from public figures and a test run on musl. The first real build is CI.
