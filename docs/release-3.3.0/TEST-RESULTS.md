# Test results 3.3.0

Only tests that were really run are PASS. A test that was run in part is NOT RUN, with a note. None of this is release evidence: the packages were signed with lab keys.

## Summary

| Area | Status |
|---|---|
| Regression on Linux: Go (4 modules), Node (136 tests), Python (18 suites), static checks | PASS |
| PowerShell suites that can run on Linux with PowerShell 7 (7 of 16) | PASS |
| PowerShell suites on Windows, 5.1 and 7 | NOT RUN |
| Native cases on a real Ubuntu 24.04 VM | 6 PASS, 17 NOT RUN |
| Native cases on the other 10 machines | NOT RUN |
| Server upgraded to a controlled newer release (Node processes, not images) | PASS |
| Release gate against manipulated evidence, 15 scenarios with fixtures | PASS |
| Workflow syntax (actionlint) | PASS |
| `docker build`, start of the image, CVE scan, SBOM, GitHub Actions | BLOCKED (no registry, no GitHub) |
| Production signature, full gate on real evidence | BLOCKED |

REUSED: none.

## Regression

Go 1.27.5: `agents/go`, `agents/windows/go`, `guard`, `tools/release-sign`, plus `go vet` for Windows. Node.js 26 on Debian, and on musl (Alpine 3.25 file system) for the server part before the last documentation changes. Python: all `scripts/*.test.py`, including installation, upgrade, rollback and removal in a chroot, and a stop at every step of an upgrade, a rollback and their recovery (60, 68 and 71 points, and about 1,000 stops during the recovery itself). The suites that the image build runs were also run with exactly the files that `.dockerignore` admits.

PowerShell 7 on Linux: local profile, restart worker, command policy, uninstall receipt, upgrade recovery, Guard input, defined commands. Two more need Windows and stop at once here.

## Ubuntu 24.04 in QEMU

Commit `8e803f58e69f26b1637ce901ec5c77c3cb5a9a8d`. No agent, package or server file changed after that commit. Every case started from a clean snapshot. Emulated processor, therefore slow.

| Case | Status | Time | Note |
|---|---|---|---|
| `install-clean` | NOT RUN |  |  |
| `inventory` | NOT RUN |  |  |
| `local-policy` | PASS | 425 s |  |
| `patch-selected` | PASS | 315 s |  |
| `patch-bulk` | NOT RUN |  |  |
| `kernel-update` | NOT RUN | 576 s | Only in part: installed, "Restart required" reported without a distribution hook; this VM gets its kernel from the hypervisor and cannot start the new one |
| `reboot` | NOT RUN |  |  |
| `long-running-install` | NOT RUN |  |  |
| `interrupted-job` | PASS | 585 s |  |
| `agent-crash` | PASS | 567 s |  |
| `power-loss` | PASS | 423 s | unknown with a hold, released only after repair |
| `claim-abandoned` | NOT RUN |  |  |
| `outcome-unknown` | PASS | 401 s |  |
| `offline-repair` | NOT RUN |  |  |
| `online-uninstall` | NOT RUN |  |  |
| `offline-uninstall` | NOT RUN |  |  |
| `signed-upgrade` | NOT RUN |  |  |
| `rollback` | NOT RUN |  |  |
| `revoked-token` | NOT RUN |  |  |
| `tampered-package` | NOT RUN |  |  |
| `compromised-server` | NOT RUN |  |  |
| `full-disk` | NOT RUN |  |  |
| `upgrade-interrupted` | NOT RUN |  |  |

An earlier round of the same cases found two product faults (executor asked Guard for a removed mode; journal read during its replacement). Both are described in `IMPLEMENTATION-REPORT.md`. The table is the complete round after the corrections.

## Not run, and what that means

- **Windows:** the new job engine for restarts, the recovery with the deployment lock, the read-only Guard call and the whole Windows lab. The code is compiled, vetted, parsed and partly tested with replacements. That does not show that it works.
- **Debian, Rocky, Fedora, Alpine, openSUSE, arm64:** product code for them is unchanged in principle and unit-tested; the lab code for dnf, zypper, apk and OpenRC has never run.
- **Finished image:** Alpine was chosen from public figures and a test run on musl. The first real build is CI.
