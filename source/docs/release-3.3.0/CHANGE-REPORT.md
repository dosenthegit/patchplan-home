# Change report: CI corrections

> **Historical development record.** This report describes an earlier 3.3.0 work round, not the final release status or current mandatory acceptance procedure. See the [official release record](RELEASE-READINESS.md) and [current release procedure](../PRODUCTION-RELEASE.md). Original findings and results are preserved below.

Base: commit `0e65e5195eb8b435a6fdfbca2c124659dd10af23` (branch `review-3.3.0`). Evidence: CI run `138229672076`. Version 3.3.0 is unchanged.

Only CI and test code changed. No file of the server, the agents, the Guard, the installers or the release gate is different, because none of the three failures was a fault of the product. Nothing was signed for production or published.

| # | Cause, as shown by the log | Correction |
|---|---|---|
| CI-01 | The runner's package index named `qemu-utils` 0ubuntu1.18, which the archive no longer has (404). The Linux job stopped there; the rest of that step and the nine after it never ran | `scripts/ci-apt-install.sh`: reads the index, then installs, at most three attempts with 15 and 30 seconds between them. After the last one the step ends with the exit code of `apt-get`. Every message stays visible, and the package database must confirm the installation. The step also starts `qemu-img` |
| CI-02 | `windows-maintenance-entry.test.ps1` pointed `SystemRoot` of its own process to a test directory. Windows PowerShell 5.1 finds its cryptographic provider through that variable, so the first `Get-FileHash` failed | The variable is no longer changed. The scripts under test get their Windows directory by substitution in the test copy, so that no test can reach the real `shutdown.exe`; a reference that is left stops the test. All 34 refusals are kept, and the number is now required |
| CI-03 | `windows-upgrade-recovery.test.ps1` replaced `Test-Path` for the whole process by a version without `-PathType`. In 5.1 `Get-FileHash` is itself a script that calls `Test-Path -PathType` | The replacements hand on every parameter that is used and count only the commands of the recovery code, not those that a command runs itself. Both shells therefore stop at the same 39 points |
| Skipped test | The database test for a folder without write permission needed root. The GitHub runner is not root, so it was skipped there | It runs under every account. CI runs it as the ordinary user and again as root, as in the image build. A skipped Node test now fails CI |

## Unexpected faults are no longer taken for a power loss

Before, the upgrade test counted every exit code other than 0 as a simulated interruption, and every such code as a correct refusal. Now a child process has exactly three accepted ends:

- **Done:** exit code 0 and a note with the number of commands.
- **Refused:** a `PPH_` message of the recovery code, compared with the reason that the case expects.
- **Power loss:** the exit code of the kill, and a note with the requested position that is written only immediately before it.

Anything else stops the test with the output of the child. The test proves this on itself with an unrequested kill and an unrelated exception. The number of interruptions must equal the number of commands of a complete recovery. New: the same recovery is interrupted nine times in a row in one directory.

`scripts/ci-workflow.test.py` guards the corrections: it runs the installation script against a simulated `apt-get` (success, one and two failures, permanent failure, nothing installed), and refuses skipped Node tests and changes of `SystemRoot`.

## Limits

- Windows PowerShell 5.1 does not exist on Linux. Both faults were reproduced, with the same messages as in the log, in PowerShell 7.0 with the two properties of 5.1 copied: `Get-FileHash` as a script function, and a provider that depends on `SystemRoot`. That is a reproduction of the cause, not a run on 5.1.
- The corrected workflow has not run on GitHub.

Results: `TEST-RESULTS.md`.
