# Change report: corrections after the final delivery

Base: commit `11da1c9102bd225e07ef05d92ab6d70848ee7e30`. Version 3.3.0 is unchanged. Only the five requested corrections, the faults found while testing them, and their tests. Nothing was signed for production or published.

| # | Confirmed fault | Correction | Regression test |
|---|---|---|---|
| 1 | Both engines wrote the result of an unobserved restart first and the local hold second. A stop in between left a finished job on an open host | The hold is written first, for every unknown outcome (`saveResult` on Linux, `finish` on Windows). After a stop the earlier phase remains, with the hold | `TestHoldIsWrittenBeforeUnknownResult` in both engines |
| 2 | `Upgrade-Windows.ps1`, `Setup.ps1`, `Uninstall-Runner.ps1` and `Configure-Guard.ps1` judged the job journal by their own rules and did not see an open restart. The upgrade also sent job results itself | One function, `Lock-HomeChannel`: task paused, both locks taken, then the Go engine is asked. Every entry point uses it. The PowerShell journal reader, result sender and result file are removed. Recovery of an interrupted upgrade asks too, on Windows and Linux | `windows-maintenance-entry.test.ps1`, `windows-upgrade-recovery.test.ps1`, `upgrade-recovery.test.py` |
| 3 | The database check used one fixed folder name. It deleted a folder with that name even if it was not its own, and two processes could delete each other's copy | A new private folder for each check; only that one is removed. Copies of a killed process are removed after an hour, and only if nothing else is in them. A full disk is reported as `PPH_DATABASE_NOT_CHECKED`, not as a damaged database | `database.test.mjs` |
| 4 | Any writable disk was accepted on Proxmox and other hypervisors. QEMU disks were recognized by one spelling only. A damaged process check could be ignored before the disk was deleted | Every writable disk must belong to the machine. QEMU arguments are a closed list, and its directory names the machine. Images and processes are verified before they are changed; what matches only in part stops the run. The guest identifies itself after every start | `lab-driver.test.py` |
| 5 | The tester typed the operating system, version and architecture. The vulnerability result passed when a field was filled in | The guest reports them; recording, assembly and the gate compare. The vulnerability result must be newer than the inventory, for this system, for exactly the installed packages, and its findings must name installed versions | `lab-observations.test.py`, `release-gate.test.py`, `risk-release.test.py` |

## Found while testing

| Fault | Correction |
|---|---|
| A hold that the administrator had released came back when the waiting result was sent again (both engines) | Delivery never writes a hold. `TestReleasedHoldStaysReleasedWhileResultWaits` |
| Windows: the hold of a late restart was not lifted automatically, because the runner started the engine only for an open journal | The runner starts it for a hold too |
| An unreadable journal was moved aside before the hold was written: the same window as in 1 | The hold is written first |
| Windows: a refusal during repair could leave the agent paused | It is started again |
| Linux: a state file read in the moment of its replacement could be refused after 21 attempts (one failed test run) | The complete earlier version is read. Previously I had only changed the test |

## Limits

- **Windows:** the changes are parsed, vetted and run on Linux with a simulated host. They have not run on Windows.
- **Vulnerability findings:** the rule was tested with fixtures. The lab server has no Trivy database here, so the case `inventory` stays NOT RUN. System and package list were compared in the real VM.
- **Proxmox:** simulated. None was contacted.
- Unchanged on purpose: a refused removal on Linux leaves the timer disabled and says so. Run `patchplan-home-maint repair` if the agent is to stay.
- A half-written Linux agent, damaged by a power loss during an upgrade, cannot be asked. Recovery then continues, because the upgrade itself began only after the agent had answered.

Results: `TEST-RESULTS.md`. Raw logs: `patchplan-home-3.3.0-vm-logs.zip`, delivered beside the source.
