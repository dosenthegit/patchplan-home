# Acceptance test plan

What must be tested, and why, is in [ACCEPTANCE-MATRIX.md](ACCEPTANCE-MATRIX.md) (generated; 272 results on 12 platforms). This plan says how to do it. What the gate requires of evidence is in [docs/RELEASE-ACCEPTANCE.md](docs/RELEASE-ACCEPTANCE.md).

Test only disposable machines in an isolated lab. Never a production machine, never with production credentials.

## 1. What counts

| Environment | Native cases | Server cases |
|---|---|---|
| Real virtual or physical machine of the named system and architecture | yes | yes |
| Container or CI runner | no | build, scan and CI cases |
| Chroot, mocks, cross-compilation, static checks | no | no |

- A result is `PASS`, `FAIL`, `BLOCKED`, `NOT RUN` or, for reused evidence, `REUSED`. Only PASS with a signed document counts.
- A case that was shortened or checked only in part is not PASS. The lab ends such a case with `CASE PARTIAL`.
- Never repeat a failed case until it passes. Keep the log, find the cause.
- The tested packages must be the production-signed packages of the candidate. Results with lab-signed packages are development results.

## 2. Order of work

1. Build the candidate ([docs/PRODUCTION-RELEASE.md](docs/PRODUCTION-RELEASE.md)) and import its observations.
2. Set up the lab once ([lab/README.md](lab/README.md)) and run `lab.py check`.
3. `lab.py run` for every platform. It records every case with full coverage and leaves the others pending.
4. Do the cases of section 3 and record them:

   ```bash
   python3 -I scripts/acceptance-evidence.py record --dir "$E" --platform windows-11 --test full-disk --commit "$C" \
     --packages "$P" --candidate candidate.json --observed PASS --notes notes.txt
   ```

   Server cases also need `--image sha256:<manifest digest>`.
5. `lab.py summary --evidence "$E"` shows what is missing.
6. Assemble, review every log, sign offline, run the full gate.

## 3. Cases for a person

Notes must contain what was done, on which machine, at what time, and the output that shows each part of the criterion. Add the output of `python3 -I lab/lab.py facts --lab /lab/lab.json --platform <platform>`: without the line that names the tested system, a PASS is not recorded.

| Case | How |
|---|---|
| `long-running-install` (Windows) | Use an MSI whose custom action waits more than 12 hours, or keep `Global\_MSIExecute` busy that long. Show: the task is not stopped, no second engine, one result. |
| `outcome-unknown` (Windows) | During such an installation end `patchplan-windows-inventory.exe` several times and start the task again; at last end the installer as well. |
| `full-disk` (Windows) | Fill the system disk with `fsutil file createnew` before a job, before `-Operation Upgrade` and during an installation. |
| `winget-upgrade` | Two old applications in the snapshot, one more excluded. First one selected package, then all. |
| `local-policy` (Windows) | The lab does all but two parts: as administrator put a window that excludes now into the Guard policy (`startUTC`, `endUTC`; code 12), and change locally to Full. |
| `online-uninstall` (Windows) | The lab does all but two parts: use the old token once (401), and queue a job before the removal; it must not resume. |
| `reproducible-build` | Build the packages of the commit on a second machine and compare `RELEASE-INDEX.json` after signing with the same key, or the unsigned ZIP files. |
| `synology-proxy` | Sign in, enroll and run a job through the kind of proxy the deployment uses. The `PPH_AUTH` line must show the client address. Present a wrong certificate: the agent refuses it. |
| `direct-backend-denied` | The three `curl` checks in README from another machine, and a packet capture during a login and an agent contact. |
| `backup-restore-during-job` | Snapshot during a job, restore with `revoke` and with `keep` as in README, on a copy of the volume. |
| `adaptive-refresh` | Watch the network panel with an active job, an idle page, a hidden tab, a stopped server and an open form. |
| `browser` | Firefox, Chrome and Edge: sign in, schedule a job, open reports, create a PDF, send the e-mail test. Read the console. |

`server-upgrade` runs with the real images: build the newer lab image from `lab/server/upgrade.py --next-source`, then `lab/server/upgrade.py --image <approved>@sha256:… --next-image pph-lab-next`.

## 4. arm64

`ubuntu-24.04-arm64` needs an arm64 host, for example a small cloud or single-board machine that is erased afterwards. Emulation on an amd64 host runs the cases but is slow; the evidence must say so in `--tool`.
