# Patchplan Home 3.3.0 – acceptance test plan

K38: see [risk-based release acceptance](docs/RISK-BASED-RELEASE.md) for the conditional reuse of original signed native documents and automated candidate observations. The complete catalogue remains mandatory for the first baseline.

K37: repeat or record the required native acceptance on the exact new production candidate commit and package bytes. Use [the protected production workflow](docs/PRODUCTION-RELEASE.md); previous RC5 lab observations remain regression context, not production evidence.

This plan applies only to Patchplan Home Edition and is intended for independent verification. It describes how to produce all evidence required by `scripts/release-gate.py`. The trust model and evidence format are in `docs/RELEASE-ACCEPTANCE.md`; mandatory platforms and cases are listed in `release/acceptance-requirements.json`.

**Handover status: DEVELOPMENT CANDIDATE – NOT RELEASE-APPROVED.** Patchplan Home 3.2.3 is the official baseline. Never use production environments. Test only in isolated labs.

## 1. Prerequisites

| Requirement | Details |
|---|---|
| Source | Clean checkout of the commit to accept (`RELEASE_COMMIT=$(git rev-parse HEAD)`, empty `git status --porcelain`). All logs must identify this commit. |
| Release builder | Separate machine with Docker (BuildKit), Go 1.27.5, Python ≥ 3.12, Node 26 and registry access, plus the release and acceptance keys (`MIGRATION-ROLLBACK.md` 2.1). |
| Packages | `release-packages/` built and signed according to `MIGRATION-ROLLBACK.md` 2.2. The signing check (2.3) must pass before tests. |
| Baseline | 3.2.3 source archive SHA-256 `5e1ea256ae025b4fd272b9ea52a722ad503bda9cf4bc6e49b8314e63ee38b715` (`release/baseline-3.2.3.json`). |
| Test server | Home 3.3.0 built with `PATCHPLAN_PACKAGES=prebuilt` and pinned base images, in an isolated lab network with a valid TLS certificate (lab CA). |
| Synology | DSM reverse proxy on the same lab network (for `server-image / synology-proxy`). |
| Linux VM | Debian 12, Debian 13, Ubuntu 24.04 (amd64 and arm64), Rocky Linux 9 or 10, Fedora, Alpine 3.x and openSUSE Leap 15.x or 16.x, with snapshots before destructive tests. |
| Windows VM | Windows 11 (23H2, 24H2 or 25H2), Windows Server 2022 and 2025, with Windows PowerShell 5.1, PowerShell 7 and WinGet where supported. |
| Evidence tools | `scripts/acceptance-evidence.py` (record and assemble) and `release-sign` using the acceptance key, for signing after review. |

### Permitted test environments

| Test type | Environment | Accepted as native |
|---|---|---|
| Linux and Windows agent installation, patching, reboot, power loss, full disk and migration | **Real VM or physical machine** (`platform.kind`: `vm`/`physical`) | Yes |
| Docker build, CVE scan, reproducible build and CI suites | Container, VM or CI runner (`server-image`) | Yes, for `server-image` |
| Synology proxy, direct backend access, backup/restore and browser | VM or physical machine with real networking; server in Docker | Yes, for `server-image` |
| Chroot, mocks, cross-compilation and static analysis (e.g. `home-setup-isolated.test.py`, `windows-task-policy.test.py`) | Development environment | **No.** Regression tests, not acceptance. |

## 2. Recording evidence

Run each case via the recording tool. Exit status determines the outcome for automated commands:

```bash
E=evidence; C=$RELEASE_COMMIT
python3 -I scripts/acceptance-evidence.py record --dir $E --platform debian-12 --test install-clean --commit $C -- "<test-command>"
```

Document manual steps such as power loss as observations with all relevant excerpts, e.g. `patchplan-home-maint status`, `hold-status`, journal contents and server status:

```bash
python3 -I scripts/acceptance-evidence.py record --dir $E --platform debian-12 --test power-loss --commit $C --observed PASS --notes notes.txt
```

Record FAIL or BLOCKED honestly. The gate intentionally rejects anything other than PASS.

When a platform is finished, assemble its document:

```bash
python3 -I scripts/acceptance-evidence.py assemble --dir $E --platform debian-12 --packages release-packages --commit $C \
  --source-kind manual --source-id lab-2027-01-debian-12 --operator "First Last" \
  --os Debian --os-version 12.8 --arch amd64 --kind vm --builder lab-host-01 --tool python=3.12.8 --tool kernel=6.1.0-28
```

The acceptance key holder then reviews the logs and signs:

```bash
~/release-sign sign ~/keys/patchplan-home-acceptance.pem < $E/debian-12.json > $E/debian-12.json.sig
```

## 3. Test cases per Linux platform

Cases apply to Debian 12, Debian 13, Ubuntu 24.04 (amd64 and arm64), Rocky, Fedora, Alpine and openSUSE Leap. Every case must PASS.

| Test ID | Procedure | Expected result |
|---|---|---|
| `install-clean` | Compare launcher SHA-256 with the trust sheet, run the GUI command and establish the key ID. Choose Inventory and enroll with a one-time code. | Signature verified before execution; trust store created. Agent reports 3.2.0 and Guard 3.2.0. |
| `inventory` | Wait for inventory and compare with `apt list --upgradable`, `dnf check-update`, `zypper lu` or `apk version -l '<'`. | Same updates in GUI; Trivy status populated. |
| `local-policy` | Reconfigure locally to Managed then Full. Attempt to elevate permissions from server. | Server cannot elevate permissions. Guard denies actions outside windows and flags (codes 12–17). |
| `patch-selected` | Schedule a selected package. | Only that package updates (compare versions before/after). `dpkg --audit` is empty. Status `installed`/`verified`. |
| `patch-bulk` | Update all with one exclusion. | Excluded package does not update. No packages removed. |
| `kernel-update` | Install a kernel update. | Installed in executor unit without sandbox errors. `Restart required` appears. |
| `reboot` | Execute a reboot job (Full). | Exactly one reboot; job verified only after new boot and complete inventory. |
| `long-running-install` | Use a lab package whose postinst takes over 90 minutes, or throttle a mirror. | Nothing interrupted. Job stays running and completes with actual result; no parallel jobs start. |
| `interrupted-job` | Stop agent service during installation (`systemctl stop`). | Package manager continues and the separate executor records its result. After restart the actual result is reported; only if no result was recorded, `OUTCOME_UNKNOWN` and local hold. Never a rerun. |
| `agent-crash` | Run `kill -9` on agent process during a job. | Same as interrupted-job; journal preserved. |
| `power-loss` | Hard power-off the VM during installation. | After boot, `OUTCOME_UNKNOWN` with hold. `dpkg --audit` or equivalent shows state. No automatic repair. Release only with `release-hold`. |
| `claim-abandoned` | Disconnect the network immediately after offer, before executor starts. | `CLAIM_ABANDONED` (action), no installation. |
| `outcome-unknown` | Leave executor running while agent evaluates. | Outcome observed but not finalized. Late result retained as `lateReport`, hold remains. |
| `offline-repair` | Disconnect network and run `patchplan-home-maint repair`. | Succeeds without server or download. |
| `online-uninstall` | Remove the idle agent locally over HTTPS. Check host and channel status, queued work, old credential rejection, and fresh enrollment. | Explicit Uninstalled status; host/history remain, only the matching credential is revoked; no queued mutation resumes and unresolved work remains unknown. |
| `offline-uninstall` | Uninstall offline, first during mutation and then when idle. | Refuses during mutation; removes agent when idle. Evidence, Guard and trust store retained. |
| `signed-upgrade` | Run `patchplan-home-maint upgrade --download` against a higher lab version signed with a lab release key trusted only by lab hosts, never production or acceptance key. | Transactional upgrade. Policy, token, replay markers and journal retained. |
| `rollback` | Run `patchplan-home-maint rollback`, repeat, and attempt pre-3.3.0 rollback. | One-step rollback succeeds; second attempt and pre-3.3.0 rollback denied. |
| `revoked-token` | Revoke token in GUI. | Agent receives 401/403. Results retained and inventory stops. Local tools still work. |
| `tampered-package` | Change a byte in package ZIP or serve package signed by another key with correct hashes. | Rejected before execution; installation unchanged. |
| `compromised-server` | Serve custom launcher command, jobs with forbidden arguments and a custom release key from a manipulated server. | Nothing runs without local verification. Guard and allowlist reject; policy unchanged. |
| `full-disk` | Fill `/var` then `/etc` during job and upgrade. | Guard fails closed. Upgrade leaves installation unchanged or recoverable via `repair`. No silent release. |
| `migration-323` | Install 3.2.3 (agent 3.1.x), upgrade server to 3.3.0 and migrate host with launcher Migrate. | Host shows *Inventory only* and receives no jobs before migration. Afterwards 3.2.0 shown; holds and journals retained; scheduled jobs resume. |

## 4. Test cases per Windows platform

Cases apply to Windows 11, Windows Server 2022 and 2025. Run each case on Windows Update and, where supported (Windows 11 and Server 2025), WinGet.

| Test ID | Procedure | Expected result |
|---|---|---|
| `install-clean` | Run launcher in elevated 64-bit PowerShell and establish key ID. | Verification before execution. Task uses `ExecutionTimeLimit` PT0S and `MultipleInstances` IgnoreNew (`(Get-ScheduledTask …).Settings`). |
| `inventory`, `local-policy`, `reboot`, `claim-abandoned`, `outcome-unknown`, `offline-repair`, `online-uninstall`, `offline-uninstall`, `signed-upgrade`, `rollback`, `revoked-token`, `tampered-package`, `compromised-server`, `full-disk`, `migration-323` | As for Linux, using `Maint-Windows.ps1` and Windows Update API. For migration-323 also verify the former 12-hour task limit becomes PT0S and enabled state remains unchanged. | As for Linux. |
| `windows-update-install` | Install a KB in Windows Update channel. | Exactly that KB installed; verification requires post-boot evidence. |
| `winget-upgrade` | Upgrade one selected package, then all except one exclusion (Windows 11 and Server 2025). | Only permitted IDs upgraded; exclusions respected. |
| `long-running-install` | Use MSI or KB taking over 12 hours, or simulated installation holding `Global\_MSIExecute` for over 12 hours. | Task not interrupted; no second instance; result reported once. |
| `concurrent-task-start` | Repeatedly run `Start-ScheduledTask` during active execution. | No parallel runs (IgnoreNew, runner.lock and executor.lock). |
| `upgrade-during-mutation` | Start `Maint-Windows -Operation Upgrade` during installation. | Refused; installation continues. |
| `uninstall-during-mutation` | Start `Maint-Windows -Operation Uninstall` during installation. | Refused; nothing killed. |
| `interrupted-job`, `agent-crash`, `power-loss` | Run `Stop-Process` against engine (not installation), use `taskkill` and perform hard shutdown. | `OUTCOME_UNKNOWN` with hold; journal preserved; no rerun. |
| `powershell-5.1`, `powershell-7` | Run `scripts/*.test.ps1` in both shells and document version using `$PSVersionTable`. | All PASS. |

## 5. Server and build (`server-image`)

| Test ID | Command and procedure | Expected result |
|---|---|---|
| `docker-build` | From a clean checkout: `docker buildx build --platform linux/amd64 --provenance=mode=max --build-arg PATCHPLAN_PACKAGES=prebuilt --build-arg PATCHPLAN_RELEASE_PUBKEY="$RELEASE_PUBKEY" --metadata-file evidence/build/server-image.metadata.json -t <registry>/patchplan-home:3.3.0 --push .` with pinned base images, no other build args or contexts. Retrieve index and manifest via `docker buildx imagetools inspect --raw` into `evidence/image/` (`docs/RELEASE-ACCEPTANCE.md` 4.4). | Build succeeds; every test stage runs; markers in `/usr/share/patchplan-home/tests/`. Provenance identifies Dockerfile, commit and pinned base-image digests. |
| `image-scan` | Scan exact built manifest digest, not a tag: `trivy image --format json -o evidence/scan/server-image.trivy.json <registry>/patchplan-home@<manifestdigest>` with a current database during testing. | No unresolved CRITICAL vulnerabilities. Written exceptions in `scan.exceptions`. Report identifies same image ID and manifest digest as evidence. |
| `reproducible-build` | Two clean builds on different hosts using same commit and pinned digests. Compare packages with `sha256sum`; also run `python3 -I scripts/reproducible-build.test.py`. | Byte-identical packages. |
| `ci-linux`, `ci-windows` | Run GitHub Actions `ci` workflow for commit (all jobs including migration-323 and release-readiness). Verify attestation with `gh attestation verify ci-results.json --repo <owner/repo>` and include bundle in `evidence/attestations/`. | All jobs green. ci-results.json identifies commit and migration PASS. |
| `synology-proxy` | Configure DSM proxy per README (end-to-end TLS or isolated segment). Sign in, enroll agent and run job via proxy. | Everything works; agent rejects invalid certificate. |
| `direct-backend-denied` | From another LAN host: `curl http://<vm>:8089/healthz` and `curl -H 'X-Forwarded-Proto: https' http://<vm>:8089/`. Check DOCKER-USER rule. | Blocked or 403. No plaintext tokens or passwords in a packet capture in default mode. |
| `backup-restore-during-job` | Snapshot during active job and restore with `--tokens=revoke` and `keep` (README). Also perform volume rollback per `MIGRATION-ROLLBACK.md` 6.2. | Active jobs become unknown; revoked tokens not reactivated. Old volume remains untouched until restore verified. |
| `adaptive-refresh` | Observe active schedules, idle agent/rollout/history, dashboard and inventory refresh; simulate offline responses, hide/restore the tab and edit a form. | 3/5/10/15 second target intervals, no overlapping background calls, bounded retry delay, no hidden-tab polling and no lost form edits. |
| `browser` | Test Firefox, Chrome and Edge (login, jobs, reports, PDF and SMTP test) and inspect console for CSP violations. | No CSP or JS errors; reports and email work. |

## 6. Cross-platform test activities

| Activity | Where | How |
|---|---|---|
| Real package installations | Linux and Windows VMs | patch-selected, patch-bulk, kernel-update, windows-update-install and winget-upgrade against real distribution mirrors |
| Kernel update and reboot | Linux VM | kernel-update and reboot (check `uname -r` before/after) |
| Power loss and process crashes | VM | power-loss (hard power-off from hypervisor), agent-crash and interrupted-job |
| Full disk | VM | full-disk using loop device or small separate filesystem for `/var`/`/etc` or `C:\ProgramData` |
| Migration from 3.2.3 | VM per platform | migration-323 using pinned baseline |
| Upgrade and rollback | VM | signed-upgrade and rollback, also with crash mid-upgrade (repair / RecoverUpgrade) |
| Tampered packages and compromised server | Isolated network VM | tampered-package and compromised-server using controlled lab instance |
| Production signing | Release builder | Owner's release key only, no temporary keys; signing check verifies entire set. |

## 7. Final release gate

1. Place signed documents (`<platform>.json` and `.sig`), `logs/`, `attestations/`, `build/`, `image/` and `scan/` in `evidence/`. Record every server-image test with `--image-metadata` (or `--image <digest>`) so the log names the image.
2. Pin base images in Dockerfile (section 3 of `docs/RELEASE-ACCEPTANCE.md`), commit, and repeat tests if the commit changes. Evidence is bound to the commit, committed Dockerfile SHA-256 and, for server-image, build configuration, image and scan (section 4.4). Schema v1 evidence must be recorded again.
3. Run from a clean checkout of `RELEASE_COMMIT`:

```bash
python3 -I scripts/release-gate.py release-packages --pubkey "$RELEASE_PUBKEY" --dockerfile Dockerfile \
  --evidence evidence --evidence-pubkey "$ACCEPTANCE_PUBKEY" --git-commit "$RELEASE_COMMIT"
```

Expected result: `RELEASE GATE: PASS for release 3.2.3` with `approved server image: <repo>@sha256:…` only when every item in `release/acceptance-requirements.json` has signed PASS evidence. Every FAIL line from the gate is an outstanding blocker. Never approve a release by lowering requirements, deleting test cases or fabricating evidence of unexecuted tests.
