# Patchplan Home Edition 3.3.0

Home is a standalone, self-hosted project. The server and agents are built together in a local Docker image. Never install Home in an Enterprise stack or use the Enterprise database or agent files.

**3.3.0 RC5 is functionally frozen; K37.7.1 release infrastructure is NOT RELEASE-APPROVED.** Patchplan Home 3.2.3 remains the official baseline. See `IMPLEMENTATION_STATUS.md` for current status and `docs/` for the security model and compatibility.

Versions: server 3.3.0, agent packages 3.2.3, Linux and Windows agents 3.2.0, Guard 3.2.0, agent API 1 ([compatibility](docs/COMPATIBILITY.md)). The agent **package version 3.2.3** is distinct from the previous **server release 3.2.3** (which used agent package 3.1.11).

## Server on Ubuntu with Dockhand and Synology

1. Place the source code in, for example, `/opt/hawser-stacks/patchplan-home`. Use `compose.yaml` as the Dockhand stack.
2. For a new installation, copy `.env.example` to `.env` (mode 600) or configure the equivalent environment variables in Dockhand. Set a unique password of at least 12 characters, preferably stored in a file (see *Passwords in files*). Set `PATCHPLAN_ORIGIN` to your public HTTPS address, for example `https://home.example.se`, and choose a backend deployment mode as described under *Network boundary and transport*. The server will not start without an explicit choice.
3. Configure the reverse proxy (for example Synology) with a valid certificate. It must preserve Host, send exactly one `X-Forwarded-Proto: https`, forward Authorization unchanged and not send an `X-Forwarded-Host` different from Host. Restrict access to the published port with a rule that actually applies to Docker (see *Docker and firewalls*). UFW alone is insufficient.
4. For local development or isolated verification, build and start with a reviewed signed package set (see *Signed agent packages*). For a production deployment use the exact approved registry digest from the protected release procedure; a locally built signed image is not release approval:

```bash
docker compose build --build-arg PATCHPLAN_PACKAGES=prebuilt --build-arg PATCHPLAN_RELEASE_PUBKEY="$RELEASE_PUBKEY" workspace
docker compose up -d --no-build
docker compose ps
docker compose logs --tail 60 workspace
```

The image build runs all Node, Python and Go test suites. The final image can only be built if all suites pass. Without `PATCHPLAN_PACKAGES=prebuilt`, the image builds its own agent packages labelled `UNSIGNED-DEVELOPMENT`. These cannot be installed and the GUI displays a warning. The server needs neither a signing key nor the Docker socket. The container has default memory and CPU limits (`PATCHPLAN_MEMORY_LIMIT`, default 2g; `PATCHPLAN_CPU_LIMIT`, default 2).

### Network boundary and transport (3.3.0)

An HTTPS URL in `PATCHPLAN_ORIGIN` does not prove that traffic to the server is encrypted. The server classifies each request by how it actually arrived. It rejects HTTPS origins accessed without TLS and only trusts forwarded headers (`Forwarded`, `X-Forwarded-*`) from explicitly configured proxy addresses. There is no silent plaintext fallback: a deployment mode must be selected.

| Deployment mode | Configuration | When to use |
|---|---|---|
| End-to-end TLS (recommended over LAN) | `compose.home-https.yaml`; the certificate must cover the origin. The proxy connects to the backend over HTTPS and verifies the certificate. `PATCHPLAN_TRUSTED_PROXIES` optionally specifies the proxy address for client address detection and per-source rate limits. | Proxy on another machine, such as Synology, across a shared LAN |
| Local proxy on the same host (default) | `PATCHPLAN_LISTEN_IP=127.0.0.1`, `PATCHPLAN_BACKEND_TRANSPORT=loopback-proxy`. Only the container gateway, through which Docker forwards host-local traffic, can connect. `PATCHPLAN_TRUSTED_PROXIES` overrides the gateway if the Docker configuration differs. | Proxy running on the Ubuntu VM |
| Isolated HTTP backend network (explicit opt-in) | `PATCHPLAN_BACKEND_TRANSPORT=isolated-http`, `PATCHPLAN_TRUSTED_PROXIES=<proxy IP>/32`, `PATCHPLAN_LISTEN_IP=<backend network address>`. Only the proxy may connect. | Only a dedicated segment without other hosts. **Risk:** passwords, session cookies and agent tokens traverse the segment unencrypted. |

`PATCHPLAN_HOME_ALLOW_HTTP=true` is a test mode only and must not be used in production.

After deployment, check from another LAN host:

```bash
curl -m 5 -sS -o /dev/null -w '%{http_code}\n' http://"<vm-address>":8089/healthz                         # should be unreachable (firewall) or return 403
curl -m 5 -sS -o /dev/null -w '%{http_code}\n' -H 'X-Forwarded-Proto: https' http://"<vm-address>":8089/   # forged header: 403
curl -sS -o /dev/null -w '%{http_code}\n' https://home.example.se/login                                  # via proxy: 200
```

Agents always verify the server certificate against the system trust store. There is no setting to disable verification.

### Passwords in files (N-11)

Environment variables are visible to anyone who can run `docker inspect` on the host. Store passwords in files instead:

```bash
install -d -m 700 secrets
printf '%s' 'a long unique password' > secrets/home-password && chmod 600 secrets/home-password
docker compose -f compose.yaml -f compose.secrets.yaml up -d
```

`PATCHPLAN_HOME_PASSWORD` and `PATCHPLAN_SMTP_PASSWORD` remain supported for existing installations; the server warns on startup. Use `PATCHPLAN_SMTP_PASSWORD_FILE` for SMTP in the same way.

### Docker and firewalls

Docker publishes ports using its own NAT and FORWARD rules, evaluated before UFW rules. A host UFW rule therefore does not normally restrict access to a published container port. Use one of these approaches:

- **iptables (Docker default):** add the rule to the `DOCKER-USER` chain, evaluated before Docker's own rules. Example allowing only proxy 192.168.10.5 to reach port 8089:

  ```bash
  sudo iptables -I DOCKER-USER -p tcp -m conntrack --ctorigdstport 8089 --ctdir ORIGINAL ! -s 192.168.10.5 -j DROP
  sudo ip6tables -I DOCKER-USER -p tcp -m conntrack --ctorigdstport 8089 --ctdir ORIGINAL -j DROP
  sudo netfilter-persistent save
  ```

  `--ctorigdstport` matches the published port even after Docker rewrites the destination to container port 3000.
- **Docker nftables backend:** add an equivalent rule in a dedicated table with the `forward` hook and priority before Docker's rules, and verify it using the check above.
- **Network firewall** (router or Synology) permitting only the proxy to reach the VM port.

TLS does not replace access restrictions. In `loopback-proxy` and `isolated-http` modes the server additionally rejects all connections not originating from a configured proxy.

### Upgrade the server from 3.2.3 (or 3.0.x–3.2.x)

1. Back up the Home data volume, `.env` and any secret files. Never use `docker compose down -v`.
2. Replace the source files with 3.3.0 and preserve `.env`, the Compose project name and the volume.
3. Select a deployment mode: `PATCHPLAN_BACKEND_TRANSPORT=loopback-proxy` (default in `compose.yaml`), `compose.home-https.yaml` for end-to-end TLS, or `isolated-http` with `PATCHPLAN_TRUSTED_PROXIES`. A 3.2.3 configuration without a selection will intentionally fail to start.
4. Build with signed packages and start as above. The database is automatically upgraded with two new columns. Nothing is removed.
5. Existing agents (3.1.x) continue reporting inventory, but the server does not assign maintenance jobs until the host is locally upgraded to agent 3.2.0 (see *Existing agents*). Scheduled jobs wait during this period and may miss their start window. Upgrade hosts promptly after upgrading the server.

Restore and rollback are described in the supplied `MIGRATION-ROLLBACK.md`.

### Restore a backup

Snapshots are stored in `/data/backups` (`patchplan-<timestamp>-<uuid>.sqlite`). Restore always writes to a new file, `/data/restored.sqlite`, and requires an explicit agent-token choice:

```bash
docker compose exec workspace node backup.mjs "<snapshot>" --tokens=revoke   # all agents must re-enroll (recommended after compromise or token revocation)
# or: --tokens=keep                                                    # tokens still valid in current database retained; revoked or changed tokens replaced
docker compose stop workspace
docker compose run --rm --no-deps --entrypoint sh workspace -c \
  'set -e; cd /data; d=pre-restore-$(date +%s); mkdir "$d"; mv patchplan-home.sqlite* "$d"/; mv restored.sqlite patchplan-home.sqlite'
docker compose start workspace
```

`keep` compares against the current database (`/data/patchplan-home.sqlite`) to ensure that a token revoked after the snapshot never becomes valid again. If there is no readable current database, for example after disk failure, `keep` is rejected and only `revoke` is available. Plans and report delivery are paused in the restored database, queued jobs are cancelled and active jobs are marked unknown. The previous database remains in `pre-restore-<timestamp>/`. Sessions end when the server restarts. The restore is recorded in the restored database's security audit log.

## Signed agent packages

Each agent package contains `release.json` (canonical manifest) and `release.sig` (Ed25519). The private key exists only with the release builder, never in the repository, server image or agent package. The server distributes packages but does not establish trust. There is no unsigned fallback.

The release builder works on a separate machine with two keys: a release key for packages and index, and an acceptance key for reviewed test evidence. Full commands are in section 2 of `MIGRATION-ROLLBACK.md`.

```bash
python3 -I scripts/release-gate.py release-packages --pubkey "$RELEASE_PUBKEY" --scope signing      # signing check
python3 -I scripts/release-gate.py release-packages --pubkey "$RELEASE_PUBKEY" --dockerfile Dockerfile \
  --evidence evidence --evidence-pubkey "$ACCEPTANCE_PUBKEY" --git-commit "$RELEASE_COMMIT"         # release acceptance
```

**The signing check** proves that the release set is complete and signed. It checks all required packages, launchers and maintenance tools against `packaging/release-contents.json`, rejects duplicates and unexpected files, and checks hashes, sizes and versions. It is **not release acceptance**.

**Release acceptance** additionally requires:

- Digest-pinned base images in the repository's own committed `Dockerfile` (another Dockerfile or an uncommitted change is not accepted).
- Signed native and build evidence with PASS for every mandatory test case on every mandatory platform (`release/acceptance-requirements.json`, evidence schema v2).
- Binding the server image to the commit, Dockerfile, build configuration, provenance, OCI manifest and index, image ID and CVE scan (K-13). The gate approves only the manifest digest it prints, never a tag.
- A clean checkout of the exact commit covered by the evidence.

The trust model and evidence format are described in [docs/RELEASE-ACCEPTANCE.md](docs/RELEASE-ACCEPTANCE.md), and the tests in `ACCEPTANCE-TEST-PLAN.md`. The gate currently rejects 3.3.0 (NOT RELEASE-APPROVED).

**K27 (RC2):** mandatory CI starts the final development and signed prebuilt
test images with the normal entrypoint, non-root UID and hardened runtime
settings. The signed regression uses an ephemeral CI key and restrictive
prebuilt file permissions; it is not a release image. The separate manual
RC2 lab workflow requires successful CI for its exact main commit, uses only
the existing lab key and verifies health before exporting the image. See
[Synology RC2 lab continuation](docs/RC2-SYNOLOGY-LAB.md).

`release-packages/` contains the packages, `RELEASE-INDEX.json` with `.sig`, `RELEASE-STATUS` (`SIGNED`), `RELEASE-TRUST.txt`, `SHA256SUMS` and `INSTALL-SHA256SUMS`. **Publish `RELEASE-TRUST.txt` through a channel not controlled by the Home server**, such as another website or a signed message. It contains the key ID, public key and SHA-256 of every launcher and package.

## Install an agent (normal workflow)

1. Sign in to Home over HTTPS. Add the host in Host inventory.
2. Under Agent management, select Manage agent and Enroll. Create a one-time code for the correct channel (Linux, Windows Update or WinGet). The code is valid for five minutes and can enroll only one agent once.
3. Click **Copy command** and **compare the launcher SHA-256 in the command against the independently published release trust sheet**. The launcher carries the public release key and verifier, making this comparison the trust decision. Then run the command on the host:
   - Linux: terminal with sudo or root (omit the initial sudo if already root). AMD64 and ARM64 are selected automatically. Bash, Python 3, curl, coreutils, flock, getent and user-management tooling, plus systemd or Alpine OpenRC, are required.
   - Windows: elevated 64-bit PowerShell on x64 Windows. Local execution policy must permit the verified installer. Do not weaken security requirements. WinGet is a separate optional system channel requiring its own code, WinGet for SYSTEM and locally accepted agreements.
4. The launcher verifies the signature and all files before running any package code. On a new host it displays the key ID and asks you to type it to establish the local trust store (`/etc/patchplan-home-release-trust`, `C:\Program Files\Patchplan Home Release Trust`). An existing trust store is never replaced. The package installer independently verifies the package again.
5. Choose local permissions. Confirm expanded permissions and enter the one-time code when prompted.
6. Check last contact, agent version, Guard version and reported permissions under Agent management.

| Local choice | Permission |
|---|---|
| Inventory (default) | Inventory only |
| Managed | Selected patches within locally defined conditions |
| Full | Managed + bulk updates + reboot where supported by the channel |

The server cannot change this choice, use Guard for an action prohibited by local policy or initiate agent upgrades. It displays reported rights; these are not an editable server policy field. Guard's guarantees and limitations are described in [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md).

## Existing agents

### Hosts with the 3.2.3 agent (before 3.3.0)

Run the installation command after comparing the launcher SHA-256. The launcher recognizes the older installation and offers **Migrate** (verified package upgrade to 3.2.3, installing the offline maintenance tool and trust store) or **Uninstall** using the verified package. The agent must be idle and saved journals are preserved.

### Hosts with the 3.3.0 tools

Maintenance is local and works without the server or a valid token. None of the commands downloads code to execute without verification against the local trust store.

In Agent management, **Manage agent** separates enrollment and credential revocation from local maintenance, with one Windows channel at a time. **Package downloads** is a separate manual verification workflow. The reported runtime version is not the installed signed package version.

The interactive maintenance menu is available from package 3.2.2. It presents existing local commands and does not bypass their verification or confirmation rules. Repair, normal removal and enrollment are scoped to the selected Windows channel; upgrade and rollback affect both installed Windows channels. After an interrupted upgrade use the explicit recovery command before opening the menu. Hold release and trust rotation remain explicit CLI operations.

Linux:

```bash
sudo patchplan-home-maint menu
sudo patchplan-home-maint status
sudo patchplan-home-maint repair                 # resumes interrupted installation; recovers interrupted upgrade first
sudo patchplan-home-maint upgrade --download     # or --zip "<file>"; newer signed release only
sudo patchplan-home-maint rollback               # to the previous locally verified release
sudo patchplan-home-maint verify --zip "<file>"
sudo patchplan-home-maint uninstall [--full]
sudo patchplan-home-maint hold-status
sudo patchplan-home-maint release-hold "<CODE>" [--package-state-repaired]
sudo patchplan-home-maint trust show|rotate "<rotation.json>" "<rotation.sig>"|add-local --key "<base64>"
```

Windows (elevated 64-bit PowerShell):

**Interactive menu:** use the Windows PowerShell 5.1 console (`powershell.exe`) or PowerShell 7 (`pwsh.exe`) in an interactive terminal. Windows PowerShell ISE (`powershell_ise.exe`) is not supported by the interactive menu.

```powershell
$m='C:\Program Files\Patchplan Home Guard\Maint-Windows.ps1'
& $m -Operation Menu -Channel windows-update
& $m -Operation Status
& $m -Operation Repair -Channel windows-update
& $m -Operation Upgrade -Download -Channel windows-update        # or -Zip <file>
& $m -Operation RecoverUpgrade                                   # after crash during upgrade or rollback
& $m -Operation Rollback                                         # one step back to saved locally verified release
& $m -Operation Verify -Zip <file>
& $m -Operation Uninstall -Channel winget [-Full]
& $m -Operation HoldStatus -Channel windows-update
& $m -Operation ReleaseHold -Channel windows-update -HoldCode <CODE> [-PackageStateRepaired]
& $m -Operation TrustRotate -Statement rotation.json -Signature rotation.sig
& $m -Operation TrustAddLocal -Key <base64>
```

Upgrades are transactional: backup, marker, file replacement and verification. If interrupted, for example by power failure, the marker becomes a local hold (`UPGRADE_INCOMPLETE`) until `repair` (Linux) or `RecoverUpgrade` (Windows) restores or completes the upgrade. A copy of the preceding release is saved for `rollback` (Linux) and `-Operation Rollback` (Windows). Rollback goes back only one step, never changes local permissions and never returns to a pre-3.3.0 release.

### Local holds

The agent stops accepting new jobs and retains evidence when the outcome of a job is unknown: unreadable journal, interruption after a package operation may have started, or incomplete upgrade. Hold codes are `OUTCOME_UNKNOWN`, `JOURNAL_QUARANTINED`, `HOLD_UNREADABLE` and `UPGRADE_INCOMPLETE`. The server displays the hold but cannot release it. Inspect the host, using `dpkg --audit` or equivalent if appropriate, then release the hold locally with `release-hold` / `ReleaseHold`. The agent never kills an active package operation or repairs dpkg automatically. Reports arriving after the server closed a job are retained only as evidence.

## Production release process (K37)

Maintainers: see [docs/PRODUCTION-RELEASE.md](docs/PRODUCTION-RELEASE.md) for private candidate signing and staging, the required acceptance evidence, and separate, full-gate-controlled publication. Never deploy a lab or unapproved production candidate on production hosts.

K37.4 pins the current Ed25519 public trust roots in [release/trust-roots.json](release/trust-roots.json). SHA-256 fingerprints of the raw 32-byte public keys:

| Role | Key ID | SHA-256 fingerprint |
|---|---|---|
| Production | `49295b9299140d13` | `49295b9299140d13883fb29ae4bd840243a0e4cb00f20e3e2a6281977ef6ae50` |
| Acceptance | `a576de40b3d20a98` | `a576de40b3d20a98358f6fbd79ff0a23001f97474ae63717822d317a5cf38fc1` |
| Lab | `483819e043218689` | `483819e043218689b2dda8bb7a7bbbb72f8bcac0774ae47fcf91e4d89cf9b17e` |

These are public verification keys, not secrets. The lab root is retained for identification of historical test artifacts only. The maintainer must compare all three fingerprints against independently saved offline trust sheets before approving CI signing, and publish the verified production fingerprint via an independent channel. The repository alone cannot independently authenticate its own trust root. Never commit a private key. See [SECURITY.md](SECURITY.md) for reporting and publication safety.


## Reinstallation after uninstall

Use the new installation command and a new one-time code for the correct channel. Do not delete Guard or version pins manually.

- Windows: first choose local permissions for any new installation. After package download, **RECOVER** or **CLEAN** is offered if Guard remains without an agent. RECOVER retains previous local Guard permissions and windows; confirm the displayed permission. CLEAN uses the new local choice and a new all-day maintenance window. Both retain replay markers and previous Guard identity where present. If another channel uses an older Guard, approve UPGRADE first. Both channels must be idle. An approved shared Guard upgrade may remain even if new enrollment fails.
- Linux: choose RECOVER or CLEAN before entering permissions. With RECOVER choose the same profile as before. Manual alternatives are `bash setup.sh --recover https://home.example.se full` and `bash setup.sh --clean https://home.example.se inventory`. Choose the correct profile and follow the confirmation.
- For uninstall, REMOVE means regular removal. FULL moves active version pins into protected history after the last channel. The manual equivalent is `bash setup.sh --full-remove` or `-FullRemoval` with Uninstall-Runner.ps1. Archived Guard data is used for integrity checking and replay protection during the next installation.
- If the local uninstaller reports `PPH_UNINSTALL_UNCONFIRMED`, the runtime may be removed while the server has not revoked its credential. Use Agent management to revoke the affected channel manually and preserve the host history. Linux sends the receipt with direct HTTPS and the system CA store; custom CA/proxy-only environments may need manual revocation. Windows uses the local PowerShell HTTPS trust/proxy configuration. Never disable certificate validation to obtain a receipt.
- RC5 verifies and stages the exact installed Linux manifest before removing the runtime, and serializes removal and pin retirement against other local deployment operations. On both platforms a known conflicting retirement archive blocks full removal of the last channel before runtime removal. If an RC4 full removal removed the runtime but retained active pins, keep the protected state; use RECOVER or CLEAN with a fresh enrollment code and a verified package, or the verified package full-removal procedure after local review. Do not manually erase the trust store, pins or replay history.
- Conflicting remnants, damaged files, unfinished jobs or a protected Restricted profile may require local investigation. Recovery following power failure during file replacement is not guaranteed. Always check last contact and reported permissions afterwards.
- On Linux, `bash setup.sh --recover|--clean <server> <profile>`, `--resume`, `--upgrade`, `--uninstall` and `--full-remove` remain available from an extracted, verified package. `setup.sh` verifies the package first and aborts if its signature is invalid.

## Manual installation and troubleshooting

Agent management → Package downloads. Verify before extraction, either with `patchplan-home-maint verify --zip <file>` on a host with a trust store, or using the launcher (`--verify-zip`). Also compare the package SHA-256 with the release trust sheet.

Linux, as root (use the filename for the correct architecture):

```bash
install -d -m 700 /root/patchplan-home-3.2.3
unzip /root/patchplan-home-3.2.3-linux-amd64.zip -d /root/patchplan-home-3.2.3
cd /root/patchplan-home-3.2.3
PATCHPLAN_HOME_TRUST_KEY="$RELEASE_PUBKEY" bash setup.sh https://home.example.se inventory
systemctl status patchplan-home-agent-go.timer --no-pager
```

`PATCHPLAN_HOME_TRUST_KEY` is needed only on a host without a trust store. On OpenRC, check service status using `rc-service patchplan-home-agent-go status`.

Windows (private administrator directory, elevated 64-bit PowerShell):

```powershell
.\Setup.ps1 -Server https://home.example.se -Channel windows-update -Access Inventory -TrustKey <public-key>
.\Setup.ps1 -Server https://home.example.se -Channel winget -Access Inventory -AcceptWinGetAgreements
```

## Security model

A compromised server, admin session or agent token cannot elevate local policy, change the trusted release key, run arbitrary code or remotely uninstall the agent. Local root/SYSTEM is outside the protection boundary. See [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md) for details, Guard guarantees and exact commands per package manager.

The web UI uses a CSP without inline scripts (`default-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'self'`). All agent-reported text is escaped before display.

## Verification

Run from the source tree (see `IMPLEMENTATION_STATUS.md` for the latest results and the supplied `TEST-MATRIX.md`):

```bash
npm ci --ignore-scripts
PATCHPLAN_TIMEZONE=Europe/Stockholm node --test scripts/*.test.mjs
(cd guard && go test ./...) && (cd tools/release-sign && go test ./...) && (cd agents/windows/go && go test ./...) && (cd agents/go && go test ./...)
for t in release-verify release-gate home-build home-online home-enrollment local-guard-policy reproducible-build ci-migration ci-workflow windows-task-policy docker-build-sim; do python3 -I scripts/$t.test.py; done
python3 -I scripts/check-shared-sources.py
python3 -I scripts/check-ps-structure.py agents/windows/*.ps1 packaging/*.ps1 scripts/*.ps1
unshare -Ur python3 -I scripts/home-setup-isolated.test.py
unshare -Ur python3 -I scripts/ci-migration-test.py --baseline patchplan-home-3.2.3.zip --result migration-result.json   # 3.2.3 migration; PASS only with pinned baseline
```

Native tests on Windows and real Linux distributions, PowerShell, Docker builds, CI and registry lookups of base-image digests have not been performed in the 3.3.0 development environment. They are marked BLOCKED. Chroot, mocks, static analysis and cross-compilation do not count as native tests.

## License

Copyright (C) 2026 Dick Stenqvist (dosenthegit) and Patchplan contributors. Patchplan code and documentation are licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0)](https://github.com/dosenthegit/patchplan/blob/main/LICENSE). This applies to Patchplan itself, not to third-party components. Components included with the Docker image keep their own licenses and notices; for example, Trivy is under Apache License 2.0, documented in `licenses/trivy/`. Review each component’s terms before redistributing the image. Source availability requirements apply when you distribute Patchplan or make a modified version available for network use.

## Older release notes (3.1.x–3.2.x)

The following sections describe older agents that may still be installed before migration.

### Windows TLS in 3.1.7

Copy a new command after the server build. The two installation GET requests disable KeepAlive and also allow retries on ReceiveFailure, ConnectionClosed and KeepAliveFailure without an HTTP response in Windows PowerShell. This does not apply to POST requests. Test in a new elevated PowerShell window without manually selecting TLS. An already enrolled Windows agent needs Upgrade to receive the new transport code. Do not re-enroll a working host.

Enrollment uses .NET with KeepAlive disabled. Download begins with SystemDefault. The TLS setting successful during verified package download is used for enrollment. Successful enrollment saves the setting locally for polling and reporting. An explicit choice such as Tls13 still requires proxy support. Upgrade does not change existing local TLS configuration. Repair offers an explicit local choice of the TLS policy that worked during download; manually use `-Resume -TlsPolicy Tls13`. For manual installation, pass `-TlsPolicy Tls13` to Setup.ps1.

On PPH_ENROLL_UNCONFIRMED, the server may have accepted the code. Check enrollment and create a new code for the correct channel before retrying. Retain Guard.

On identified negotiation failures, TLS 1.3 and then TLS 1.2 are tried where supported. Explicit local Tls12 or Tls13 choices are respected. Certificate verification remains active on every attempt. HTTP errors, denied enrollment, timeouts and identified trust errors do not trigger TLS retries. Windows PowerShell restores the previous process setting in finally. PowerShell 7 uses per-request settings.

The console displays the successful TLS setting for download and enrollment. Check the tlsPolicy field of api-success in runner.log. SystemDefault describes the setting, not the negotiated protocol version. PPH_TLS_001 means no available attempt succeeded. Inspect Schannel, the certificate chain and proxy.

The local test `./scripts/home-tls.test.ps1` simulates failures without network access and checks order, restoration and explicit choices. The PowerShell test was not run in the development environment.

### Guard on Windows in 3.1.7

After the server build, copy the new command for an already installed channel. Run in elevated 64-bit PowerShell and choose Upgrade when both channels are idle. Both use the same Guard and are upgraded together. Check agent version 3.1.10 under Agent management before the next job.

The agent sends only job ID, action, deadline, packages, exclusions and the local profile as UTF-8 without BOM. Missing exclusions become an empty list. A missing package field for a patch job is rejected. The agent does not repeat Guard calls on failure.

In runner.log, guard-decision records the check and its exitCode. Code 20 means invalid JSON or data type, 21 invalid job fields, 22 invalid package name and 23 input read error. Local write errors and timeouts produce guard-transport-failed. Preserve local policy and replay protection when troubleshooting.

From extracted source on a test host with Managed or Full for Windows Update, run `./scripts/home-guard.test.ps1 -InstalledGuard`. It uses an expired deadline and expects code 13. Without the switch, only serialization is tested. Windows and Go tests were prepared but not run here. The previously denied KB installation needs validation on Windows.

### Local Windows uninstall without server contact (3.1.7 or later)

Run in elevated 64-bit PowerShell. Wait until the agent is idle. The installer's locally pinned uninstaller verifies its files against the build manifest, and requires neither a token nor HTTPS access:

```powershell
& 'C:\Program Files\Patchplan Home Guard\Uninstall-Runner.ps1' -Channel windows-update
& 'C:\Program Files\Patchplan Home Guard\Uninstall-Runner.ps1' -Channel winget -WinGetSystem
```

Add `-FullRemoval` on the last channel to move Guard into protected history. Unfinished jobs block uninstall: do not delete journals. Revoke the old token or confirm removal in the GUI afterwards. Obtain a new code on reinstallation. The local uninstaller is installed by a new installation or successful upgrade to 3.1.7. For older versions, use the verified manual ZIP.

Windows Home supports x64, Windows Update and optional WinGet under SYSTEM. Windows with a Program Files path other than `C:\Program Files` is explicitly rejected. See [WINDOWS-VALIDATION.md](WINDOWS-VALIDATION.md) for validation, troubleshooting and remaining Windows tests.

### Windows 3.1.10 – upgrade with a saved job

Choose Upgrade when both channels are idle. Leave journals in place. Upgrade checks tasks, locks and journals per channel. Following verified file replacement it attempts to send any saved result over HTTPS. PPH_RESULT_CONFIRMED means the server acknowledged the result. PPH_RESULT_STALE means the server already ended the job with a different result. Both retain the journal as reported-&lt;job-id&gt;.json in the protected agent directory until the channel is uninstalled. PPH_REPORT_DEFERRED leaves the journal for retry on the next scheduled run. Check server connectivity and runner.log if this persists.

Interrupted executing is reported as unknown on the next run. Check inventory before requesting a new job. For reboot, the previous reboot is checked; recovery does not request another reboot. An active run, locked channel, unresolved reservation (claiming), conflicting journals or failed journal validation still block upgrading. A previously disabled task requires local Repair to resume. Active journals must still be resolved before uninstall.

### Linux 3.1.9 – upgrade with a saved job

Run the installation command on the host and select Upgrade. Upgrade checks that the agent is idle and takes its exclusive lock. Upgrade and Resume both verify journal owner, permissions, job ID, channel and phase. Upgrade preserves pending.json without executing the job. The upgraded agent handles the journal before new jobs on startup.

- result is resent until acknowledged by the server, after which the journal replaces last-result.json in the private state directory. Only the latest result is kept there.
- executing is reported as unknown. Check fresh inventory before requesting further actions.
- reboot is checked against boot ID without requesting another reboot. After ten minutes without confirmation, the outcome is reported unknown.
- An active run, unresolved reservation (claiming), pending migration or invalid journal blocks upgrade. Check the agent log and preserve the journal. Pending jobs still block uninstall.

Linux results are reported on the next agent run. If the server is unreachable, the result remains saved. Check the last reported version and job status under Agent management after reconnecting.
