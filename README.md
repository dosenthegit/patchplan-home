# Patchplan Home Edition 3.3.0

Home is a standalone, self-hosted project. The server and agents are built together in a local Docker image. Never install Home in an Enterprise stack or use the Enterprise database or agent files.

**3.3.0 is a release candidate and NOT RELEASE-APPROVED.** The decision and what is missing: [docs/release-3.3.0/RELEASE-READINESS.md](docs/release-3.3.0/RELEASE-READINESS.md).

3.3.0 starts a new generation. All components have version 3.3.0 ([versions and compatibility](docs/COMPATIBILITY.md)). Earlier installations and databases are refused unchanged, never migrated or deleted (see *Older installations*).

| Document | For |
|---|---|
| This file | Installing and running Home |
| [docs/MAINTENANCE.md](docs/MAINTENANCE.md) | Upgrade, rollback, recovery, holds, key rotation |
| [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md) | What Home protects against and what it does not |
| [docs/AGENT-PROTOCOL.md](docs/AGENT-PROTOCOL.md) | The complete agent protocol |
| [docs/PRODUCTION-RELEASE.md](docs/PRODUCTION-RELEASE.md), [docs/RELEASE-ACCEPTANCE.md](docs/RELEASE-ACCEPTANCE.md), [docs/RISK-BASED-RELEASE.md](docs/RISK-BASED-RELEASE.md) | Making a release |
| [ACCEPTANCE-TEST-PLAN.md](ACCEPTANCE-TEST-PLAN.md), [ACCEPTANCE-MATRIX.md](ACCEPTANCE-MATRIX.md), [lab/README.md](lab/README.md) | Testing a release |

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

### Passwords in files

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

### What the login protects, and what it does not

Home has one administrator account with a password; there is no second factor. Failed logins are limited per source address and in total. Behind a proxy the server sees the real address only if `PATCHPLAN_TRUSTED_PROXIES` covers the proxy **and** the proxy adds the client address to `X-Forwarded-For`. If either is missing, all clients share one source: someone who guesses passwords can then lock out the administrator for a while. Therefore:

- Do not expose the login to the internet. Use a VPN, or an access rule or authentication in the proxy. Agents only need `/api/runner/` and `/install/`.
- Configure the forwarded address and check that `PPH_AUTH` lines in the log show the real client address.
- Use a unique password of at least 16 characters in a secret file.

### Older installations

A database from before 3.3.0 is refused with `PPH_DATABASE_UNSUPPORTED` and not changed. Keep that volume for its history. Give the stack a new, empty volume and enroll the hosts again; the installation command offers a verified local removal of the old agent first.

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

The release builder works on a separate machine with two keys: a release key for packages and index, and an acceptance key for reviewed test evidence. The release runs in the protected workflow described in [docs/PRODUCTION-RELEASE.md](docs/PRODUCTION-RELEASE.md).

```bash
python3 -I scripts/release-gate.py release-packages --pubkey "$RELEASE_PUBKEY" --scope signing      # signing check
python3 -I scripts/release-gate.py release-packages --pubkey "$RELEASE_PUBKEY" --dockerfile Dockerfile \
  --evidence evidence --evidence-pubkey "$ACCEPTANCE_PUBKEY" --git-commit "$RELEASE_COMMIT"         # release acceptance
```

**The signing check** proves that the release set is complete and signed. It checks all required packages, launchers and maintenance tools against `packaging/release-contents.json`, rejects duplicates and unexpected files, and checks hashes, sizes and versions. It is **not release acceptance**.

**Release acceptance** additionally requires:

- Digest-pinned base images in the repository's own committed `Dockerfile` (another Dockerfile or an uncommitted change is not accepted).
- Signed native and build evidence with PASS for every mandatory test case on every mandatory platform (`release/acceptance-requirements.json`, evidence schema v2).
- Binding the server image to the commit, Dockerfile, build configuration, provenance, OCI manifest and index, image ID and CVE scan. The gate approves only the manifest digest it prints, never a tag.
- A clean checkout of the exact commit covered by the evidence.

The trust model and evidence format are described in [docs/RELEASE-ACCEPTANCE.md](docs/RELEASE-ACCEPTANCE.md).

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

## Agent maintenance

Maintenance is local and works without the server or a valid token. No command runs code that was not verified against the local trust store.

In Agent management, **Manage agent** separates enrollment and credential revocation from local maintenance, with one Windows channel at a time. **Package downloads** is a separate manual verification workflow. The reported runtime version is not the installed signed package version.

The interactive maintenance menu presents existing local commands and does not bypass their verification or confirmation rules. Repair, normal removal and enrollment are scoped to the selected Windows channel; upgrade and rollback affect both installed Windows channels. After an interrupted upgrade use the explicit recovery command before opening the menu. Hold release and trust rotation remain explicit CLI operations.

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

Upgrades are transactional and can be rolled back one step. Interrupted upgrades, local holds, and recovery: [docs/MAINTENANCE.md](docs/MAINTENANCE.md).

## Release keys

Maintainers: see [docs/PRODUCTION-RELEASE.md](docs/PRODUCTION-RELEASE.md) for private candidate signing and staging, the required acceptance evidence, and separate, full-gate-controlled publication. Never deploy a lab or unapproved production candidate on production hosts.

The repository pins the current Ed25519 public trust roots in [release/trust-roots.json](release/trust-roots.json). SHA-256 fingerprints of the raw 32-byte public keys:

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
- A known conflicting retirement archive blocks full removal of the last channel before runtime removal.
- Conflicting remnants, damaged files, unfinished jobs or a protected Restricted profile may require local investigation. Always check last contact and reported permissions afterwards.
- On Linux, `bash setup.sh --recover|--clean <server> <profile>`, `--resume`, `--upgrade`, `--uninstall` and `--full-remove` remain available from an extracted, verified package. `setup.sh` verifies the package first and aborts if its signature is invalid.

## Manual installation and troubleshooting

Agent management → Package downloads. Verify before extraction, either with `patchplan-home-maint verify --zip <file>` on a host with a trust store, or using the launcher (`--verify-zip`). Also compare the package SHA-256 with the release trust sheet.

Linux, as root (use the filename for the correct architecture):

```bash
install -d -m 700 /root/patchplan-home-3.3.0
unzip /root/patchplan-home-3.3.0-linux-amd64.zip -d /root/patchplan-home-3.3.0
cd /root/patchplan-home-3.3.0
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

```bash
npm ci --ignore-scripts
PATCHPLAN_TIMEZONE=Europe/Stockholm node --test scripts/*.test.mjs
for m in agents/go agents/windows/go guard tools/release-sign; do (cd "$m" && go vet ./... && go test ./...); done
for t in scripts/*.test.py; do case $t in *home-setup-isolated*) ;; *) python3 -I "$t" || break ;; esac; done
sudo python3 -I scripts/home-setup-isolated.test.py          # installation flows in a chroot
python3 -I scripts/check-shared-sources.py && python3 -I scripts/check-git-files.py
```

Windows (PowerShell 5.1 and 7): `scripts/*.test.ps1`. CI (`.github/workflows/ci.yml`) runs everything, builds the image and starts it. These are regression tests; real machines are tested with [lab/](lab/README.md).

## License

Copyright (C) 2026 Dick Stenqvist (dosenthegit) and Patchplan contributors. Patchplan code and documentation are licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0)](https://github.com/dosenthegit/patchplan/blob/main/LICENSE). This applies to Patchplan itself, not to third-party components. Components included with the Docker image keep their own licenses and notices; for example, Trivy is under Apache License 2.0, documented in `licenses/trivy/`. Review each component’s terms before redistributing the image. Source availability requirements apply when you distribute Patchplan or make a modified version available for network use.
