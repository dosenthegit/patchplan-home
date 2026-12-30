# Patchplan Home Edition

Home is a standalone, self-hosted project for Linux and Windows patch management. The approved Docker image contains the server and its signed agent packages. Never install Home in an Enterprise stack or use the Enterprise database or agent files.

**The latest official production release is 3.4.2, published on 31 December 2026.** [GitHub release and assets](https://github.com/dosenthegit/patchplan-home/releases/tag/v3.4.2) · [Changelog](CHANGELOG.md) · [Upgrade](docs/MAINTENANCE.md#from-341-to-342). 3.4.2 changes only the server; its agents and packages stay 3.4.1 and Guard 3.3.0. From 3.4.0 or earlier the database gets a new schema: read [that part of the upgrade guide](docs/MAINTENANCE.md#from-340-to-341) first, because going back then needs more than the earlier image. The source on `main` can be ahead of the published release; the [changelog](CHANGELOG.md) says which version is not published yet. The public container registry is GitHub Container Registry (GHCR), not Docker Hub.

3.3.0 started a new generation ([versions and compatibility](docs/COMPATIBILITY.md)). Earlier installations and databases are refused unchanged, never migrated or deleted (see *Older installations*).

| Document | For |
|---|---|
| This file | Installing and running Home |
| [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) | Supported architectures, versions and test coverage |
| [docs/MAINTENANCE.md](docs/MAINTENANCE.md) | Upgrade, rollback, recovery, holds, key rotation |
| [docs/SERVER-POLICY.md](docs/SERVER-POLICY.md), [docs/SMTP.md](docs/SMTP.md) | Deployment-managed settings, email recipients and SMTP setup |
| [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md) | What Home protects against and what it does not |
| [docs/AGENT-PROTOCOL.md](docs/AGENT-PROTOCOL.md) | The complete agent protocol |
| [docs/PRODUCTION-RELEASE.md](docs/PRODUCTION-RELEASE.md), [docs/RELEASE-ACCEPTANCE.md](docs/RELEASE-ACCEPTANCE.md), [docs/RISK-BASED-RELEASE.md](docs/RISK-BASED-RELEASE.md) | Making a release |
| [ACCEPTANCE-TEST-PLAN.md](ACCEPTANCE-TEST-PLAN.md), [ACCEPTANCE-MATRIX.md](ACCEPTANCE-MATRIX.md), [lab/README.md](lab/README.md) | Optional extended validation (not a release gate) |

## Install the production server

The published server image is Linux AMD64 (x86-64). The Linux agents support AMD64 and ARM64, and the Windows agents support x64. No local build, compiler, signing key or Docker socket is required for the server.

1. Obtain the source archive or check out the matching release tag from the [official release](https://github.com/dosenthegit/patchplan-home/releases/tag/v3.4.2). Copy the Compose files and `.env.example` to a private deployment directory. For example, on a Linux host use `/opt/patchplan-home`; on a Synology NAS use a dedicated project directory under a Docker shared folder. Do not copy old databases into a new installation.
2. Obtain `APPROVED-IMAGE.txt` from that release and verify the release identity against a trusted publication record. Use its **Approved image** (manifest digest), not the candidate registry, the mutable tag alone or a locally built image. The approved image of the latest published release, 3.4.2, is:

   ```text
   ghcr.io/dosenthegit/patchplan-home@sha256:c899eaf3bd2dde4cafde360b80a34a0c4e0f60bc63ca03bd167799a37c058a2f
   ```

3. In your deployment copy of [compose.yaml](compose.yaml), remove `build: .` and replace the `image:` value of `workspace` with that exact reference. Keep all other service settings, including UID 1000, read-only root filesystem, dropped capabilities, resource limits and the persistent `home-data` volume. Do not modify the repository copy. Keep the same project name and volume for subsequent upgrades.
4. Create your private environment file:

   ```bash
   umask 077
   cp -n .env.example .env
   chmod 600 .env
   ```

   Edit `.env`: set the HTTPS origin, IANA time zone, listen address, port and backend mode for your environment. For a proxy on the same host, for example:

   ```dotenv
   PATCHPLAN_TIMEZONE=Europe/Stockholm
   PATCHPLAN_ORIGIN=https://home.example.se
   PATCHPLAN_LISTEN_IP=127.0.0.1
   PATCHPLAN_PORT=8089
   PATCHPLAN_BACKEND_TRANSPORT=loopback-proxy
   PATCHPLAN_TRUSTED_PROXIES=
   PATCHPLAN_HOME_USERNAME=admin
   PATCHPLAN_HOME_PASSWORD=
   COMPOSE_FILE=compose.yaml:compose.secrets.yaml
   ```

   `COMPOSE_FILE` is the permanent selection of Compose files: every later command, restart and upgrade in this directory uses it. For direct TLS or a TLS backend use `compose.yaml:compose.secrets.yaml:compose.home-https.yaml`. An `export` in a shell or `-f` options are gone at the next start.

   Replace the example origin with your own DNS name and arrange a trusted TLS certificate. Set a unique administrator password (at least 16 characters recommended; the application requires at least 12 characters and at most 512 bytes). A second factor is optional and recommended: [Two-factor sign-in](docs/MAINTENANCE.md#two-factor-sign-in). Leave the password variable empty when using the recommended [password file](#passwords-in-files). Never commit deployment configuration or credentials.

5. Configure the reverse proxy and firewall according to [Network boundary and transport](#network-boundary-and-transport-330). A remote proxy on a shared LAN must use a TLS-protected backend. Do not publish the administrator login directly to the internet.
6. Pull and start the approved image. The following example uses the password-file overlay and a proxy on the same Docker host:

   ```bash
   # Create the password file first as described below, then:
   docker compose config --quiet
   docker compose pull workspace
   docker compose up -d --no-build
   docker compose ps
   docker compose logs --tail 60 workspace
   ```

   Never use a build or rebuild operation for the production project.
7. Verify the network boundary before signing in. Check container health, the HTTPS login, and that unauthorized direct backend access is blocked. Then [install agents](#install-an-agent-normal-workflow) with a new one-time enrollment code and independently verified release trust information.

### Optional server policy and email notifications

Automatic database backups run every 24 hours by default and seven copies are kept on the data volume. They do not replace an external backup. Email alerts are off until SMTP and recipients are configured; the GUI and the log say so.

Settings policy fields are read-only by design, including Email alerts. Configure permanent recipients and other policy values in a private, read-only `server-policy.json` using the supplied `compose.policy.yaml` overlay or an equivalent bind mount. See [Server policy](docs/SERVER-POLICY.md) for installation, defaults and all supported keys. Configure SMTP separately using [SMTP setup](docs/SMTP.md), which supports compatible providers and includes Gmail only as an example. A test email does not save automatic alert recipients. Preserve the existing Compose selection and recreate the workspace without building.

### Synology Container Manager and Dockhand

Use the same production Compose specification and environment values in the project UI, not a local Dockerfile build. On Synology, place the deployment files in the chosen project directory and select the Compose file there. If a UI cannot combine overlays or read an environment file, incorporate the required settings of the supplied overlays into the local project YAML, or run the Compose CLI on the Docker host. Preserve the service restrictions and secret permissions. The DNS name and certificate belong to the HTTPS origin; the internal listening port is only the reverse proxy's destination. A same-host proxy can use `127.0.0.1:<published-port>` after verifying that it can reach the container; a proxy on another host uses the TLS backend described below. Do not use privileged mode or host networking to solve deployment problems.

### Docker network selection

The stock Compose file creates a project bridge network. Before starting on a host with other workloads, inspect existing Docker networks and the host's LAN, VLAN, VPN and routed subnets:

```bash
docker network ls
docker network ls -q | xargs -r docker network inspect --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}'
ip route
```

If Docker's automatic allocation would overlap any network you use, select an unused private subnet and configure IPAM in the local Compose copy. For example, only if this range is confirmed unused:

```yaml
networks:
  default:
    driver: bridge
    ipam:
      config:
        - subnet: 172.30.250.0/24
```

Do not copy this range blindly. Do not remove or reconfigure another project's network. When changing a project network, preserve the data volume and verify the trusted proxy address and firewall rules again. With `loopback-proxy`, the Docker gateway is the default trusted proxy.

### Local development and isolated verification

The checked-in [compose.yaml](compose.yaml) intentionally retains `build: .` and a local image name for source builds. Use a separate deployment directory and project/volume. To build a locally signed image with a reviewed package set (never the production deployment):

```bash
docker compose build --build-arg PATCHPLAN_PACKAGES=prebuilt --build-arg PATCHPLAN_RELEASE_PUBKEY="$RELEASE_PUBKEY" workspace
docker compose up -d --no-build
docker compose ps
docker compose logs --tail 60 workspace
```

The image build runs the Node, Python and Go test suites. Without `PATCHPLAN_PACKAGES=prebuilt`, it builds its own agent packages labelled `UNSIGNED-DEVELOPMENT`. These cannot be installed and the GUI displays a warning. A locally built signed image is not release approval. The production container has default memory and CPU limits (`PATCHPLAN_MEMORY_LIMIT`, default 2g; `PATCHPLAN_CPU_LIMIT`, default 2).

### Network boundary and transport (3.3.0)

An HTTPS URL in `PATCHPLAN_ORIGIN` does not prove that traffic to the server is encrypted. The server classifies each request by how it actually arrived. It rejects HTTPS origins accessed without TLS and only trusts forwarded headers (`Forwarded`, `X-Forwarded-*`) from explicitly configured proxy addresses. There is no silent plaintext fallback: a deployment mode must be selected.

| Deployment mode | Configuration | When to use |
|---|---|---|
| End-to-end TLS (recommended over LAN) | `compose.home-https.yaml`; the certificate must cover the name used by the proxy to verify the backend (normally the origin). Set `PATCHPLAN_TLS_DIR` to the host directory containing `fullchain.pem` and `privkey.pem`, readable by container UID 1000. Bind the port to the intended host interface. The proxy connects to the backend over HTTPS and verifies the certificate and name. `PATCHPLAN_TRUSTED_PROXIES` optionally specifies the proxy address for client address detection and per-source rate limits. | Proxy on another machine, such as Synology, across a shared LAN |
| Local proxy on the same host (default) | `PATCHPLAN_LISTEN_IP=127.0.0.1`, `PATCHPLAN_BACKEND_TRANSPORT=loopback-proxy`. Only the container gateway, through which Docker forwards host-local traffic, can connect. `PATCHPLAN_TRUSTED_PROXIES` overrides the gateway if the Docker configuration differs. | Proxy running on the Docker host, including a supported same-host NAS reverse proxy |
| Isolated HTTP backend network (explicit opt-in) | `PATCHPLAN_BACKEND_TRANSPORT=isolated-http`, `PATCHPLAN_TRUSTED_PROXIES=<proxy IP>/32`, `PATCHPLAN_LISTEN_IP=<backend network address>`. Only the proxy may connect. | Only a dedicated segment without other hosts. **Risk:** passwords, session cookies and agent tokens traverse the segment unencrypted. |

`PATCHPLAN_HOME_ALLOW_HTTP=true` is a test mode only and must not be used in production.

For either proxy mode, preserve Host, set exactly one `X-Forwarded-Proto: https` and pass Authorization unchanged. Do not set an `X-Forwarded-Host` different from Host. The proxy must control the forwarded client address; do not allow clients to supply trusted forwarded headers. Set one kind of header and remove the other: a proxy that writes `X-Forwarded-For` must delete `Forwarded` from the request. If both name a client and the addresses differ, the server answers 400. Restrict the backend port to the expected source with a firewall that applies to Docker.

After deployment, check from another LAN host. Substitute your own backend address, port and origin. These examples apply to proxy deployments (for a TLS backend, also check that the direct HTTPS port cannot be reached from an unauthorized LAN host):

```bash
curl -m 5 -sS -o /dev/null -w '%{http_code}\n' http://"<vm-address>":8089/healthz                         # HTTP proxy mode: unreachable (firewall) or 403
curl -m 5 -sS -o /dev/null -w '%{http_code}\n' -H 'X-Forwarded-Proto: https' http://"<vm-address>":8089/   # HTTP proxy mode: unreachable or 403
curl -sS -o /dev/null -w '%{http_code}\n' https://home.example.se/login                                  # via proxy: 200
```

Agents always verify the server certificate against the system trust store. There is no setting to disable verification.

### Passwords in files

Environment variables are visible to anyone who can run `docker inspect` on the host. Store passwords in files instead. The example uses Bash on the Docker host:

```bash
umask 077
install -d -m 700 secrets
# Run only for a new installation; do not overwrite an existing secret.
if [ ! -e secrets/home-password ]; then
  read -r -s -p 'New administrator password: ' password
  printf '\n'
  printf '%s' "$password" > secrets/home-password
  unset password
fi
chmod 600 secrets/home-password
# If necessary, as the host administrator, set the owner so UID 1000 can read it.
sudo chown 1000:1000 secrets/home-password
```

Use `compose.secrets.yaml` together with the production Compose copy as shown above. A file-backed Compose secret may retain the source file ownership and mode: confirm the mapped container UID 1000 can read it without granting access to other users (see [Compose secrets](https://docs.docker.com/compose/how-tos/use-secrets/)). For rootless or user-namespace deployments use the appropriate mapped host UID instead. Keep the host directory private and never log the file contents. For a first installation verify the password meets the minimum before starting the container; do not overwrite a working secret accidentally.

`PATCHPLAN_HOME_PASSWORD` and `PATCHPLAN_SMTP_PASSWORD` remain supported for existing installations; the server warns on startup. Use `PATCHPLAN_SMTP_PASSWORD_FILE` for SMTP in the same way.

### Docker and firewalls

Docker publishes ports using its own NAT and FORWARD rules, evaluated before UFW rules. A host UFW rule therefore does not normally restrict access to a published container port. Use one of these approaches:

- **iptables (Docker default):** restrict the specific published IPv4 address and port in the `DOCKER-USER` chain, evaluated before Docker's own rules. The example uses documentation-only addresses: replace both with the actual Docker host address and the authorized remote proxy address before applying it. This example is for a remote proxy, not a localhost-only binding.

  ```bash
  sudo iptables -I DOCKER-USER -p tcp -m conntrack --ctorigdst 192.0.2.10 --ctorigdstport 8089 --ctdir ORIGINAL ! -s 192.0.2.20 -j DROP
  ```

  The original destination address and port match even after Docker rewrites the destination to container port 3000. If IPv6 is published, restrict the specific IPv6 destination and authorized proxy equivalently, or do not publish on IPv6. Check the rules from an unauthorized host and confirm other services still work before making the rules persistent using your host's supported method. Do not flush Docker's rules or change the global forwarding policy.
- **Docker nftables backend:** add an equivalent rule in a dedicated table with the `forward` hook and priority before Docker's rules, and verify it using the check above.
- **Network firewall** (router or Synology) permitting only the proxy to reach the VM port.

TLS does not replace access restrictions. In `loopback-proxy` and `isolated-http` modes the server additionally rejects all connections not originating from a configured proxy.

### What the login protects, and what it does not

Home has one administrator account with a password and, if you switch it on, an authentication code (TOTP). Without the second factor a known password is enough. Failed logins are limited per source address and in total. Behind a proxy the server sees the real address only if `PATCHPLAN_TRUSTED_PROXIES` covers the proxy **and** the proxy adds the client address to `X-Forwarded-For`. If either is missing, all clients share one source: someone who guesses passwords can then lock out the administrator for a while. Therefore:

- Do not expose the login to the internet. Use a VPN, or an access rule or authentication in the proxy. Agents only need `/api/runner/` and `/install/`.
- Configure the forwarded address and check that `PPH_AUTH` lines in the log show the real client address.
- Use a unique password of at least 16 characters in a secret file.
- Switch on the [second factor](docs/MAINTENANCE.md#two-factor-sign-in): save the setting once, then `sudo python3 scripts/home-totp.py setup` on the Docker host, scan the QR code, and recreate the server with your usual start procedure. It does not protect against a phishing page that passes the code on at once, or against a stolen session.

### Older installations

A database from before 3.3.0 is refused with `PPH_DATABASE_UNSUPPORTED` and not changed. Keep that volume for its history. Give the stack a new, empty volume and enroll the hosts again; the installation command offers a verified local removal of the old agent first.

### Restore a backup

The server makes a verified backup every 24 hours and keeps seven (`backupHours` and `keep` in the [server policy](docs/SERVER-POLICY.md)); you can also make one in Settings, Backup. These copies are on the same volume as the database: export them to storage outside the Docker volume. Keep the deployment configuration and secret files in protected backup storage. See [server upgrades](docs/MAINTENANCE.md#upgrade-the-server) before updating. Use the same Compose project and selected overlays for these commands.

Snapshots are stored in `/data/backups` (`patchplan-<timestamp>-<uuid>.sqlite`). Restore always writes to a new file, `/data/restored.sqlite`, and requires an explicit agent-token choice:

```bash
docker compose exec workspace node backup.mjs "<snapshot>" --tokens=revoke   # all agents must re-enroll (recommended after compromise or token revocation)
# or: --tokens=keep                                                    # tokens still valid in current database retained; revoked or changed tokens replaced
docker compose stop workspace
docker compose run --rm --no-deps --entrypoint sh workspace -c \
  'set -e; cd /data; d=pre-restore-$(date +%s); mkdir "$d"; mv patchplan-home.sqlite* "$d"/; mv restored.sqlite patchplan-home.sqlite'
docker compose start workspace
```

`keep` compares against the current database (`/data/patchplan-home.sqlite`) to ensure that a token revoked after the snapshot never becomes valid again. If there is no readable current database, for example after disk failure, `keep` is rejected and only `revoke` is available. Plans and report delivery are paused in the restored database, queued jobs are cancelled and active jobs are marked unknown. The previous database remains in `pre-restore-<timestamp>/`. The state of the second factor in `/data/sign-in/` is not touched; if you restore the whole volume instead, [make a new key](docs/MAINTENANCE.md#two-factor-sign-in). Sessions end when the server restarts. The restore is recorded in the restored database's security audit log.

## Signed agent packages

Each agent package contains `release.json` (canonical manifest) and `release.sig` (Ed25519). The private key exists only with the release builder, never in the repository, server image or agent package. The server distributes packages but does not establish trust. There is no unsigned fallback.

A release is started by hand on `main` and approved twice; everything between is automatic: [docs/PRODUCTION-RELEASE.md](docs/PRODUCTION-RELEASE.md). What must be shown before something is published, and what is not tested for every release: [docs/RELEASE-ACCEPTANCE.md](docs/RELEASE-ACCEPTANCE.md), [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

```bash
python3 -I scripts/release-gate.py release-packages --pubkey "$RELEASE_PUBKEY" --scope signing      # is this set complete and signed?
```

This check proves that the release set is complete and signed. It compares all packages, launchers and maintenance tools with `packaging/release-contents.json`, rejects duplicates and unexpected files, and checks hashes, sizes and versions. It is **not** a release approval.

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

Maintainers: see [docs/PRODUCTION-RELEASE.md](docs/PRODUCTION-RELEASE.md) for the release workflow and its two approvals. Never deploy a lab or unapproved production candidate on production hosts.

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
install -d -m 700 /root/patchplan-home-3.4.1
unzip /root/patchplan-home-3.4.1-linux-amd64.zip -d /root/patchplan-home-3.4.1
cd /root/patchplan-home-3.4.1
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
for t in scripts/*.test.py; do case $t in *home-setup-isolated*|*home-totp*) ;; *) python3 -I "$t" || break ;; esac; done
sudo python3 -I scripts/home-setup-isolated.test.py          # installation flows in a chroot
sudo python3 -I scripts/home-totp.test.py                    # host tool for the second factor
python3 -I scripts/check-shared-sources.py && python3 -I scripts/check-git-files.py
```

Windows (PowerShell 5.1 and 7): `scripts/*.test.ps1`. Every pull request and `main` get the quick check `rapid-ci.yml`. The complete CI, `ci.yml`, is started by hand before a release: it runs everything, builds the images, starts and scans them. How a release is made: [PRODUCTION-RELEASE.md](docs/PRODUCTION-RELEASE.md). These are developer regression tests; end-to-end release acceptance also runs automatically. The 272-result native machine catalogue in [lab/](lab/README.md) is optional extended validation, not a mandatory release step.

## License

Copyright (C) 2026 Dick Stenqvist (dosenthegit) and Patchplan contributors. Patchplan code and documentation are licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE). This applies to Patchplan itself, not to third-party components. Components included with the Docker image keep their own licenses and notices; for example, Trivy is under Apache License 2.0, documented in `licenses/trivy/`. Review each component’s terms before redistributing the image. Source availability requirements apply when you distribute Patchplan or make a modified version available for network use.
