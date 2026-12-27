# Security model

What Home protects against, what the local Guard guarantees, and which commands agents run.

## Threat model and protection boundary

| Component | Assumption | Consequence |
|---|---|---|
| Server (container, database, admin session) | May be compromised | Server can only *offer* jobs within the host's existing local policy. It cannot elevate policy, change trusted release key, execute arbitrary code or remotely uninstall the agent. |
| Host agent token | May be compromised | Token can forge reports for its own host and channel but cannot affect other hosts. Reports arriving after a closed job are retained only as evidence (`lateReport`) and never release a hold. |
| Local root / SYSTEM | Outside protection boundary | Local root can modify or remove Guard, policy and trust store. Home does not protect against local administrators. |
| Release builder private key | Exists only with release builder | Must never reside in repository, server image or agent package. Server distributes releases but does not establish trust. |

## Deployment-managed server policy

The deployment administrator controls the read-only server policy file, including automatic email alert recipients, patch deadlines, maintenance windows, team restrictions, inventory/contact thresholds and backup settings. The web administrator cannot persist changes to these policy fields. The SMTP test is a separate operation and does not change alert recipients. Keeping the policy outside the writable database limits persistent policy changes through the application; it does not prevent a compromised process from using its available SMTP or job-submission capabilities. The deployment administrator remains trusted, and startup checks are diagnostics rather than attestation.

Server policy does not grant local agent permissions or change release trust, Guard, replay protection or rollback protection. See [Server policy](SERVER-POLICY.md) for configuration and [SMTP](SMTP.md) for transport and secret handling.

## Local Guard: guarantees

Guard (`patchplan-guard`) is a locally installed program. It has no network access, runs no commands and uses no paths or keys selected by the server. The agent consults Guard before each job; only `admitted` (0) allows execution.

Guard checks the following in order:

1. **Policy file integrity.** Policy file (`<channel>.json`), manifest and replay directory must be owned by and writable only by root/SYSTEM or Administrators, without reparse points or symlinks in paths. Manifest SHA-256 must match policy `manifestSHA256`; installed files must match the manifest. Any mismatch returns code 10 or 11.
2. **Validity period.** Job deadline must be in the future and at most 24 hours ahead.
3. **Local UTC window.** `startUTC`–`endUTC` is specified in minutes (0–1440) and set only locally. The server cannot move it.
4. **Permissions.** `allowPatch`, `allowPatchAll` and `allowReboot` are set only locally on initial Guard configuration. Refresh (`Configure-Guard -Refresh` on Windows, `configure-guard-linux.py --refresh` invoked by Linux maint during upgrade) preserves flags, window and approval key. It aborts if local agent settings have lower permissions than policy. Elevation requires fresh local administrator configuration.
5. **Job shape.** Action must be the channel or `reboot`. At most 50 packages and 2,500 exclusions; names must obey shared grammar (`shared_strict.go`, same rules in agents and Runner.ps1).
6. **Restricted profile.** Each job requires an Ed25519 signature from an approval key installed locally by the administrator. Signature covers device, channel, job ID, action, deadline, packages and exclusions.
7. **Replay and rate protection.** Each job ID may be used once; deadline must exceed a persistent monotonic boundary. Guard approves at most one job per UTC minute and one reboot per UTC day. A crash after marker creation consumes permission, failing closed.
8. **Release verification.** `release-verify`, `rotation-verify` and `trust-show` operate against the local trust store and follow the same rules as launcher and maintenance tools.

### What Guard does not guarantee

- **Package contents.** Guard controls *which* operations run and *when*, not what legitimate packages do. Packages from configured repositories execute their own installation scripts with root/SYSTEM permissions (dpkg maintainer scripts, RPM scriptlets, apk triggers, MSI custom actions, WinGet installers). OS manages repositories and their signing keys, not Patchplan.
- **Selection within allowed jobs.** With `allowPatchAll`, the server may request all offered updates within the window.
- **Server-controlled exclusions.** Server-supplied exclusions (excluded) are a convenience, not a local security boundary; a compromised server can omit them. Packages that must never update must be locked locally (`apt-mark hold`, `dnf versionlock`, `zypper addlock`, `/etc/apk/world`, WSUS/GPO or WinGet pin).
- **Local root.** Local root/SYSTEM can change Guard, outside the model.
- **Inventory.** Agent inventory and reports rely on agent token and are not independent proof. Server-side release of an ambiguous job therefore requires explicit administrator attestation of local host inspection.

## Commands per package manager

Agents only execute the listed commands. Linux checks each command against an allowlist (`authorizedCommand` in `agents/go/main.go`) before startup; Runner.ps1 does the same for WinGet (`Invoke-WinGet`). Commands run without a shell and with `LC_ALL=C`. Package operations run in a separate transient systemd unit (`systemd-run`); Linux sets `DEBIAN_FRONTEND=noninteractive`. Once a transaction starts it is not interrupted by a time limit.

### Linux

| Manager | Update index | Upgrade all | Upgrade selected | Exclusions | Pre-job |
|---|---|---|---|---|---|
| apt (Debian, Ubuntu) | `apt-get -o APT::Update::Error-Mode=any -o Acquire::Retries=1 -o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15 update` | `apt-get -y -o Dpkg::Options::=--force-confold --no-remove upgrade` | `apt-get -y -o Dpkg::Options::=--force-confold --no-remove --only-upgrade install -- <package>` | Temporary preferences file with `Pin-Priority: -1` per package, plus existing `/etc/apt/preferences` (`-o Dir::Etc::preferences=`) | `dpkg --audit` must be empty or job stops (no automatic dpkg repair) |
| dnf / dnf5 (RHEL, Rocky, Alma) | `dnf -q --setopt=timeout=15 --setopt=retries=1 --refresh makecache` | `dnf -y --refresh upgrade` | `dnf -y --refresh upgrade <package>` | `--exclude=<package>` per exclusion, max 2,500 | `rpm -qa --quiet` |
| zypper (openSUSE Leap) | `zypper --non-interactive refresh` | `zypper --non-interactive --no-refresh update` | `zypper --non-interactive --no-refresh update <package>` | Isolated copy of `zypp.conf` and lock file in `/tmp/patchplan-zypper-locks-*` via `ZYPP_CONF`. System locks retained. | `rpm -qa --quiet` |
| apk (Alpine) | `apk update` | `apk upgrade` | `apk upgrade -- <package>` | `apk upgrade --no-self-upgrade --ignore -- <package…>`. For selected packages, ignore all other installed packages. | `apk info -e apk-tools` |

Properties applying to all managers:

- `--no-remove` (apt) and `update`/`upgrade` instead of `dist-upgrade` mean the agent never removes packages to resolve dependencies.
- `--force-confold` preserves locally modified configuration files.
- Names validated against `^[A-Za-z0-9][A-Za-z0-9.+_-]{0,119}$`, with optional Debian architecture after `:`. A name cannot start with `-` and be interpreted as a flag, including dnf and zypper which lack `--`.
- If a package process is active (apt, dpkg, unattended-upgrades, dnf, yum, rpm, zypper or apk), agent starts no job, reports `PACKAGE_MANAGER_BUSY` (action), and never kills another process.

### Windows

| Channel | Mechanism | Arguments |
|---|---|---|
| Windows Update | Windows Update Agent (COM: `Microsoft.Update.Session`) in SYSTEM context, no command-line arguments | Search for uninstalled software updates. KB exclusions compared uppercase. Reboot only via separate `reboot` job with `allowReboot`. |
| WinGet | `winget.exe` as SYSTEM. An administrator must accept the agreements locally (`acceptWinget`). | `upgrade --silent --disable-interactivity --id <id> --exact` per package. Without exclusions `--all`; with exclusions one command per installed ID that is not excluded. Inventory uses `export --output <file> --include-versions --disable-interactivity`. |

A Windows channel scheduled task has no execution limit: `ExecutionTimeLimit` PT0S and `MultipleInstances IgnoreNew`, so a second instance never starts while one runs. Nothing in Home stops or kills a running task. Upgrade, repair, rollback and uninstall are refused while `executor.lock` is held or MSI activity persists. Deadlines can only prevent mutation startup.

## Exposure and deployment conditions

- The administrator login is a password with limits per source and in total, without a second factor. It must not be reachable from the internet (README, *What the login protects*).
- Whoever controls the server or an administrator session can order everything that hosts have allowed locally: with Full, all updates and restarts. Choose Managed or Inventory only where that is too much.
- In `loopback-proxy` and `isolated-http` mode the path between proxy and container is not encrypted. Use end-to-end TLS when the proxy is on another machine.
- A client address in the log is only as good as the proxy configuration.
- Only one local maintenance operation runs at a time (Linux: agent and deployment locks; Windows: the `PatchplanHomeDeployment` mutex and the channel locks). Installation, restart, upgrade and removal therefore cannot overlap.
- Restart detection sees new kernels and the hints of the distribution. A host without such hints does not report that, for example, an updated C library wants a restart.

## Release trust

- Each release has canonical `release.json` and Ed25519 `release.sig`. Trust is established locally, never by the server: either compare launcher SHA-256 with the independent release sheet (the launcher carries the public key), or use `trust add-local`.
- No unsigned fallback exists. An unsigned development build (`RELEASE-STATUS: UNSIGNED-DEVELOPMENT`) cannot be installed.
- Key rotation requires a rotation record signed by the currently trusted key and verified locally by Guard (`rotation-verify`).
