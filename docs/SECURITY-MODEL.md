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

The deployment administrator controls the read-only server policy file, including automatic email alert recipients, patch deadlines, maintenance windows, inventory/contact thresholds and backup settings. The web administrator cannot persist changes to these policy fields. The SMTP test is a separate operation and does not change alert recipients. Keeping the policy outside the writable database limits persistent policy changes through the application; it does not prevent a compromised process from using its available SMTP or job-submission capabilities. The deployment administrator remains trusted, and startup checks are diagnostics rather than attestation.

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

Agents only execute the listed commands. Linux checks each command against an allowlist (`authorizedCommand` in `agents/go/main.go`) before startup; Runner.ps1 checks the package names of Windows Update and WinGet (`Test-PackageName`). Commands run without a shell and with `LC_ALL=C`. Package operations run in a separate transient systemd unit (`systemd-run`); Linux sets `DEBIAN_FRONTEND=noninteractive`. Once a transaction starts it is not interrupted by a time limit.

### Linux

| Manager | Update index | Upgrade all | Upgrade selected | Exclusions | Pre-job |
|---|---|---|---|---|---|
| apt (Debian, Ubuntu) | `apt-get -o APT::Update::Error-Mode=any -o Acquire::Retries=1 -o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15 update` | `apt-get -y -o Dpkg::Options::=--force-confold --no-remove upgrade` | `apt-get -y -o Dpkg::Options::=--force-confold --no-remove --only-upgrade install -- <package>` | Temporary preferences file with `Pin-Priority: -1` per package, plus existing `/etc/apt/preferences` (`-o Dir::Etc::preferences=`) | `dpkg --audit` must be empty or job stops (no automatic dpkg repair) |
| dnf / dnf5 (RHEL, Rocky, Alma) | `dnf -q --setopt=timeout=15 --setopt=retries=1 --refresh makecache` | `dnf -y --refresh upgrade` | `dnf -y --refresh upgrade <package>` | `--exclude=<package>` per exclusion, max 2,500 | `rpm -qa --quiet` |
| zypper (openSUSE Leap) | `zypper --non-interactive refresh` | `zypper --non-interactive --no-refresh update` | `zypper --non-interactive --no-refresh update <package>` | Isolated copy of `zypp.conf` and lock file in `/tmp/patchplan-zypper-locks-*` via `ZYPP_CONF`. System locks retained. | `rpm -qa --quiet` |
| apk (Alpine) | `apk update` | `apk upgrade` | `apk upgrade -- <package>` | `apk upgrade --no-self-upgrade --ignore -- <package…>` with the excepted packages that are installed, without `--ignore --` when none is. | `apk info -e apk-tools`. A job for selected packages and every job with an exception first runs the same command with `--simulate`. |

`<package>` alone is only for a job without versions, which only a server older than 3.4.1 sends. With versions the arguments are those of [Which version is installed](#which-version-is-installed), and `apk` refuses.

Properties applying to all managers:

- `--no-remove` (apt) and `update`/`upgrade` instead of `dist-upgrade` mean the agent never removes packages to resolve dependencies.
- `--force-confold` preserves locally modified configuration files.
- Names validated against `^[A-Za-z0-9][A-Za-z0-9.+_-]{0,119}$`, with optional Debian architecture after `:`. A name cannot start with `-` and be interpreted as a flag, including dnf and zypper which lack `--`.
- If a package process is active (apt, dpkg, unattended-upgrades, dnf, yum, rpm, zypper or apk) or one of the lock files of the package managers is locked, the agent starts no job, reports `PACKAGE_MANAGER_BUSY`, and never kills another process or removes a lock. A lock file without a lock does not count, and neither does the service of unattended-upgrades that only waits for a shutdown. If the lock table, the process table or a lock file cannot be read, it also starts nothing and reports `PACKAGE_STATE_UNREADABLE`.

### Windows

| Channel | Mechanism | Arguments |
|---|---|---|
| Windows Update | Windows Update Agent (COM: `Microsoft.Update.Session`) in SYSTEM context, no command-line arguments | Search for uninstalled software updates. KB exclusions compared uppercase. Reboot only via separate `reboot` job with `allowReboot`. |
| WinGet | The module Microsoft.WinGet.Client, installed for the machine, as SYSTEM. An administrator must accept the agreements locally (`acceptWinget`). | `Update-WinGetPackage -PSCatalogPackage <object of this host> -Mode Silent -Scope System -AcceptPackageAgreements`, for an order of one version also `-Version`, one program at a time. The inventory uses `Get-WinGetPackage` and `Get-WinGetSource`. |

An installation holds `executor.lock` of both channels from before the last checks until the worker process ends, so Windows Update, WinGet and a restart exclude each other on the host. Right before the first license, download or installation the worker asks the Windows Update Agent (`IsBusy`) and looks for the documented Windows Installer mutex. EXE and MSIX installers have no such signal; if one of them is in the way the installation fails and is not repeated.

A Windows channel scheduled task has no execution limit: `ExecutionTimeLimit` PT0S and `MultipleInstances IgnoreNew`, so a second instance never starts while one runs. Nothing in Home stops or kills a running task. Upgrade, repair, rollback and uninstall are refused while `executor.lock` is held or MSI activity persists. Deadlines can only prevent mutation startup.

## Automatic retries

A job is tried again only while it provably has not started. The boundary is the start of the package manager on Linux and the first license, download or installer call on Windows.

- **Before it**, and only there, an agent may say `SAFE_PRE_MUTATION_BUSY`. The statement comes from the code that has not yet passed the boundary, never from an exit code, an HRESULT or a text, and is stored durably with the attempt before it is reported. Reading package indexes does not count as a change of packages.
- **After it** there is no retry whatever the reason: a known result ends the job, an unknown one holds the host until a local administrator has looked.
- **Each attempt is a new job for Guard.** The ID is new, so policy, integrity, window, rights, rate limit and replay protection are applied again. A denial ends the job. No Guard rule, marker or limit was changed for this.
- **The last look is repeated.** Right before the boundary the agent reads again: the start window of the job, its own settings, Guard's status (policy, integrity, rights) and Guard's hours from the protected policy file. No second admission is asked for. A denial or anything unreadable ends the job; a package manager that has started is never stopped because of it.
- **The server cannot widen a job.** Host, channel, action, packages, versions, exceptions and deadline of a retry are those of the first attempt or narrower.
- **The agent cannot buy attempts.** Number, pauses and total time are decided and stored by the server with its own clock. A compromised agent can at most let its own job wait; it has no influence on other hosts. The statement of an agent is no independent proof, as every report.
- **Reservations** are stored as SHA-256 hashes on the server and in the private journal on the host. They are not shown, exported or logged.

### Which version is installed

A person chooses one of three things, and none of them can turn into another one on the way:

| Choice | Fixed by the order | Decided by the host at the start |
|---|---|---|
| Latest allowed version | Host, channel, package, its architectures and its source | The version, by the rules of its own package manager: pins, locks, priorities, signatures |
| Exact version | The same, and the version: from *Patches*, or what the host offers when a run of a schedule first reaches it | Nothing |
| All available updates | Host, channel, exceptions | What is offered |

For the latest version the agent makes its own scan as the unprivileged account, looks at every selected package, checks the source, and then installs exactly the version that it has just found, in the same way as an exact order. So nothing that is published in these seconds gets in without a check. APK takes no version. There the agent first asks APK what the very same command would do. It refuses everything but an update of the selected packages and what they need, a plan that leaves a selected package out, that is not complete or that APK calls unreliable, and a change of an excepted package. Left out proves neither a lock nor that the package is current; Right before the start, after the last look, the agent makes sure that nothing that APK decides from has changed since: its index, its settings, its keys, the list of wanted packages and the installed packages. Otherwise it starts nothing (`CANDIDATE_CHANGED`). Nobody else can hold APK's lock for it, so a few milliseconds remain in which a local program could still change something; the comparison afterwards then reports it.

**How far the source is checked.** Before the start: on every host, in the scan. By the package manager itself: Zypper, because the repository is in the command; APT, because it installs from the index that was just compared. DNF reads the repositories once more and cannot be told which one to use, so it is asked afterwards. WinGet gets the object of the approved catalog. Signatures and trusted keys stay what the administrator has configured; the agent adds none.

For an exact order the agent compares the versions with its own scan. Then the package manager gets them as well, because a repository or another program can change the offers at any moment:

| | What the package manager is told | When that is not available any more |
|---|---|---|
| APT | `apt-get … --no-remove -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= --only-upgrade install -- name[:arch]=version` | An error, nothing is changed. The two options turn off APT's caches on disk, which can miss a change in the same second. |
| DNF 4 and 5 | `dnf … --refresh upgrade name-epoch:version-release.arch` | An error, nothing is changed. DNF 4 still upgrades the other packages of the job to their ordered versions, and has no switch against that; the job then ends as `PARTIAL_RESULT` with a list of both. |
| Zypper | `zypper … --no-refresh install --name -- repository:name.arch=epoch:version-release` | An error, nothing is changed. `update` is not used here: it would take any package that only *provides* the name, and without the repository Zypper can take the same version from another vendor. |
| APK | Nothing: `apk upgrade` takes names only, and `apk add name=version` would write a permanent pin into the host's own `/etc/apk/world`. | An exact order is refused before the start (`CANDIDATE_UNCLEAR`). The latest allowed version works, as described above. |
| WinGet | ID, catalog source and version. The object that was compared is given to the module together with `-Version`. | A module without that parameter refuses the job. |
| Windows Update | The compared objects themselves. UpdateID and revision of every update under the KB count, never KB or title: both stay the same when other content is published. | Each is compared again right before its installation. |

- The agent writes name, architecture, version and repository from the offers of its own scan, never from a text of the server, and only after they matched the job. The grammar is strict, and `authorizedCommand` accepts nothing else: no patterns, no paths, no options, no other package. The package must be installed already. Guard sees and admits the same job as before.
- Local holds, locks, exclusions and pins count more than an order. No option is used that would remove packages or put an older version back.
- Dependencies are resolved by the package manager as always. They are not part of the order and are listed as *other packages*. The agent has no dependency logic of its own and orders nothing in addition.
- Afterwards the installed packages are compared once more. A change of an excepted package, or of `/etc/apk/world` in anything but its order, ends the job as `LOCAL_POLICY_CHANGED`, never as a success. Patchplan does not write that file.
- A job of named packages is tried again only with APT, Zypper and Windows Update. For DNF and WinGet that waits for tests on real hosts.

After the installation the installed version is compared with the order. On Linux another version ends the job as *Result requires review* (`VERSION_NOT_CONFIRMED`), on Windows it is *unknown*. What cannot be identified (no revision, no source, two versions, an incomplete inventory) is never treated as the same or as installed: `CANDIDATE_UNCLEAR`.

The page shows an offer together with an opaque fingerprint: SHA-256 over host, channel, package, shown version and source, and the identity from the inventory. An order sends it back, and the server compares it with the current inventory in the same transaction that writes the order. One host with another offer stops the whole order. The fingerprint is no secret and gives no right.

### When a pilot is verified

The other hosts of a rollout get their job only when every pilot host has proved its own. For each of them:

1. Its job ended as *installed* or *no changes needed*.
2. The whole host is at rest: no other job of it is offered, running or unverified, in any channel, no agent of it reports a hold, and no restart is still due. A complete inventory began after its job and after every other job that ended there. Jobs that only wait, inventories and Trivy scans do not count, and neither do other hosts. An offer that is not claimed is in the way for two minutes at most.
3. If the job needs a restart, the host has started after the job.
4. Nothing of the job is offered any more. For all updates: nothing except what was excepted when the job started.
5. The inventory shows every version of the job as installed, by the rules above: version, UpdateID and revision, or version and source. For all updates these are the offers at the start, and for the latest version what the agent says it installed.
6. For all updates and the latest version: the agent lists every package that the job changed, completely, and the inventory shows each of them in that version from that source. Nothing was removed and nothing excepted was changed. A later version than expected is accepted only in this way. For named exact packages the same holds for whatever list there is.

This is asked again for all pilots together, in the transaction that opens the gate. An open gate stays open for its run: later work on a pilot does not close it. The next start of a schedule has a gate of its own.

What the job was for is kept until the rollout has been released, paused or cancelled. A pilot that missed its start pauses the whole schedule, also a daily or weekly one, before the next start is made: nobody has verified anything for the other hosts. Start it again with *Edit*. Anything that is missing, partial or contradictory keeps the gate closed, and the end of the start window pauses the rollout. The evidence comes from the agent of the pilot itself: a compromised pilot can lie about its own host.

An agent older than 3.4.1 does not compare and installs what is offered at that moment. The server compares its last inventory, at the offer and at the claim. Its Windows Update inventory has no revisions, so an order for such a host names the KB only, as before. It gets no retry, and no job that was bound while the host had an agent that installs exact versions.

The values come from the server and are only compared. They are never part of a command, and Guard does not see them.

### What counts as unknown on Windows

Only two answers of Windows Update are final: succeeded, and failed without an open restart. For WinGet: succeeded with exactly the expected version in one installed entry of the same source; an answer from before any installer was started; and an installer that ended with an error code while the version is unchanged, no restart is open and no installer runs. Everything else after the call is unknown, also *Ok* without the expected version: the rest of the job is not started, and the host is held for both channels.

A restart settles nothing by itself. The server closes an unknown job after a new boot only when a complete inventory shows exactly the ordered updates or versions as installed and nothing else is offered. The local hold stays until an administrator of the host releases it. No job is run again.

What remains: an agent with a compromised host can lie about its own host, as before. A package manager inside a container of the host is seen as activity of the host. An operation that starts between the last look and the start of the package manager makes the package manager itself fail or wait; that result is judged as every other one and never retried.

## Reviews of verification deviations

`POST /api/schedule/review-deviation` is the only way to take a result with `LOCAL_POLICY_CHANGED` or `SOURCE_NOT_CONFIRMED` off *To verify*. It needs the session of the administrator, the origin of the console and a JSON body with exactly `run`, `host`, `channel`, `code`, `finished`, `confirmed` (true) and, if wanted, `comment`. Person, role and time come from the server. Agents and the integration service have no such path.

Under the write lock of the database the server compares all of that with the stored result. It refuses a result that has changed or has another state or code. The review and its `REVIEW` entry in the security audit become visible together or not at all. This entry does not depend on the ordinary record of requests, which is written after the answer. A second request for the same result changes nothing and is answered with the first review.

A review is a statement of a person, not evidence. Nothing that decides about jobs, pilots, retries, holds or the release of an unknown outcome reads it. An agent or a server that has been taken over gains no right to install anything through it, but whoever has the administrator's session can hide a warning with it. The history and the audit still show the result.

## Exposure and deployment conditions

- The administrator login is a password with limits per source and in total, and an optional second factor (below). It must not be reachable from the internet (README, *What the login protects*).
- An administrator session can send reports with host names and patch status to any address. See [Recipients and data](SERVER-POLICY.md#recipients-and-data).
- Whoever controls the server or an administrator session can order everything that hosts have allowed locally: with Full, all updates and restarts. Choose Managed or Inventory only where that is too much.
- In `loopback-proxy` and `isolated-http` mode the path between proxy and container is not encrypted. Use end-to-end TLS when the proxy is on another machine.
- A client address in the log, and with it the sign-in limit for each address, is only as good as the proxy configuration. The proxy must append the address it sees to `X-Forwarded-For` (or replace the header) and delete `Forwarded`. The server refuses a request in which the two headers name different clients. It cannot recognize a proxy that passes one header of the client on unchanged and writes none itself.
- An IPv6 client can use many addresses. The limit for each address slows it less than an IPv4 client.
- Only one local maintenance operation runs at a time (Linux: agent and deployment locks; Windows: the `PatchplanHomeDeployment` mutex and the channel locks). Installation, restart, upgrade and removal therefore cannot overlap.
- Restart detection sees new kernels and the hints of the distribution. A host without such hints does not report that, for example, an updated C library wants a restart.

## Sign-in with a second factor

Optional, TOTP (RFC 6238): HMAC-SHA-1, 30 seconds, six digits, one step of tolerance in each direction, a secret of at least 160 bits in a read-only file.

| Property | How |
|---|---|
| No session before both factors are right | The session is made after both checks. Every refusal has the same text and status. |
| A code works once | The step that matched becomes the floor; only later steps are accepted. Check and use happen without a pause in one process, so of two simultaneous attempts one succeeds. |
| Not again after a restart, a changed clock or a restored database | The last used time step of each secret is written to `/data/sign-in/totp-<SHA-256 of the secret>.json` before the session is made: new file, fsync, rename, fsync of the folder. The step never goes down for a secret. The file holds no secret and no code, and it is outside the database, so a database restore or another server version does not change it. |
| Before the first use, and as a second line | A start closes every step up to one step after its own clock, and one step after the last sign-in with this secret in the security audit log. Sign-in therefore opens 30 to 60 seconds after a start. |
| Storage that cannot be trusted | No session. If the step cannot be written, the attempt gets the usual refusal and the code is used up. If the file is damaged, has an unsafe type, owner or mode, or is missing although the audit log knows the secret, sign-in is closed for everybody, before anything is judged. The server never replaces such a file. Agents and jobs go on. |
| Clock set back | A running server keeps the latest step it has met; earlier ones stay closed. After a restart the stored step does the same for used codes. Sign-in then waits until the clock has caught up and says so. |
| Guessing codes with a known password | At most ten wrong codes in 15 minutes from all addresses together, then every code is refused for the rest of that time. Each one is in the log and the audit log: somebody knows the password. |
| Configured but unusable secret | The server does not start. |

What it does not do: it does not protect against a phishing page that passes the code on at once, a stolen session, or anybody who can read the secret file or change the clock of the host. If the clock is set back and the server restarted, a code that had been shown but never used could be accepted.

The stored step protects as long as it exists. If the whole data volume goes back to an earlier state, from a copy or a snapshot of the storage, the file goes back too: make a new secret before sign-in is opened again. An administrator of the host can always change or remove the file; that is outside the protection boundary. One server process uses a data volume; two at the same time are not supported.

**Locking the administrator out on purpose.** Without the password nobody can do it from another address: failures for the account slow only addresses that have failed themselves. Exceptions: all clients share one address when the proxy does not pass addresses on; a flood of sign-ins can fill the eight parallel password checks; and somebody who *has* the password can keep the code limit full. In the last case the log names it: change the password and restart, which also ends the limit.

## Release trust

- Each release has canonical `release.json` and Ed25519 `release.sig`. Trust is established locally, never by the server: either compare launcher SHA-256 with the independent release sheet (the launcher carries the public key), or use `trust add-local`.
- No unsigned fallback exists. An unsigned development build (`RELEASE-STATUS: UNSIGNED-DEVELOPMENT`) cannot be installed.
- Key rotation requires a rotation record signed by the currently trusted key and verified locally by Guard (`rotation-verify`).
