# Versions and compatibility

Applies to Patchplan Home Edition. Server 3.5.1, packages 3.5.0, Linux 3.5.0, Windows 3.5.0, Guard 3.3.0, agent protocol 1, database schema 3. 3.3.0 was the first release of this generation.

## What each version means

| Identity | Source | Changes when | Rule |
|---|---|---|---|
| Product and server version | `package.json` `version`, image tag, GUI | every release | Never reused. A server-only release raises only this number. |
| Package (agent release) version | `package.json` `agentVersion`, `release.json`, `RELEASE-INDEX.json` | any byte in an agent package changes | One number is one set of bytes: an agent installs only a strictly newer number, and the release gate and the publication refuse an existing one. |
| Linux agent, Windows agent, Guard | `package.json` `components`, reported by the programs | that program changes | Bound to the source by `packaging/build.py`. Agent and Guard are always installed together from one signed package. |
| Agent protocol | `components.api` (1) | an incompatible message change | Another number is refused with 426. |
| Database schema | `PRAGMA user_version` (3), identity `PRAGMA application_id` | a migration is added in `database.mjs` | Older supported schema: verified copy, then migration. Newer or unknown: refused, unchanged. |
| Release identity | commit + SHA-256 of `RELEASE-INDEX.json` + image manifest digest | every build of a candidate | What the evidence is attested for and what is published. Tags are never an identity. |

The first release of the generation had one number, 3.3.0, for everything. 3.4.0 raises only the product version: package version, programs, protocol 1 and schema 1 are unchanged, and the packages are the bytes published with 3.3.0. 3.4.1 raises everything except Guard and the protocol number: its two programs and the schema changed, Guard did not. 3.4.2 and 3.4.3 raise only the product version: the packages are the bytes published with 3.4.1. 3.5.0 raises everything except Guard, the protocol number and the schema. 3.5.1 raises only the product version: the packages are the bytes published with 3.5.0. There was a candidate 3.4.4 that was never published. The historical *server* 3.2.3 and the unreleased candidates whose *packages* were numbered 3.2.3 are not part of this generation, so no package of this generation carries that number.

## Supported combinations

| Combination | Behaviour |
|---|---|
| Server 3.3.x to 3.5.x with agent 3.3.0 or later, protocol 1 | Supported. A newer agent than the server's own packages is accepted. |
| Server 3.4.1 or later with agent 3.4.1 or later | Everything, also automatic retries if the package manager is busy. |
| Server 3.5.0 or 3.5.1 with agent 3.4.1 on Alpine Linux | Supported. That agent still calls a package that APK leaves out of its plan *locked* (`PACKAGE_HELD`), and a job for all updates with an exception can update the excepted package along with another one. Upgrade the agent. |
| Server 3.4.1 to 3.4.3 with agent 3.5.0 | Supported. The server does not know the code `PLAN_NOT_USABLE`. It shows *Action required* with the explanation of the agent instead of its own text. |
| Server 3.4.1 to 3.5.1 with agent 3.3.0 | Supported. The job ID is the run ID and "busy" ends the job, as before. The server compares the ordered version at the offer and the claim; the agent does not and installs what is offered at that moment. *Patches* says so for each such host. It gets no job for the latest allowed version (`INTENT_UNSUPPORTED`) and cannot be the pilot of a job for all updates: it sends no list of what it changed. The host queue and the pause between two jobs apply. An upgrade is offered. |
| Server 3.3.x or 3.4.0 with agent 3.4.1 or later | Supported, for a server that is upgraded later or goes back. No automatic retry: the old server does not offer attempts and the agent then reports as 3.3.0 does. The old server knows no intent, so its jobs mean what they did there. |
| Windows channels of one host with 3.3.0 and 3.4.1 | Supported while you upgrade. The new channel respects the lock of the old one and holds it during its own installation. The hold of either channel stops both: the server sees to it, and the new channel also asks on the host. |
| Agent 3.4.1 or later with the *restricted* profile | Supported without automatic retries: the local signature names one job ID. Jobs of named packages have their exact versions as for every other agent of these versions. |
| Agent 3.4.1 or later on Alpine Linux | Supported, named packages as *Latest allowed version*. An exact version is refused before the job starts: APK cannot be told to install one. A package that was only installed along with another one often cannot be updated alone: order both in one job. |
| Agent before 3.3.0 | Refused with 426. It keeps running nothing: no jobs, no inventory. Remove it locally and enroll the host again. |
| Package 3.3.x on a host with an installation from before 3.3.0 | Refused, nothing is changed. A verified local removal is offered. |
| Rollback on a host | One step, to the previous signed release of this generation that was installed there. |
| Server 3.4.0 with the database of 3.3.0, and back | Supported in both directions, schema 1. Read [the upgrade notes](MAINTENANCE.md#from-330-to-340) first: 3.3.0 has no second factor. |
| Server 3.5.1 with the database of 3.5.0, and back | Supported in both directions, schema 3. Nothing is migrated or written for it. |
| Server 3.5.0 or 3.5.1 with the database of 3.4.1, 3.4.2 or 3.4.3, and back | Supported in both directions, schema 3. Nothing is migrated. 3.5.0 adds one index, `schedule_verify`, at its first start; the older servers keep it up to date and do not use it. Rows in `ops_state` that the unpublished candidate 3.4.4 wrote are not read and not changed. Reviews of deviations are rows in `ops_state` with keys that begin with `review:v1:`. The older servers neither read nor change them, and they count again after the return to 3.5.0. |
| A page of 3.4.3 that is still open in a browser, with server 3.5.0 | Works until it is reloaded. It shows no problem as resolved and does not call a host healthy that has something to verify. |
| Server 3.4.1 to 3.5.1 with the database of 3.3.0 or 3.4.0 | Migrated to schema 3 after a verified copy. Every schedule keeps what it was approved for: named packages *exact*, without packages *all*. Back only through [the restore of the older release](MAINTENANCE.md#go-back-over-a-database-schema). |
| Database from before 3.3.0 | Refused, not one byte is changed. Start with an empty volume and keep the old one. |
| Older 3.3 server on a database that a newer one migrated | Refused, unchanged. [Go back](MAINTENANCE.md#go-back-over-a-database-schema) through its restore. |

## Platforms

Agent packages exist for `linux-amd64`, `linux-arm64` and `windows-amd64`. They are built for Debian 12 and 13, Ubuntu 24.04, Rocky Linux 9/10, Fedora, Alpine, openSUSE Leap 15/16, Windows 11, Windows Server 2022 and 2025.

What is verified differs, and this table is meant to be read before you rely on a system:

| Level | Systems and functions | Tested |
|---|---|---|
| Every release, real program | Debian 12 userland with systemd and apt in a container, amd64 and arm64: install, patch one package, five orders while another program uses apt, changes on the host during the preparation, interruption, repair, upgrade, rollback, removal, hostile server. Server image and integration image. Pages in Chrome. | by CI, 17 agent cases on each architecture; five of them again with the signed candidate, on amd64: install, patch one package, removal, altered package, hostile server |
| Every release, real program on Windows | Windows Server 2025, runner of GitHub, x64: the signed package from the real server is installed, checked file by file, used, repaired, upgraded, rolled back and removed. Ordered updates and restarts are refused by the local policy; none is carried out. | by CI, with packages signed by a disposable key |
| Every release, component | The same runner: Guard, scheduled task, ACL, Go engine, launcher, upgrade recovery and removal in PowerShell 5.1 and 7, with a simulated Windows Update and WinGet. dnf, zypper, apk and OpenRC code by unit tests with recorded output. | by CI |
| Extended, not for every release | Real updates of a distribution, dnf, zypper, apk/OpenRC, Windows 11 and Server 2022, real Windows Update and WinGet, kernel update, restart, power loss, full disk, installations of many hours, Firefox and Edge | only when the lab was run; the release notes do not claim it |

If you depend on something in the last row, try it on one host of your own first, with the profile *inventory* and then *managed*. The agent changes nothing without a local right, and `rollback` goes one step back.

The server image is `linux/amd64` on Alpine 3.25 with Node.js 26.15.1 or a later 26.x.
