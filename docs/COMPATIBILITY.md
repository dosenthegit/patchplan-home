# Versions and compatibility

Applies to Patchplan Home Edition 3.3.0, the first release of the supported generation.

## What each version means

| Identity | Source | Changes when | Rule |
|---|---|---|---|
| Product and server version | `package.json` `version`, image tag, GUI | every release | Never reused. A server-only release raises only this number. |
| Package (agent release) version | `package.json` `agentVersion`, `release.json`, `RELEASE-INDEX.json` | any byte in an agent package changes | One number is one set of bytes: an agent installs only a strictly newer number, and the release gate and the publication refuse an existing one. |
| Linux agent, Windows agent, Guard | `package.json` `components`, reported by the programs | that program changes | Bound to the source by `packaging/build.py`. Agent and Guard are always installed together from one signed package. |
| Agent protocol | `components.api` (1) | an incompatible message change | Another number is refused with 426. |
| Database schema | `PRAGMA user_version` (1), identity `PRAGMA application_id` | a migration is added in `database.mjs` | Older supported schema: verified copy, then migration. Newer or unknown: refused, unchanged. |
| Release identity | commit + SHA-256 of `RELEASE-INDEX.json` + image manifest digest | every build of a candidate | What the evidence is signed for and what is published. Tags are never an identity. |

All numbers are 3.3.0 in this release, on purpose: the first release of a generation starts with one number. Later they move independently. The historical *server* 3.2.3 and the unreleased candidates whose *packages* were numbered 3.2.3 are not part of this generation, so no package of this generation carries that number.

## Supported combinations

| Combination | Behaviour |
|---|---|
| Server 3.3.x with agent 3.3.0 or later, protocol 1 | Supported. A newer agent than the server's own packages is accepted. |
| Agent before 3.3.0 | Refused with 426. It keeps running nothing: no jobs, no inventory. Remove it locally and enroll the host again. |
| Package 3.3.x on a host with an installation from before 3.3.0 | Refused, nothing is changed. A verified local removal is offered. |
| Rollback on a host | One step, to the previous signed release of this generation that was installed there. |
| Database from before 3.3.0 | Refused, not one byte is changed. Start with an empty volume and keep the old one. |
| Older 3.3 server on a database that a newer one migrated | Refused, unchanged. Use the copy `before-schema-N-….sqlite` or a snapshot. |

## Platforms

Agent packages exist for `linux-amd64`, `linux-arm64` and `windows-amd64`. The supported systems are the platforms in `release/acceptance-requirements.json`: Debian 12 and 13, Ubuntu 24.04 (amd64, arm64), Rocky Linux 9/10, Fedora, Alpine, openSUSE Leap 15/16, Windows 11, Windows Server 2022 and 2025. A platform counts as verified only when the release has signed evidence for it.

The server image is `linux/amd64` on Alpine 3.25 with Node.js 26.15.1 or a later 26.x.
