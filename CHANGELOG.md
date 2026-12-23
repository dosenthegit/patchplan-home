# Changelog

## 3.3.0 (release candidate, not release-approved)

First release of a new generation. Server, packages, agents and Guard are all version 3.3.0; agent protocol 1; database schema 1.

### Breaking

- Agents, packages and databases from before 3.3.0 are not supported. They are recognized and refused without being changed. Hosts are removed locally and enrolled again; the server starts with an empty volume.
- `PATCHPLAN_BACKEND_TRANSPORT` must be chosen; there is no silent plaintext fallback. The `PATCHMON_*` names, DNS enrollment and Enterprise options are gone.
- Removed endpoints answer 404: `agent-check`, `agent-update`, `go-stage`, `go-binary`, `runner/download`, `linux-bootstrap`, `linux-bootstrap-ticket`, `agent-bootstrap`.

### Security

- One CVE decision rule for candidate, gate and publication. A waiver covers one finding at one location, in one image and one scan report, has a named approver and at most 30 days, and is checked again when publishing.
- Server image on Alpine 3.25 with Node.js 26.15.1; older Node.js 26 is refused (CVE-2026-143945). CVE-2023-45853 is gone with Debian 12.
- The server image has BusyBox 1.38.0-r13 instead of the base image's r9 (CVE-2026-124747, CVE-2026-38753, CVE-2026-38755, CVE-2025-60876). The separate integration image has the same packages and Node.js floor, and no npm; CI builds, runs and scans it, also together with the real server, and accepts no finding and no undocumented change.
- The security review of a Dockerfile accepts only the syntax this repository uses.
- Tracked files are checked for credentials, dependencies are audited in CI, and the candidate gets a CycloneDX bill of materials.
- Rejected results are bounded to 50 files and 16 MiB per host. Before, a hostile server could fill a disk. Evidence of an unresolved hold is never removed.

- Acceptance observations are bound to the tested package set, release index and candidate image (evidence schema v3), and to the operating system, version and architecture that the machine reports. A published package version can never get other contents, also not under a new product version.
- A refused database is inspected without creating a file beside it. After an unclean stop a private temporary folder is used, and only that one is removed.

### Reliability

- A restart that was requested but not observed keeps the host closed for jobs and local maintenance (`RESTART_NOT_OBSERVED`) until it has started again or an administrator releases it. Before, maintenance was allowed after two or three minutes.
- The local hold is written before an unknown result, so a stop in between cannot leave the host open. A hold that was released locally does not come back.
- Every local tool on Windows asks the Go engine, under both locks, before it changes anything. PowerShell no longer reads, sends or stores job results.
- A power loss between the end of an upgrade and the archiving of the previous release no longer loses the rollback copy.
- An interrupted upgrade or rollback is recovered by one local command at any point, on Linux and Windows. The tool waits for a running agent, never records a marker without its backup, and says when the previous release could not be kept.
- Windows has one job engine (Go) for every job, including restarts. A restart is requested at most once.
- "Restart required" no longer depends on a distribution hook: a kernel placed after the last boot is enough. Alpine no longer reports a restart that is not needed.
- The database has an identity and a schema version. A migration first writes a verified copy.
- The demo works again with the current agent generation, and has a test.

### Simpler

- One read-only Guard call reports version, profile and rights; before, up to nine calls each verified all files.
- Evidence reuse compares the digest of the files that can affect a platform (`release/risk-policy.json`).
- Acceptance: a catalogue ties every requirement to cases, criteria and implementation; a lab for any hypervisor runs them. The 3.2.3 migration is replaced by interrupted upgrades and a server upgrade to a controlled newer release.
- Removed: PowerShell job engine, TUF client, WinGet user mode, old Drizzle migrations, build simulator, MiniZip special case, Synology lab variant, retired lab workflows, iteration reports.

## Before 3.3.0

The history of 3.0.0–3.2.3 and of the 3.3.0 candidates is in Git, last in commit `94c2e77284646c32b69aedf47295cd9c1f20cbd8`.
