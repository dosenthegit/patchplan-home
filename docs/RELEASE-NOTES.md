# Source and release notes

## Unreleased

- The mail library nodemailer is updated from 11.3.1 to 11.4.1. Its security correction is for a setting that Patchplan does not use; the three encryption modes behave as before.
- The generated documentation no longer has to be written again for every change of the source, so an update from Dependabot can pass the quick check as it is.

## 3.4.3 — 2026-12-31

<!-- auto-summary -->
Server 3.4.3, packages 3.4.1, Linux 3.4.1, Windows 3.4.1, Guard 3.3.0, agent protocol 1, database schema 3.

Changed source components since the previous publication: interface, release-identity, server-boundary, server-deployment, server-process, verification.
<!-- /auto-summary -->

Server release. Agents, Guard and packages stay as published with 3.4.1 (Guard 3.3.0), byte for byte; agent protocol 1; database schema 3. No host needs anything. Upgrade and return: [MAINTENANCE.md](MAINTENANCE.md#from-342-to-343).

### Maintaining a release

- A [one-time local setup](PRODUCTION-RELEASE.md#automatic-documentation) keeps source versions and changed components in sync at commit time. Both CI workflows check the result.
- After publication, the release job rechecks the attested receipt and adds documentation to the ledger pull request. Approval and merge stay with the maintainer.

### The state of a host is the same everywhere

- **A later job no longer hides an earlier problem.** Restarts and installations of a host share a channel, and *Operations* looked at the last job of the channel only. After a failed restart and a later installation, cancelled job or missed start it could call a host *Healthy* that the Dashboard showed as *Failed*. The server now works out once what is still open, for each kind of job, and the Dashboard, the host card, *Operations* and the host checks all show that.
- *Operations* has a new column *Open problems*: what is open, since when, and what ends it. The host card lists all of them, also when the Dashboard shows only the most important one.
- A missed start, or a job that the server did not queue, does not replace an earlier failure any more. It started nothing, so it proves nothing. The Dashboard then shows *Failed*, not *Action required*.
- When the agent of a channel is removed while its job is not verified, *Operations* keeps showing that channel. The host is blocked, and it was missing from the list.
- **A search no longer changes the health of a host.** Whether a host is healthy depends on all its channels, and that is decided before any filter. Before, *Healthy* together with a search for one channel hid a healthy Windows host with two channels. The counters above the table now follow the search and the other filters at once.

### Alerts

- An alert about a failed job says so when the problem was solved before the message went out: *Installation failed · Resolved: a later complete inventory offered no updates.* or *Restart failed · Resolved: the host reported a later boot.* Nobody gets a new message because a problem was solved. An unknown outcome is never called resolved.
- An alert says whether it was an installation or a restart.

### Restore of a backup

- **A backup that was made during a vulnerability scan no longer locks the host.** After the restore the scan stood as *Verification required*. Nobody could release it, the host got no jobs and could not be removed. The restore now ends the scan as *Failed*, and the server also frees hosts that an earlier version left like that. An installation or a restart that was running still has to be verified.

### Speed and texts

- The Dashboard, *Operations*, the alerts and the timer of the server read only the newest results of each host, not the whole history. With 250 hosts and 25 000 results the state of all hosts takes less than a fifth of the time.
- *Agent management* says *Retries automatically if the package manager is busy*. The old text could be read as if the agent was waiting right now.

Latest publication [3.4.3](https://github.com/dosenthegit/patchplan-home/releases/tag/v3.4.3) on 2026-12-31. Packages 3.4.1.

Approved image `ghcr.io/dosenthegit/patchplan-home@sha256:6c28970ce74a58491abc13cc8a3abacf3b6c5ed56433ce9ea75f503d2e40a9ed`

Source `d0b5a0c2466992515123da4d028008af565102b7` · Release index SHA-256 `5025721299f34fd5ac6b81ed2ee8ca3ca3f30d3627b0b118716bd22b96e2da70`

[Upgrade and migration](MAINTENANCE.md) · [Compatibility](COMPATIBILITY.md) · [Protocol](AGENT-PROTOCOL.md) · [Security](../SECURITY.md) · [Release evidence and scans](PRODUCTION-RELEASE.md)
