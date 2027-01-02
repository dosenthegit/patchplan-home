# Source and release notes

## 3.5.0 — 2027-01-02

<!-- auto-summary -->
Server 3.5.0, packages 3.5.0, Linux 3.5.0, Windows 3.5.0, Guard 3.3.0, agent protocol 1, database schema 3.

Changed source components since the previous publication: agent-linux, agent-windows, interface, release-identity, server-boundary, server-deployment, server-process, verification.
<!-- /auto-summary -->

Server, Linux agent, Windows agent and packages 3.5.0. Guard stays 3.3.0, unchanged. Agent protocol 1; database schema 3. Patchplan orders the patching; the package manager of the host decides about its packages. Upgrade and return: [MAINTENANCE.md](MAINTENANCE.md#from-343-to-350).

### A job, the updates of a host and what has to be verified are three things

- **A job keeps its result.** Earlier releases called a failed or refused job *Resolved* when a later inventory offered no updates, or dropped it when a later job succeeded, also one for another package. Nothing does that any more. Whether a host is patched is said only by its latest complete inventory.
- **Job history**, a new tab in *Operations*: every job that ended, page by page, by host, channel, result, date and text. The failures on the Dashboard come from there.
- **To verify**, a new filter and column: outcomes that are unknown, which stop the host as before, and jobs that ended with `LOCAL_POLICY_CHANGED` or `SOURCE_NOT_CONFIRMED`. An unknown outcome ends when an administrator has checked the host and released the job. The other ones stay until an administrator has checked that one result on the host and marked it as reviewed. No inventory, later job, restart or time does that. They do not stop other jobs. A host with any of them is not *Healthy*.
- **Mark as reviewed**, for exactly these two codes, one result at a time, with an optional comment. It records who stated it and when. It proves nothing about the package: the result stays as it was in *Job history*, with the review beside it, and holds, jobs, alerts and an unknown outcome do not change. A review cannot be changed or taken back. See [MAINTENANCE.md](MAINTENANCE.md#mark-a-deviation-as-reviewed).
- One vocabulary everywhere: *Queued*, *Running*, *Completed*, *Blocked* (refused before anything changed), *Failed*, *Result requires review*, *Unknown* and *Cancelled*. *Action required* stays only for reports that do not say whether the package manager had run. The plan of a refused job is called a simulation.
- The report lists what has to be verified, apart from the history of jobs.
- The last failure of a channel is the one that ended last. When an older job ended after a newer one, the Dashboard could name the wrong time or miss the failure.

### Alerts

- **No failure is lost between two looks.** Alerts looked at the last job of a channel once a minute. A job that failed while the next one succeeded in the same minute was never mentioned. Every job that fails, is refused or ends unknown is now an event of its own, kept until each recipient has got it, across restarts and database errors.
- An alert names the job and its time, and no longer says *Resolved*.
- The upgrade mails no history: only jobs that ended in the last hour, and what a recipient had not got before.

### Linux agent

- **An update that APK leaves out of its plan is no longer called locked.** For a package that only came along with another one, such as `ssl_client` with BusyBox, the job said `PACKAGE_HELD`. It now ends as `PLAN_NOT_USABLE` and says what to do: order both. Nothing is started.
- **All updates with an exception on Alpine Linux keeps the exception or starts nothing.** `apk upgrade --ignore` updates an excepted package along with another one. The agent asks for the plan first and refuses such a job.
- An exception for a package that is not installed on an Alpine host no longer makes every such job fail.
- A plan of APK 3 with ten steps or more is read correctly. A plan that is not complete, or that APK itself calls unreliable, starts nothing.
- APK takes no version, so the plan is all that binds such a job. If the package index, the repositories or the installed packages change between the plan and the start, nothing is started. Before, a package from a repository that nobody had approved could be installed in that moment and was reported only afterwards.
- APK may write `/etc/apk/world` again in another order. That is no change of the host's own rules any more. A real one is reported for every job, also when the installation failed.
- A change of an excepted package is never a success, whatever package manager is used.
- Simpler inside: every job goes the same way for every package manager. The agent's own comparison of Debian versions, a second reading of `apt-cache policy` and separate refresh commands for jobs are gone. A version that the administrator has barred with a negative priority is shown as the version of the repository.

### Windows agent

- Windows Update is searched once for a job when its offers answer for the whole order. The second search, for installed updates, can take minutes.
- Simpler inside: one admission for installations and restarts, one decision about the named packages and one description of the result for both channels. Order of the steps, limits, licenses and sources are as before.

### Finding the way

- *Patches* always shows both of its tabs: *Patches* and *Hosts and installed packages*. The second one was hidden, so the list of hosts could only be reached through a number on the Dashboard.
- The list of hosts, one host and the patches each have an address of their own. When a host cannot be loaded, nothing of the host before it stays on the page. Back finds the list as it was filtered; *Return to all hosts and packages* shows all hosts.
- The link of an installed package leads to the list that has it, also when only its source has another version. A package on a later page of a long search is no longer called unavailable.
- A link to a deleted host or an unknown channel no longer shows all hosts or channels. It says *Unavailable host*, and *Job history* shows what that host did.
- *Agent management* and the other entries of the menu lead to the whole page, also from the same page for one host. A closed host card does not open again after a reload, and Back closes it.
- *Queue inventory scan* on the page of a host says again that the scan is queued, and for which channel. The request was always saved; only the message was missing.
- The chosen tab in *Operations*, *Patches* and *Settings* is marked for screen readers too. An unknown tab of *Operations* shows *Health*.

### Other

- The mail library nodemailer is updated from 11.3.1 to 11.4.1. Its security correction is for a setting that Patchplan does not use; the three encryption modes behave as before.
- The generated documentation no longer has to be written again for every change of the source, so an update from Dependabot can pass the quick check as it is.
- The image scans of CI and of a release accept their vulnerability database before they scan anything. When the mirror has an old copy, the source is asked once, alone. A database may be 96 hours old, twice as much as before, and its own next update is no limit any more: on 1 January 2027 Trivy published none for more than a day. Without an accepted database nothing is scanned. See [PRODUCTION-RELEASE.md](PRODUCTION-RELEASE.md#the-vulnerability-database).

Latest publication [3.5.0](https://github.com/dosenthegit/patchplan-home/releases/tag/v3.5.0) on 2027-01-02. Packages 3.5.0.

Approved image `ghcr.io/dosenthegit/patchplan-home@sha256:feeeb04997312df39a0aa1145b6c558f7ffaa08a9f5e24273b598479e4fb1a8b`

Source `3b34b047d4a2c0a1212ddd5fe6028266c76a68b1` · Release index SHA-256 `bdbfba59d46e46b445409c1489239cbbd291111693a44a5bf509d1b71824da90`

[Upgrade and migration](MAINTENANCE.md) · [Compatibility](COMPATIBILITY.md) · [Protocol](AGENT-PROTOCOL.md) · [Security](../SECURITY.md) · [Release evidence and scans](PRODUCTION-RELEASE.md)
