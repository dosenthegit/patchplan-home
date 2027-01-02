# Changelog

## 3.5.1 — 2027-01-02

<!-- auto-summary -->
Server 3.5.1, packages 3.5.0, Linux 3.5.0, Windows 3.5.0, Guard 3.3.0, agent protocol 1, database schema 3.

Changed source components since the previous publication: integration, interface, release-identity, server-boundary, server-deployment, verification.
<!-- /auto-summary -->

Server 3.5.1 only. The agents, their packages and Guard are those published with 3.5.0. Agent protocol 1; database schema 3. The pages now say the same about the same host, and say when they do not know. Upgrade and return: [MAINTENANCE.md](docs/MAINTENANCE.md#from-350-to-351).

### Hosts whose agent was removed

- **A deviation does not leave *To verify* with its agent.** When WinGet was removed from a host whose Windows Update agent was well, an open `SOURCE_NOT_CONFIRMED` or `LOCAL_POLICY_CHANGED` of WinGet vanished from *Operations*, and the host was called *Healthy*. It now stays until an administrator has marked it as reviewed.
- After a confirmed removal *Operations* shows the channel as *Uninstalled*, and its last inventory as *Historical*, never as *Current*. *Package inventory* counts such a host as incomplete, keeps its packages and marks them as historical. WinGet is optional: a removal that leaves nothing open is no problem of the host, and *Agent management* still says that it was removed.
- *Agent management*, *Host inventory* and *Rollout status* take over hosts, names and the contact threshold that changed meanwhile.

### Nothing looks newer than it is

- A page that waits because a field, menu or dialog is in use says so. So does one whose refresh failed: with the time of the last successful one, and a notice until it works again. A number that was never loaded is a dash and not zero.
- When the session has ended, every page says so and offers no control until you have signed in again.
- An answer that comes late does not replace a newer one, also when it says that the host does not exist. A host that was deleted meanwhile is called that, and its controls disappear.
- *No upgrade offered* for WinGet needs a complete, current inventory. An agent that is registered and has sent nothing is shown as *Awaiting inventory*, with the button to ask for one.

### Filters and schedules keep their scope

- A filter or a schedule whose site, group, environment, team, system or distribution is no longer in the inventory shows it as *not in current list* and gives no hosts. Before, some pages quietly became *All*, and saving a dynamic schedule could then reach more hosts.
- The choice of hosts for a schedule outlives the search and a change of the action. The page counts what is chosen, what the search hides and what is left out.
- *Updates available* on the Dashboard opens the hosts that it counts.

### Orders and results

- When the answer to an order is lost, the page says that nobody knows whether it was carried out, and sends nothing again by itself. An order from *Patches* can be sent again: it is carried out once.
- What was saved is called saved, also when the page could not be read again afterwards. Each action in *Settings* says what it did, and leaves policies that are typed and not saved alone.
- A link to one result opens exactly that run and host in *Scheduling*, however old it is and whatever the filters are. The latest job of a host is the one that ended last, also when it was refused before it started.
- Without the right to order, *Patches* shows the reasons and no order form.

## 3.5.0 — 2027-01-02

<!-- auto-summary -->
Server 3.5.0, packages 3.5.0, Linux 3.5.0, Windows 3.5.0, Guard 3.3.0, agent protocol 1, database schema 3.

Changed source components since the previous publication: agent-linux, agent-windows, interface, release-identity, server-boundary, server-deployment, server-process, verification.
<!-- /auto-summary -->

Server, Linux agent, Windows agent and packages 3.5.0. Guard stays 3.3.0, unchanged. Agent protocol 1; database schema 3. Patchplan orders the patching; the package manager of the host decides about its packages. Upgrade and return: [MAINTENANCE.md](docs/MAINTENANCE.md#from-343-to-350).

### A job, the updates of a host and what has to be verified are three things

- **A job keeps its result.** Earlier releases called a failed or refused job *Resolved* when a later inventory offered no updates, or dropped it when a later job succeeded, also one for another package. Nothing does that any more. Whether a host is patched is said only by its latest complete inventory.
- **Job history**, a new tab in *Operations*: every job that ended, page by page, by host, channel, result, date and text. The failures on the Dashboard come from there.
- **To verify**, a new filter and column: outcomes that are unknown, which stop the host as before, and jobs that ended with `LOCAL_POLICY_CHANGED` or `SOURCE_NOT_CONFIRMED`. An unknown outcome ends when an administrator has checked the host and released the job. The other ones stay until an administrator has checked that one result on the host and marked it as reviewed. No inventory, later job, restart or time does that. They do not stop other jobs. A host with any of them is not *Healthy*.
- **Mark as reviewed**, for exactly these two codes, one result at a time, with an optional comment. It records who stated it and when. It proves nothing about the package: the result stays as it was in *Job history*, with the review beside it, and holds, jobs, alerts and an unknown outcome do not change. A review cannot be changed or taken back. See [MAINTENANCE.md](docs/MAINTENANCE.md#mark-a-deviation-as-reviewed).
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
- The image scans of CI and of a release accept their vulnerability database before they scan anything. When the mirror has an old copy, the source is asked once, alone. A database may be 96 hours old, twice as much as before, and its own next update is no limit any more: on 1 January 2027 Trivy published none for more than a day. Without an accepted database nothing is scanned. See [PRODUCTION-RELEASE.md](docs/PRODUCTION-RELEASE.md#the-vulnerability-database).

## 3.4.3 — 2026-12-31

<!-- auto-summary -->
Server 3.4.3, packages 3.4.1, Linux 3.4.1, Windows 3.4.1, Guard 3.3.0, agent protocol 1, database schema 3.

Changed source components since the previous publication: interface, release-identity, server-boundary, server-deployment, server-process, verification.
<!-- /auto-summary -->

Server release. Agents, Guard and packages stay as published with 3.4.1 (Guard 3.3.0), byte for byte; agent protocol 1; database schema 3. No host needs anything. Upgrade and return: [MAINTENANCE.md](docs/MAINTENANCE.md#from-342-to-343).

### Maintaining a release

- A [one-time local setup](docs/PRODUCTION-RELEASE.md#automatic-documentation) keeps source versions and changed components in sync at commit time. Both CI workflows check the result.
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

## 3.4.2 — 2026-12-31

Server release. Agents, Guard and packages stay as published with 3.4.1 (Guard 3.3.0), byte for byte; agent protocol 1; database schema 3. No host needs anything. Upgrade and return: [MAINTENANCE.md](docs/MAINTENANCE.md#from-341-to-342).

### Jobs and schedules

- **A restart is no longer lost behind a failed inventory scan.** The Linux agent does not read the answer to the report of a failed scan. A restart that became due during the scan was counted as running, was never carried out and blocked the host. That report now gets no job; the next normal contact does.
- After a longer stop of the server a rollout whose pilot missed its start is paused before the next start of the same schedule is made. Before, that next start could begin although the schedule was paused.
- A pilot whose job ended because the ordered versions had been installed meanwhile asks for the new inventory that it needs. Before, the other hosts could wait for it until the start window closed, and the rollout was then paused.
- Cancelling or deleting a schedule, and restoring a backup, also ends the wait for its pilot. It no longer pauses the schedule later.
- A schedule cannot be given a start that it already had, for example after the clock was set back (409). Before, one such schedule stopped every schedule from starting.
- Editing a daily or weekly schedule right before the change to summer time keeps its time of day.

### Pages

- *Operations* shows an old *Failed*, *Action required* or *Start window missed* as *Resolved* when a later complete inventory offers no updates, or the host has restarted since a failed restart. It is no longer counted under *Needs attention*. The Dashboard already did so for the state of a host; its number of failed jobs now does it too. The history keeps the result, and an unknown outcome still has to be verified.
- *Schedules* shows *Completed with issues*, *Awaiting pilot verification* and *Pilot rollout paused* for the schedule itself, not *Completed* or *Cancelled*.
- *View host results* reads the queue lengths once for a page instead of once for each waiting host.

## 3.4.1 — 2026-12-30

Server, Linux agent, Windows agent and packages 3.4.1. Guard stays 3.3.0, unchanged. Agent protocol 1 with optional additions; database schema 3. Upgrade and return: [MAINTENANCE.md](docs/MAINTENANCE.md#from-340-to-341).

### A busy package manager is waited for

- When another package operation runs on the host, a job no longer ends as *Action required*. It waits and is tried again by itself: at most six attempts, 60 to 330 seconds apart, started at most 30 minutes after the first busy answer, and never after the start window of the job. This needs agent 3.4.1. A host with 3.3.0 works as before: busy ends the job.
- It is tried again only when the agent states that nothing was started and that the other operation is confirmed. A denial by the local policy or Guard, a host that cannot be read, a partial result, a failed or an unknown installation is never repeated. Restarts are never repeated.
- Every attempt has an ID of its own, so Guard admits it anew with everything that it checks. Guard, its replay protection and its limits are unchanged.
- Every attempt of a job, the first one too, is for the same versions. It needs an inventory from after the busy answer. When the versions are already installed the job ends as *No changes needed*; when other ones are offered it ends as *Action required*. Exceptions of earlier attempts stay in force.
- Hosts with the *restricted* profile get no automatic retry: their local signature is bound to one job ID.
- A job that names packages is not retried with DNF and WinGet, until real Fedora, RHEL and Windows have confirmed it, and never with APK.

### Three clear choices: latest allowed version, exact version, everything

- **Latest allowed version** is the new default for named packages, in *Patches* and in a schedule. The selected packages, and nothing else, go to the newest version that the host itself allows when the job starts. A newer version than the page showed is fine. Another source, architecture or product is not: then nothing is started (`SOURCE_CHANGED`).
- **Exact version** is what 3.4.1 already did for an order from *Patches*: this version from this source, or nothing.
- **All available updates** stays a choice of its own with its own confirmation and its own local right.
- The choice is stored with the schedule and with every run, travels to the agent and is checked there again. A job whose fields do not fit it is refused as a whole, so a missing field never means "everything". Nothing changes its meaning by itself: schedules from before the upgrade stay *exact* until somebody edits them.
- Agent 3.4.1 looks at every selected package before it starts anything. One that is not installed, locked on the host, excepted, or neither offered nor *proven* current stops the whole job, and the result says which. That no update is offered proves nothing. When everything is current the job ends as *No changes needed*, with the word of the package manager for it.
- **Alpine Linux takes named packages again**, as *Latest allowed version*. APK is asked first what it would do. The job starts only when that is an update of the selected packages and what they need. `/etc/apk/world` and pins are never written. An exact version stays impossible there and is refused.
- The result lists what became of each selected package. When only some could be updated the job ends as *Action required* with that list (`PARTIAL_RESULT`) and is never repeated by itself. DNF 4 can do that.
- An agent older than 3.4.1 never gets a job for the latest allowed version (`INTENT_UNSUPPORTED`). It keeps working with exact orders and with everything, as before.

### An order for an exact version


- An order from *Patches* is for the offer that the page showed. The page sends a fingerprint of it back; if the host has another one meanwhile, also under the same version, KB and title, the server orders nothing for any host and asks for a new review.
- If the host offers another version when the job starts, now or on a later day, nothing is installed and the job ends as *Action required* (`CANDIDATE_CHANGED`). Until 3.4.0 it took the newest. The server compares at the offer and at the claim, agent 3.4.1 again with its own fresh scan right before the installation.
- **On Linux the package manager itself gets the exact version.** APT, DNF and Zypper install that one or end with an error, also when a repository changes after the comparison. The agent writes the version from its own scan; the server sends none into a command. APK can only take names, so on Alpine Linux such a job is refused before it starts (`CANDIDATE_UNCLEAR`); choose the latest allowed version there. For Windows Update UpdateID and revision of every update under the KB count, never KB or title; for WinGet the version and the catalog source.
- After the installation the installed version is compared as well. Another one is never reported as the ordered one (`VERSION_NOT_CONFIRMED`; on Windows *unknown*).
- **A schedule that names packages** is for the versions that each host offers when the run first reaches it. They are written down once and never replaced during that run, also when the offer is not claimed or the server restarts. A run for which a host does not offer every named package installs nothing there. The next run is for its own versions. *Install all* takes everything that is offered when it starts.
- **On Linux the source belongs to the order.** The same version from another repository is another offer, from the order to the claim and on the host right before the start (`SOURCE_CHANGED`). The agent identifies a repository by a fingerprint of its address, not only by its name. DNF is asked afterwards where it took the package from, because it reads the repositories once more (`SOURCE_NOT_CONFIRMED`).
- An agent older than 3.4.1 cannot do this. The pages say so for each host. It never gets a job that was ordered for an exact agent.

### One queue per host

- All changing jobs of a host run one at a time in the order of their start times, over all channels. A job that waits for the package manager keeps its place. Other hosts, inventories and scans go on.
- Two jobs of a channel are at least 65 seconds apart, so that they never meet the limit of one admission per minute in Guard.
- Windows Update and WinGet also exclude each other on the host itself, for the whole life of an installation, together with a channel that still has 3.3.0.
- A local hold in one Windows channel, an unverified outcome or an unreadable journal stops changes in both (`HOST_HELD`). Inventories go on.
- At most 100 waiting jobs per host, whatever makes them. A running job that may have to wait for the package manager keeps its place among them, so its return never makes one too many. A longer queue from an earlier version is worked off and never cut; it takes no new job until there is room. A job of a schedule or a group that comes due on a full host is not queued: that host shows *Action required* (`QUEUE_LIMIT`), the others go on.

### Rollouts and what the history says

- **A pilot is verified by what is installed.** Until now it was enough that the update was not offered any more. An update that was withdrawn, another version or revision, another WinGet source, or a KB inside a combined label released the other hosts. Now a complete inventory from after the job has to show exactly what the job was for. A local hold or a restart that is still due keeps the gate closed. At the end of the start window every doubt pauses the rollout, with the reason.
- **The list of the agent counts too.** Agent 3.4.1 reports every package that a job changed, in a form for the server. A pilot for all updates, or for the latest version, is verified only when that list is complete and the inventory shows all of it: also what nobody expected and what came along. A removed package, a list that is cut off or missing, or a contradiction keeps the gate closed. An older agent sends no list, so it cannot be such a pilot.
- **The whole pilot host has to be at rest.** The gate opens only when no other job of any pilot host is offered, running or unverified, in any channel, and an inventory has begun after the last one ended. The server asks for that inventory itself. Jobs that only wait and scans are not in the way.
- A pilot for all Windows updates with an update of several KB numbers is verified by UpdateID and revision, in whatever order Windows names the numbers.
- A pilot that installs all updates is verified although excepted updates remain. Only the exceptions that were in force when it started count.
- Rollouts with pilots need agent 3.4.1 on Windows Update pilots: older ones report no revisions, so nothing can be verified.
- The delay between hosts no longer waits forever for a host whose job ended without a start. It then runs from that end.
- A retry gets a new scan every five minutes for every kind of incomplete inventory, also a truncated one. When its time runs out the result says what was missing (`RETRY_NOT_POSSIBLE`), and no longer always that the package manager was busy.
- The half hour of the retries now limits the start on the host, not only the offer. It never extends the start window.
- A start for which no host was left is part of the run history as *Skipped*, and of a report on all hosts. A missing pilot pauses the rollout.
- The output of the package manager is shown for failed, unconfirmed and unknown installations too. Addresses, passwords, tokens and long keys are hidden.

### Pages and policy

- A waiting job says why it waits, its place, its attempts and the next possible time. The attempts stay visible after the end.
- `busyRetries` in the server policy (0–5, default 5) lowers the number of retries or switches them off, at once also for jobs that wait.

### Agents

- **A Debian or Ubuntu host with the package unattended-upgrades was busy forever**, so every job ended with `PACKAGE_MANAGER_BUSY`. The service of that package waits for a shutdown all the time, and the agent took it for a running update. Fixed in agent 3.4.1; a server upgrade alone does not help.
- A package manager that cannot be examined is reported as such (`PACKAGE_STATE_UNREADABLE`) instead of as busy. An ended process that nobody collected no longer counts as activity.
- Right before the first change both agents ask again for the start window of the job, their own settings, Guard's rights and integrity check and Guard's hours. The preparation can take many minutes; a job whose window has closed by then installs nothing. An installation that has started is never stopped.
- Windows: an installation without a final answer (an error of the call, an aborted or partial result, a failure with an open restart, WinGet *Ok* without the expected version) is *unknown*. The rest of the job is not started and the host holds itself until a local administrator has checked it. It used to end as *Failed* or *Action required*, and the next update was started.
- A new boot no longer settles an unknown Windows installation by its KB. The exact update has to be installed.
- **openSUSE hosts never showed an update:** the agent looked for the list in the wrong place of Zypper's answer and reported a complete inventory without updates. An answer without the list now makes the inventory incomplete.
- On Linux local policy, integrity and activity are checked before Guard uses up the job ID.

- **DNF 4 could look at repository data up to two days old.** The account of the scan keeps its own copy, and only the one of root was refreshed. Every scan refreshes it now. It also lists every repository that has a version, not only the last one.
- The newest versions of DNF 5 are recognized again: the list came in one line.

### Security

- The bundled Trivy v0.77.0 is built with the OpenTelemetry OTLP exporters v1.48.0 instead of v1.47.0 (CVE-2026-162186, CVE-2026-162188, CVE-2026-162195). The published image 3.4.0 has the older ones. The build, and the CVE rule of CI, gate and publication, refuse a scanner in which one of them is missing or older.

### Going back

- **The copy from before a migration is no longer put in place by hand.** It would start old jobs and schedules again and accept revoked tokens. [The new procedure](docs/MAINTENANCE.md#go-back-over-a-database-schema) uses the restore of the older release.

## After 3.4.0 — no new version

Server, agents, Guard and packages are unchanged.

- `scripts/home-totp.py` on the Docker host makes and renews the key of the second factor, with a QR code, and tells whether the running server really uses it. It works with the published 3.4.0 image and never starts or changes the server. The guide keeps the choice of Compose files in `.env`.
- Every change has one quick required check, `rapid-readiness`. The complete CI is started by hand for the commit that is released, and is still the only accepted evidence. A weekly scan covers the published image. The publication is verified once, behind the approval and before the first write.

## 3.4.0 — 2026-12-28

Server release. Agents, Guard and packages stay 3.3.0, byte for byte; agent protocol 1; database schema 1. Upgrade and return: [MAINTENANCE.md](docs/MAINTENANCE.md#from-330-to-340).

### Changed defaults

- Automatic backups are on: every 24 hours, seven copies. An explicit `backupHours: 0` stays off.

### Security

- Optional second factor for sign-in: TOTP with a secret in a read-only file, switched on with `compose.totp.yaml`. A code works once, also across simultaneous attempts, a restart, a clock that is set back and a restored database: the last used time step is stored in its own file before a session is made. If it cannot be stored or trusted, there is no session. A configured but unusable secret stops the server.
- A client behind a proxy that passes `Forwarded` on could choose its own address, and so avoid the sign-in limit for each address. Two headers that name different clients are now refused.
- An IPv6 address with a port in `Forwarded` is read correctly.
- A job, an inventory or a scan is offered and started only for a host that is in the inventory. Before, this was checked for jobs only when the policy had a maintenance window or `restrict`, and for inventories not at all. Reports of such a host are still kept.
- Right passwords with a wrong code are in the audit log.

### Reliability

- The last successful and the last failed backup are kept apart, and the next planned one is shown. Before, a failure hid the last success.
- A failed automatic backup is an alert, once for each series of failures. A database that cannot be read or written, for example on a full disk, neither stops the server nor holds back or repeats the alert.
- A clock that is changed does not stop the backups or make a series of attempts. A backup with a time in the future is shown apart.
- A backup is not started without room for it; earlier copies stay. Unfinished copies of a killed process are removed. An old copy that cannot be removed no longer turns a good backup into a failed one.
- The GUI and the log say when alerts cannot be sent because SMTP or recipients are missing.

### Simpler

- Operator accounts never existed in Home. Their permissions, the settings `restrict` and `teams` and the page *Access control* are gone. A policy file with these keys still starts, with a warning. The team of a host and the table `ops_owner` stay.

## 3.3.0 — 2026-12-26

Official production release from commit `1a8e62b61bc3090d09374f764a7dd805be6d5cdb`. [Release assets](https://github.com/dosenthegit/patchplan-home/releases/tag/v3.3.0) · [Release record](docs/release-3.3.0/RELEASE-READINESS.md).

First release of a new generation. Server, packages, agents and Guard are all version 3.3.0; agent protocol 1; database schema 1.

### Breaking

- Agents, packages and databases from before 3.3.0 are not supported. They are recognized and refused without being changed. Hosts are removed locally and enrolled again; the server starts with an empty volume.
- `PATCHPLAN_BACKEND_TRANSPORT` must be chosen; there is no silent plaintext fallback. The `PATCHMON_*` names, DNS enrollment and Enterprise options are gone.
- Removed endpoints answer 404: `agent-check`, `agent-update`, `go-stage`, `go-binary`, `runner/download`, `linux-bootstrap`, `linux-bootstrap-ticket`, `agent-bootstrap`.

### Security

- One CVE decision rule for CI, candidate, gate and publication: no finding of any severity, in the server and the integration image, with a vulnerability database loaded by that run. A release has no exceptions.
- The release chain, with every test, helper, signer, package verifier and the scanner, must equal a policy revision that the owner approves outside the commit. It is compared before the signing key is used and again before anything is published. A candidate cannot lower its own demands.
- The public image is written by a separate account with one right, behind the second approval. The job that signs cannot write it. A version is reserved before its first public byte, so an interrupted publication cannot lead to other contents under the same package version.
- The one-time check of the package rights compares the release chain with the approved policy before it uses the publishing token.
- The newest CI run of the commit decides; an older green one never hides a failed or unfinished one. Both images are scanned again right before publishing.
- CI records every test with its log, and the log must prove the expected number of results: a missing, skipped, empty, partial or unknown one refuses the run. New for every commit: 15 agent cases with systemd and apt on amd64 and arm64, the signed Windows package installed and removed on Windows Server 2025, all pages in Chrome, the server upgrade, equal packages from two machines, and a scan of the server image.
- Server image on Alpine 3.25 with Node.js 26.15.1; older Node.js 26 is refused (CVE-2026-143945). CVE-2023-45853 is gone with Debian 12.
- The server image has BusyBox 1.38.0-r13 instead of the base image's r9 (CVE-2026-124747, CVE-2026-38753, CVE-2026-38755, CVE-2025-60876). The separate integration image has the same packages and Node.js floor, and no npm; CI builds, runs and scans it, also together with the real server, and accepts no finding and no undocumented change.
- The security review of a Dockerfile accepts only the syntax this repository uses.
- nodemailer 11.3.1 corrects six advisories that 10.6.10 has: GHSA-ppgq-hq5v-jvjg, GHSA-3p5m-c923-8vwg, GHSA-cmwp-c7pw-77gh, GHSA-6jq5-7362-344c, GHSA-hx48-g5f7-gf47 and GHSA-7pv9-32cg-2c45.
- Tracked files are checked for credentials, dependencies are audited in CI, and the candidate gets a CycloneDX bill of materials.
- Rejected results are bounded to 50 files and 16 MiB per host. Before, a hostile server could fill a disk. Evidence of an unresolved hold is never removed.

- Extended observations are bound to the tested package set, release index and candidate image (evidence schema v3), and to the operating system, version and architecture that the machine reports. A published package version can never get other contents, also not under a new product version.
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
- A mail address that starts with a dot is refused where it is entered: the mail library leaves it out. A report that did not go to every recipient is recorded as partial, never as sent.
- An alert counts as delivered only when the SMTP server has accepted it for every recipient. Who has got it gets no second copy while the others are tried again, and a saved address that cannot be used is shown as a failed delivery.

### Simpler

- One read-only Guard call reports version, profile and rights; before, up to nine calls each verified all files.
- One release workflow: started by hand, approved twice. It finds the CI of the commit, tests the signed candidate with a real agent, writes attested evidence, publishes the exact digest and proposes the ledger entry. No artifact ID, offline signature or test machine is needed. The publication can be resumed and never overwrites.
- Extended validation: a catalogue ties every requirement to cases, criteria and implementation; a lab for any hypervisor runs them. The 3.2.3 migration is replaced by interrupted upgrades and a server upgrade to a controlled newer release.
- Removed: PowerShell job engine, TUF client, WinGet user mode, old Drizzle migrations, build simulator, MiniZip special case, Synology lab variant, retired lab workflows, iteration reports.

## Before 3.3.0

The history of 3.0.0–3.2.3 and of the 3.3.0 candidates is in Git, last in commit `94c2e77284646c32b69aedf47295cd9c1f20cbd8`.
