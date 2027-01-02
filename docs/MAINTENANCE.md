# Upgrade, rollback and recovery

Hosts are maintained locally. Nothing here needs the server unless it says so. Commands: README, *Agent maintenance*.

## Upgrade the server

1. Read the changelog. Take a snapshot in the GUI and copy the data volume, `.env` and secret files to a safe place.
2. Read `APPROVED-IMAGE.txt` from the official new release and verify its identity. In the deployment Compose copy use its approved manifest digest (`image: <repo>@sha256:…`), with no `build:` entry. Review any documented configuration changes while keeping the same project name, volume, environment and selected overlays. Run `docker compose pull workspace && docker compose up -d --no-build workspace` (with the same Compose file selection as the existing project). Never use `docker compose down -v`, a mutable tag alone or a locally built image for a production upgrade.
3. If the release has a newer database schema, the server first writes `/data/backups/before-schema-<n>-<time>.sqlite`, checks that copy and then migrates in one transaction. An interruption leaves the old schema; start the server again.
4. Check that you can sign in, that hosts report, and `docker compose logs workspace` for `PPH_` messages.

**Go back:** restore the earlier approved image reference and compatible deployment configuration, pull it and start with `docker compose up -d --no-build workspace`. Keep the same data volume. If the schema did not change, that is all. If it did, the older server says `PPH_DATABASE_NEWER` and changes nothing: go back [through the restore of the older release](#go-back-over-a-database-schema).

| Message | Meaning and action |
|---|---|
| `PPH_DATABASE_UNSUPPORTED` | The database was not created by 3.3.0 or later, or by an unpublished test build of 3.4.1. Nothing was changed, also no `-wal` or `-shm` file beside it. Keep the volume and use a new one. |
| `PPH_DATABASE_NEWER` | A newer server has used this database. Use that release, or [go back](#go-back-over-a-database-schema). |
| `PPH_DATABASE_UNREADABLE` | Damaged file. Nothing was changed. Restore a snapshot. |
| `PPH_DATABASE_NOT_CHECKED` | After an unclean stop the check needs room for a temporary copy in the data folder. Nothing was changed. Make room or correct the permissions, then start again. |

Restore a snapshot: README, *Restore a backup*.

### Go back over a database schema

**Never put a `before-schema` copy in place yourself.** It still contains every job that waited and every schedule that was on when the upgrade began. The older server would start them again, also those that have run or were cancelled since, and it would accept agent tokens that were revoked since. The restore of the older release prevents that: it cancels what waited, marks what ran as unknown, switches every schedule and report off, and compares the agent tokens with the newer database.

1. Order nothing more, cancel what waits and let running jobs end.
2. Put the image reference and the configuration of the older release back, but do not start it.
3. Stop the server, restore with the older release and start it:

   ```bash
   docker compose stop workspace
   docker compose pull workspace
   docker compose run --rm --no-deps --entrypoint sh workspace -c '
     set -e; cd /data/backups
     old=$(ls before-schema-*.sqlite | sort -t- -k4 | tail -n 1)
     new=patchplan-$(date +%s)000-$(cat /proc/sys/kernel/random/uuid).sqlite
     cp "$old" "$new"; cd /app; node backup.mjs "$new" --tokens=keep
     cd /data; d=pre-rollback-$(date +%s); mkdir "$d"
     mv patchplan-home.sqlite* "$d"/; mv restored.sqlite patchplan-home.sqlite'
   docker compose up -d --no-build workspace
   ```

   If one step fails, the next ones do not run and the newer database stays in place: start the newer release again. `--tokens=keep` keeps a token only when the newer database still has the same one. Use `--tokens=revoke` when that database cannot be read; every host then enrolls again.
4. Compare with the hosts before you order anything. What happened after the upgrade is not in this database; it is kept in `pre-rollback-<time>/`. A job that ran at the upgrade is *unknown* and blocks its host until it is checked and released. Request a new inventory of every host. Enroll hosts again that were enrolled or got a new token after the upgrade.
5. Switch the schedules on again one by one, with a new start time.

Never delete the journal, the hold or the Guard state of a host for this. An agent that still has a result for a job the older server does not know gets the answer 404 and archives it as evidence.

### From 3.5.0 to 3.5.1

Only the server changes. Agents, their packages, Guard, protocol and database schema are those of 3.5.0, and nothing is written to the database because of the upgrade. Follow [the steps above](#upgrade-the-server). Nothing has to be done on the hosts. Reload pages that are still open.

*Operations* can show more under *To verify* right after the upgrade: deviations of a channel whose agent was removed. They were open before and were not shown. Check them on the host and [mark them as reviewed](#mark-a-deviation-as-reviewed). *Package inventory* can name more hosts as incomplete, for the same reason.

Programs that read the integration service can see two more values: `contact` is `Uninstalled` and `scan` is `Historical` for a channel whose agent has confirmed its removal. Before, the channel was `Missing`, or not listed although it had an open deviation. Its inventory is `incomplete`.

**Back to 3.5.0** with the same volume works: put its image reference back and start.

### From 3.4.3 to 3.5.0

The server and both agents change. Database schema, agent protocol and Guard are the same. Upgrade the server first as [above](#upgrade-the-server), then the hosts when it suits you: agents of 3.4.1 and 3.3.0 work on. Upgrade Alpine hosts early, because the corrections for APK are in the agent. If you come from an older release, read the sections below too.

What is different afterwards:

- A failed or refused job no longer disappears from the pages when something else succeeds, and nothing is called *Resolved* any more. Look at *Operations*, *Job history*. Hosts are judged by what they report now, so a host whose last job failed but that offers no updates can be *Healthy*.
- *To verify* lists what somebody has to look at on a host. Jobs from before the upgrade that ended with `LOCAL_POLICY_CHANGED` or `SOURCE_NOT_CONFIRMED` are in it too. They stop nothing, and each can be [marked as reviewed](#mark-a-deviation-as-reviewed) when it has been checked.
- Alerts: what was mailed is not mailed again. The exception is the hour before the first start of 3.5.0: a job that ended then can be mailed although the next one had succeeded, or a second time after a visit to 3.4.3. An alert that a recipient had not got yet still comes, if its job has changed since with only the host, the channel and that fact.
- The first start adds an index to the database. With 100,000 results that takes well under a second.

**Back to 3.4.3** with the same volume works: put its image reference back and start. No job, hold or schedule is lost, and hosts with agent 3.5.0 keep working. The old view comes back with it: later inventories settle failed jobs again. 3.4.3 does not know the alert records of 3.5.0, so it mails once more what it regards as open at that moment, at most one line for each job that is the last of its channel. If you used the unpublished candidate 3.4.4: its rows in `ops_state` stay and do nothing.

On a host `rollback` returns to the previous signed agent package, as always.

### From 3.4.2 to 3.4.3

Only the server changes. Database schema, agent protocol and agent packages are the same: no host needs anything, and none is offered an upgrade. Follow the steps [above](#upgrade-the-server). If you come from an older release, read the sections below too.

*Operations* of 3.4.3 can show more under *Needs attention* and *Failed* right after the upgrade. Those problems were there before; a later job hid them. Nothing is ordered because of them. What ends a problem:

| Open problem | It ends when |
|---|---|
| A restart that failed, needs action or was missed | the host reports a boot from after the end of that job, or a new restart is verified. An inventory without updates does not prove a restart. |
| An installation that failed, needs action or was missed | a later, complete and current inventory of the same channel offers nothing, or a new installation succeeds. The inventory of another channel does not count. |
| *Verification required* | an administrator has checked the host and released it in *View host results*, or the agent proves the result. Never by an inventory alone. |

- *Resolved* says what is known now. The history keeps the result of the job. If the host then sends no inventory for twelve hours, an installation problem is shown as open again: nobody knows how the host is today.
- When several problems are open, the Dashboard shows the most important one: failed, then action required, then missed, and the newest first. The host card and *Operations* show all of them.
- Alerts that have been sent are not sent again. The next alerts have the new texts.
- A host that a restore had locked because of a running vulnerability scan is free again within ten seconds. The scan is shown as *Failed*. Order a new one if you need it.

**Back to 3.4.2** with the same volume works: put its image reference back and start. No history, hold or alert record is lost. The old view comes back with it: a host with a failed restart and a later job can again be *Healthy* in *Operations* while the Dashboard shows *Failed*, and the column *Open problems* is gone.

### From 3.4.1 to 3.4.2

Only the server changes. Database schema, agent protocol and agent packages are the same: no host needs anything, and none is offered an upgrade. Follow the steps [above](#upgrade-the-server). If you come from 3.4.0 or 3.3.0, read [From 3.4.0 to 3.4.1](#from-340-to-341) too: the schema and the agents changed there.

What 3.4.1 may have left behind is not changed by the upgrade. Look for it once:

- A restart that is *Running* or *Verification required* although the host never restarted: check the host, then release the job in *View host results* and order the restart again.
- *Pilot rollout paused* although the pilot was in order, or although you had cancelled the schedule: open it with *Edit* and choose a new start.

What is different afterwards:

- *Operations* shows *Resolved* and what it was when a later complete inventory offers no updates, or the host has restarted since a failed restart. *Verification required* never resolves by itself.
- A pilot that missed its start while the server was stopped pauses its whole schedule, also a daily or weekly one. Open it with *Edit* and choose a new start.
- *This schedule already ran at that time* (409): choose another start.

**Back to 3.4.1** with the same volume works: put its image reference back and start. The corrected faults come back with it.

### From 3.4.0 to 3.4.1

The database changes (schema 3) and both agents change. Upgrade the server first, then the hosts.

1. Do not order new jobs. Wait until no job is running and look at *Agent management* for local holds and open restarts. Waiting jobs may stay: they keep their start window.
2. Take a snapshot and upgrade the server as above. It writes `before-schema-2-….sqlite` and then migrates in two steps to schema 3.
3. Everything works with agents of 3.3.0, but a busy package manager still ends their jobs. Upgrade one Linux host and one Windows host locally, order a job on each, then upgrade the rest. Until a host has agent 3.4.1 it takes no job for the latest allowed version. On a Windows host upgrade both channels; until then they still exclude each other.

What is different afterwards:

- Named packages can be ordered in two ways. *Latest allowed version* is the default of a new order: the host takes the newest version that it allows when the job starts, from the same source. *Exact version* is this one or nothing. **Your schedules from before stay exact.** For updates that change often, edit the schedule and choose *Latest allowed version*; hosts with an older agent have to be upgraded first.
- Jobs of one host run one at a time over all channels, at least 65 seconds apart in one channel.
- A job that meets a busy package manager waits. *View host results* shows why, the attempts and the next possible time. Cancel the schedule to end the waiting; an installation that has started is never stopped.
- *Action required* with `PACKAGE_MANAGER_BUSY_TIMEOUT`: the retries ended. Look at what occupies the package manager of the host. Order the job again when it is idle.
- `RETRY_NOT_POSSIBLE`: the package manager was busy once, and then something else kept the retry from starting for half an hour. The result names it: no contact, a local hold, a closed maintenance window or no complete inventory. A host that offers more than 500 updates never sends a complete one: update it on the host first.
- `QUEUE_LIMIT`: all 100 places in the queue of the host were taken; a running job that may have to wait again keeps one. Work jobs off or cancel some. If a host has more waiting jobs than that from an earlier version, all of them stay and are worked off, and *View host results* says so.
- *Rollout paused. Pilot host … was not verified*: the pilot said that it had installed the updates, but its next inventory does not show them, still offers one, or the host needs a restart. Look at the host. The other hosts were not touched. *Another job of it is offered, running or not verified* means that something else goes on there: the gate waits for its end and for a new inventory, which the server requests. *Its agent could not list everything* means more than about 500 changed packages at once: look at the host yourself and order the others without a pilot. A pilot is never verified while an update of its job is held back on the host (`apt-mark hold`, a lock, a pin) without an exception in Patchplan, nor on a host with more than 2,500 packages, because its list is cut off there.
- *Skipped · no eligible hosts*: a schedule was due, but its group was empty or its hosts were removed. Nothing is made up for when the hosts return. After a longer stop of the server the history has the first missed start and the one whose window is still open, not every day between.
- `PACKAGE_STATE_UNREADABLE`: the agent could not read the process table, the lock table or a lock file. That is no busy host: look at the protected log of the agent.
- A Debian or Ubuntu host on which *every* job ended with `PACKAGE_MANAGER_BUSY` needs agent 3.4.1: older agents take the waiting service of unattended-upgrades for a running update. There is no need to stop that service.
- `CANDIDATE_CHANGED`: the host no longer offers the version that was ordered in *Patches*, or that this run of a schedule was bound to. Look at the current updates and order again. For updates that change every day choose *Latest allowed version*. Orders placed before the upgrade name packages only and are bound at their first offer.
- `CANDIDATE_UNCLEAR`: the host cannot make sure that exactly the versions of the job would be installed, for example because the inventory names two or gives no revision. Request a new inventory and order again. On **Alpine Linux** every job for an exact version ends like this: edit such schedules and choose *Latest allowed version* when the agent there is upgraded.
- *The offer has changed since this page was loaded*: reload *Patches*, look at the offer and order again. Nothing was ordered for any host.
- *No update is offered for …*: a run of a schedule installs all of its named packages or none. Give packages that are not always due a schedule of their own.
- A WinGet schedule that names programs needs Microsoft.WinGet.Client with the parameter `-Version`, like an order from *Patches*. Without it the job is refused.
- `SOURCE_CHANGED`: the update now comes from another repository, catalog, architecture or UpdateID than the one that was approved. Check why on the host, then order it again from *Patches*. On Debian and Ubuntu a security update can appear first in the security archive and later in the normal one; a job for the latest version accepts it as long as one approved archive has it.
- `PACKAGE_NOT_INSTALLED`, `PACKAGE_HELD`, `PACKAGE_STATUS_UNKNOWN`: a selected package is not installed, is locked or excepted, or the host cannot say that it is current, for example because no configured repository has the installed version. The result names the package. Nothing was started, also not for the others.
- `PARTIAL_RESULT`: some selected packages were updated and some were not. The list says which. Nothing is repeated: find the reason, then order the rest.
- `PLAN_NOT_ALLOWED` (Alpine Linux): the update would also remove or downgrade a package or touch an excepted one. Look with `apk upgrade --simulate -- PACKAGE` and do it by hand, or change the schedule to all updates. For a job with all updates and an exception: APK would update the excepted package along with another one. Except that one too, or end the exception.
- `PLAN_NOT_USABLE` (Alpine Linux, agent 3.5.0): APK leaves the selected package out of its plan, has no way to update it, or does not vouch for its own answer. The result shows the plan. A package that was only installed along with another one, as `ssl_client` with `busybox`, is updated together with that one: select both, or order all updates. Otherwise look whether `/etc/apk/world` names a version or a range for it. Patchplan never changes that file and does not use `apk add` or `apk fix`.
- `SOURCE_NOT_CONFIRMED` (DNF): the ordered version is installed, but DNF does not say that it came from the approved repository. Look with `dnf repoquery --installed --qf '%{name} %{from_repo}' PACKAGE`.
- `INTENT_UNSUPPORTED`: the agent of the host is too old. Upgrade it, or order the exact version.
- `VERSION_NOT_CONFIRMED`: the package manager ended without an error, but the host does not have the ordered version. Compare *View host results* with the installed packages.
- A WinGet job is *Outcome unknown* when the program does not show exactly the expected version afterwards, also when WinGet said *Ok*. Look at the program on the host, then release the hold. Programs that register another version number than their catalog entry can do this every time: exclude them and update them by hand.
- `HOST_HELD`, or a job that waits with *An agent of this host reports a local hold*: the other Windows channel has an outcome that nobody has verified. Check the host, then release the hold of that channel there. A Windows installation that ends without a final answer now holds the host.
- On a Docker host a package manager inside a container is visible to the agent and counts as busy.

**Switch the retries off:** `"busyRetries": 0` in the [server policy](SERVER-POLICY.md), or *Settings* when the policy is not deployment-managed. Waiting retries end at the next contact or page load; nothing that runs is touched.

**Back to 3.4.0:** stop ordering jobs, cancel what waits, let running jobs end, then [go back over the schema](#go-back-over-a-database-schema). Remove `busyRetries` from the policy file first: 3.4.0 refuses to start with a key that it does not know. All waiting jobs are cancelled and all schedules are off afterwards. Agents of 3.4.1 work with server 3.4.0.

### From 3.3.0 to 3.4.0

Only the server changes. Database schema, agent protocol and agent packages are the same: no host needs anything, and none is offered an upgrade. Follow the steps above. What is different afterwards:

- A policy without `backupHours` now makes a backup every 24 hours, the first one within a minute after the start. Check the free space of the volume: up to eight copies of the database while a backup runs. An explicit 0 stays off.
- `restrict` and `teams` in the policy file are named in the log and not used ([Server policy](SERVER-POLICY.md#retired-restrict-and-teams)).
- A proxy that sends both `X-Forwarded-For` and `Forwarded` with different clients gets 400. Remove one of them in the proxy.
- The second factor is off until you switch it on.

**Back to 3.3.0** with the same volume works: restore the 3.3.0 image reference and start. Note:

- **3.3.0 has no second factor. It ignores the setting without a message, and the password alone is enough.** Before you go back, make sure that the login is reachable only through your VPN or proxy rule. Remove `compose.totp.yaml` from the selection and keep the secret for the next upgrade.
- Backups stop if the policy file does not name `backupHours`. Set it explicitly.
- 3.3.0 shows a failed backup in place of the last success. The files are not touched.

## Jobs, updates and verification

Three questions, three places. None of them answers another one.

| Question | Where | Comes from | Ends |
|---|---|---|---|
| What became of a job? | *Operations*, *Job history*; *Schedules*, *View host results* | The report of the host for that job | Never. No later job and no inventory changes a result. The only exceptions are an administrator who releases an unknown outcome (below), and the agent that proves one after a restart; both are written into the result. |
| Which updates does a host offer now? | Dashboard, *Patches*, *Operations*, *Health* | The latest complete inventory of each channel, at most twelve hours old, from after the last job | With the next inventory. *No updates reported* says nothing about what an earlier job did. Without a complete one the number is unknown, never zero. |
| What has to be checked on a host? | *Operations*, *To verify*; the host card | Unknown outcomes, and jobs that ended with `LOCAL_POLICY_CHANGED` or `SOURCE_NOT_CONFIRMED` | See below |

- **Unknown outcome.** The host takes no new job. Check it, request an inventory and release the job in *View host results*: that needs a complete inventory from after the job, your confirmation and a note on what you checked. The release is recorded with the earlier state and changes no hold on the host; that one is released locally.
- **Verification deviation.** The package manager has run, and a rule of the host may not hold any more, or the source of a package is not confirmed. Look at the job and check what it names. Other jobs go on. It stays on the list, and the host is not counted as *Healthy*, until you have [marked it as reviewed](#mark-a-deviation-as-reviewed). The removal of the agent, a new one and a new inventory do not change that.
- **A pending restart** ends with a boot of the host after the job that needed it. Neither an inventory nor a failed restart job is one.
- A job that was refused before anything changed (*Blocked*) needs nothing on the host. The update is still offered, and the next job can start.

### Find the packages of a host

- **One host:** *Patches*, the tab *Hosts and installed packages*, *Details*. It shows the installed packages, the sources and the updates of one channel, and for Windows a choice between Windows Update and WinGet. *Return to all hosts and packages* goes to the whole list; Back of the browser goes to the list as it was filtered.
- **One package on all hosts:** *Package inventory*. It searches the same inventories and orders nothing.
- **Updates to order:** the tab *Patches*. *Reported updates* are offered by the package manager. *Repository version differences* are only shown: the host does not offer them, so they cannot be ordered.
- After a confirmed removal of an agent its last packages stay as history. Nothing can be ordered or scanned there until a new agent is enrolled.
- A link to a host that was deleted says *Unavailable host* or *Host not found* and shows no other one. Choose another host, or all of them, yourself.
- After a new sign-in you are back on the page with its filters. For the pages behind `#`, such as *Host inventory*, the browser does not send that part, so the Dashboard opens instead.

### What a page says about its own data

- *Last refreshed* is the time of the last answer, in the time zone of the server. *Auto-refresh is paused*: a field, a menu or a dialog is in use. Leave it or choose *Refresh*. *Auto-refresh failed*: what you see is from the time shown, and Patchplan tries again.
- A dash is not zero: the number could not be read or was never reported. *No findings* and *No updates* are said only of hosts with a usable report.
- *(not in current list)* next to a filter or a field of a schedule: no host has this value now. It is kept, so the result is empty. Choose another value, or all of them, yourself.
- *It is not known whether the request was carried out*: the connection was lost after you sent it. Look at the schedules, the history or the deliveries first. An order from *Patches* or *Install all updates* can be sent again from the same dialog and is carried out once. For everything else, open the form anew.
- Healthy and *Needs attention* do not add up to all hosts. Ordinary updates, overdue ones and pending restarts have counters of their own.

### Mark a deviation as reviewed

Open *Operations*, *To verify*. The list names each result with its host, channel, job, IDs, time and code. The card of a host links to it. *Mark as reviewed* is there for `LOCAL_POLICY_CHANGED` and `SOURCE_NOT_CONFIRMED`, and for nothing else.

1. Check on the host what the entry names. For `LOCAL_POLICY_CHANGED`: the packages with an exception, and on Alpine Linux `/etc/apk/world`. For `SOURCE_NOT_CONFIRMED`: the repository that the installed package comes from.
2. Leave the entry open if something is still wrong or unclear.
3. Otherwise choose *Mark as reviewed*, confirm that you have checked it, and add a comment if it helps. Write no secrets in it.

What a review is: the statement of the signed-in administrator, with the time of the server. If several people share the account, it does not tell who of them it was. It is no proof of the source or the rules. Only that one result leaves the list. The next job with the same problem is a new entry.

What it does not do: it changes no result, hold, job, schedule, retry, pilot, pending restart or alert, and it releases no unknown outcome. A host is *Healthy* again only if nothing else is against it. A review cannot be edited, taken back or made for several results at once. If one was a mistake, write that down where you keep your incidents; it stays in the history.

*Job history* shows the result as it was, *Reviewed* with the account and time beside it, and the comment in the details. *Security audit* has one `REVIEW` entry with the run, host, channel, code and time of the result, without the comment. The list of the audit shows the latest 200 entries; the review itself does not depend on it. Reports list what is open when they are made.

- *The result has changed*, or *is not on the list any more*: somebody else was faster, or the agent has reported since. Look in *Job history*.
- *It is not known whether the review was saved*: the connection was lost. Choose *Check again*. Saving the same review twice keeps the first one.
- *The saved review cannot be read*: its record in the database is damaged or from another version. The result stays open, and the server replaces nothing. Restore a [backup](../README.md#restore-a-backup) from before the damage if you need the record.

How it is stored: one row of the table `ops_state` for each review, next to the state of alerts and backups. The key is `review:v1:` and the JSON array of run ID and host ID. The value is JSON with `version` (1), `run`, `host`, `channel`, `code`, `finished`, `confirmed` (true), `reviewedAt` (milliseconds, UTC), `reviewedBy` and, if given, `comment`. It counts only while the result still has the same channel, code and end. The row and its audit entry are written in one transaction. The schema stays 3.

A backup has the reviews of its moment. After a restore of an older one, results that were reviewed later are open again. 3.4.3 does not know reviews: it ignores and keeps them, and they count again after the return to 3.5.0 or later. It has no list *To verify*, so look at that list before you go back.

The queue: an order *now* may start within one hour. Jobs of one host run one after the other, at least 65 seconds apart in one channel, so about thirty of them fit into that hour; the rest ends as *start window missed*. Put many packages into one job.

The history stays in the database as long as the database itself; there is no automatic clean-up. A search reads the jobs of the chosen host, channel and dates.

## Two-factor sign-in

Optional. Codes come from any authenticator application that supports TOTP. Host and phone need the right time; the tolerance is 30 seconds.

**Switch on.** Four steps, on the Docker host, in the directory of the Compose project. They work with the published 3.4.0 image; nothing is built or pulled. The tool never starts, stops or changes the server or its configuration: the start stays yours.

1. Save the setting, once. It then stays through every `docker compose up`, restart, upgrade and recreate, also from a systemd unit or a management UI that uses this directory.

   *Several Compose files:* append `compose.totp.yaml` to the selection in `.env`, after the files that you use already:

   ```bash
   COMPOSE_FILE=compose.yaml:compose.secrets.yaml:compose.home-https.yaml:compose.totp.yaml
   ```

   Leave `compose.home-https.yaml` out if you do not use it today. If your unit or UI names the files itself (`-f`), add it there too. An `export` in a shell is not enough: the next start from elsewhere would switch the second factor off.

   *One consolidated file:* add these lines to the service `workspace`, under the lists that are there. If `environment` is written with dashes, write `- PATCHPLAN_HOME_TOTP_FILE=/run/secrets/patchplan_home_totp`.

   ```yaml
   services:
     workspace:
       environment:
         PATCHPLAN_HOME_TOTP_FILE: /run/secrets/patchplan_home_totp
       volumes:
         - type: bind
           source: ./secrets/home-totp
           target: /run/secrets/patchplan_home_totp
           read_only: true
           bind:
             create_host_path: false
   ```

   Do not recreate the server yet: without the key file it does not start.
2. Make the key and scan it:

   ```bash
   sudo apt install qrencode                      # optional, for the QR code
   sudo python3 scripts/home-totp.py setup        # or home-totp.py, copied beside your Compose file
   ```

   The tool checks the project, the image (3.4.0 or later, already on this host) and the place of the key. It shows the QR code on your terminal and waits for a code from the phone. Only then it writes the key: `./secrets/home-totp`, 160 random bits, owner 1000, mode 400. If anything is not right, nothing is written.
3. Recreate the workspace with your **usual start procedure**, with the same files and project: the systemd unit that sets the firewall first, Dockhand or another UI. Only if you normally start it with Compose in this directory:

   ```bash
   docker compose up -d --no-build --pull never --no-deps --force-recreate workspace
   ```

   Everybody is signed out.
4. `sudo python3 scripts/home-totp.py status` must say `ACTIVE`. Wait one minute after the start, then sign in with password and code. If setup was interrupted, or the start failed, run `status`: it says what is missing. The server never falls back to the password alone.

| `status` says | Meaning and action |
|---|---|
| `NOT CONFIGURED` | Step 1 is missing. The password alone is enough. |
| `CONFIGURED, NOT ACTIVE YET` | The running server was not started with this key: step 3. After a rotation the old key still counts until then. |
| `NOT VERIFIED` | There is no proof, and the line before says why: for example, the key file was changed after the start or less than two seconds before it, the server is not healthy, or the log of its start is gone. Recreate the workspace once more. |
| `ACTIVE` | The running, healthy server was started with exactly this file, mounted read-only, and says that it asks for a code. |

**Lost phone, or the key may be known:** `sudo python3 scripts/home-totp.py rotate`, then steps 3 and 4. The key file is replaced, without a copy, when the phone has shown a right code of the new key. **The running server accepts the old key until you recreate it**, so do it at once. This needs access to the Docker host; there is no recovery through the web.

**The key needs a file of its own**, mounted alone and read-only, in a directory that only root, the server's user or the owner of the project can change. The tool refuses a file or a directory that is also mounted for something else, such as the password, a certificate, an env file or the whole `secrets` directory, also when only the running container still uses it, and a path with links. A Docker Compose that is too old to name its env files is refused too: update it, or make the key by hand. For another place set `PATCHPLAN_HOME_TOTP_SECRET` in `.env`, or `source` in a consolidated file, to a file that nothing else uses.

**Keep the key safe.** The QR code is the key: use a private terminal that is not recorded, and no website to make or read it. Keep the key where you keep the other secrets of the host, in an encrypted backup, not beside the database backups. The server refuses to start when the file is missing, unreadable, empty or too weak. The key is not in the database, a database backup, the files in `/data/sign-in/` or a log.

**Switch off:** take `compose.totp.yaml`, or the lines above, out of the saved configuration and recreate the workspace. The password alone is then enough. Leave `/data/sign-in/` alone: when you switch the same key on again, used codes stay used.

**By hand** (Docker with mapped user IDs, or without Python), in the project directory:

```bash
sudo sh -euc 'umask 077; set -C                       # -C: never write over a file
  new="secrets/home-totp.$(date +%s)"
  head -c 20 /dev/urandom | base32 > "$new"
  chown 1000:1000 "$new"; chmod 400 "$new"            # or the mapped user
  echo "$new"'
```

Read the new file on a private terminal and add the key to the authenticator as *time based*, SHA-1, six digits, 30 seconds. When the phone shows codes, give the file its place: `sudo mv -n secrets/home-totp.NUMBER secrets/home-totp`. `-n` leaves a file that is there. To replace a key on purpose, look first that `secrets/home-totp` is the key and nothing else, then use `mv` without `-n`. Then steps 3 and 4; without the tool, the log of the new start must say `Patchplan sign-in: password and authentication code (TOTP)` and nothing with `PPH_TOTP`.

**Restore:**

| What goes back | What to do with the key |
|---|---|
| The database alone (README, *Restore a backup*) | Nothing. `/data/sign-in/` is not part of a database backup and stays as it is. |
| The whole data volume, from a copy or a storage snapshot | Make a new key (`rotate`) before you let anybody reach the login again. The stored steps have gone back with the volume, and used codes could work again if the clock was changed too. |
| Back to 3.3.0 | See [above](#from-330-to-340): there is no second factor. The files stay and count again after the next upgrade. |

| Sign-in page or log | Meaning and action |
|---|---|
| *Sign-in opens in … seconds* | Normal for up to one minute after a start. |
| *The clock of the server is behind an earlier sign-in*, `PPH_TOTP` | Correct the time on the host. If the earlier time was the wrong one, make a new key: the wait belongs to the old one. |
| *Invalid username, password or authentication code* with a right code | Compare the clocks. A code works once: wait for the next one. If the log says `PPH_TOTP: a sign-in was refused`, the server could not store the used step: check the free space and the rights of `/data`, then use the next code. |
| *The server cannot rely on its stored sign-in state*, `PPH_TOTP: sign-in is closed` | The file of this key is damaged, unsafe or missing, or `/data` cannot be written. Agents and jobs go on. If the log names a full disk or missing rights, correct that and restart. Otherwise make a new key. Do not write or delete the file by hand. |
| `second-factor-refused` in the log, *right password and a wrong or used authentication code* in the audit log | If it was not you, somebody knows the password: change it. With `limited` codes are refused for up to 15 minutes; a restart ends that. |

## Upgrade an agent

```bash
sudo patchplan-home-maint upgrade --download        # or --zip <file>
```

```powershell
& 'C:\Program Files\Patchplan Home Guard\Maint-Windows.ps1' -Operation Upgrade -Download -Channel windows-update
```

Only a newer release that is signed with a locally trusted key is installed, and only while no job runs. Rights, token, Guard identity, trust store, replay history and journal are kept. On Windows both channels share one Guard and are upgraded together.

The order of an upgrade is: verify the package, take the locks, copy every file that will change with its SHA-256, write the marker, replace, verify the new installation, keep the previous release for rollback, remove the marker. If the previous release could not be kept, the upgrade still counts but the tool says `PPH_ROLLBACK_UNAVAILABLE`. If the power fails just before the previous release is put in its final place, `status` says so and `repair` finishes that step; the copy is not lost.

### After a power loss or crash

The host accepts no jobs (`UPGRADE_INCOMPLETE`) until you run one command:

- Linux: `sudo patchplan-home-maint repair`. It waits for a running agent cycle, restores the recorded backup, or closes the transaction if the new release is complete, and starts the agent.
- Windows: `-Operation RecoverUpgrade`, then `-Operation Repair -Channel <channel>`.

If the tool itself is damaged, run setup from a verified package with `--resume` (Linux) or `Setup.ps1 -Resume` (Windows); it recovers first. A changed or missing backup is never used: the tool stops and says what is missing.

### Rollback

`patchplan-home-maint rollback` or `-Operation Rollback` goes one step back, to the exact files of the release that was installed before. The kept copy is verified against the trust store and used once. Rights never change. There is no rollback to a release before 3.3.0.

## Holds and unfinished jobs

| Code | Cause | What to do on the host |
|---|---|---|
| `OUTCOME_UNKNOWN` | An operation may have run but left no verifiable result. A restart does not end this hold | Check the packages (`dpkg --audit`, `dnf check`, `zypper verify`, `apk fix --simulate`, Windows Update history). Repair if needed, then release. |
| `RESTART_NOT_OBSERVED` | A requested restart did not come within ten minutes and may still come | Restart the host; the hold then ends by itself. Or release it: the tool first cancels a restart that is still waiting. |
| `JOURNAL_QUARANTINED`, `HOLD_UNREADABLE` | Damaged state file | Keep the quarantined file, check as above, then release. |
| `UPGRADE_INCOMPLETE` | Interrupted upgrade | Repair as above. |

Release: `sudo patchplan-home-maint release-hold <CODE>` or `-Operation ReleaseHold -HoldCode <CODE>`. Where the package manager cannot prove that its database is complete, add `--package-state-repaired` / `-PackageStateRepaired` after you have checked. The server shows a hold but cannot release it, and no job is ever run again automatically.

Rejected results are kept as evidence in the state directory, at most 50 files and 16 MiB. Evidence of an unresolved hold is never deleted automatically. On a full disk the agent starts no jobs and keeps what it has.

## Remove or reinstall an agent

`patchplan-home-maint uninstall` or `-Operation Uninstall` works offline, refuses while an installation may be running, and keeps job evidence, Guard and trust store. `--full` / `-Full` also retires the Guard when no channel remains. Without contact the tool says `PPH_UNINSTALL_UNCONFIRMED`: revoke the token in the GUI.

To install again, use a new command and code. Choose RECOVER to keep the earlier local rights or CLEAN to choose new ones. Never delete Guard files, journals or the trust store by hand.

## Installations from before 3.3.0

They are not migrated. The new package recognizes them, changes nothing and offers a verified local removal; an unfinished job must be resolved first. Then enroll the host as new. The server is started with an empty volume; keep the old volume as long as you need its history.

## Release keys: rotation and compromise

A rotation is a canonical JSON document signed with an already trusted key. Guard verifies it locally (`rotation-verify`). The sequence number must exceed that of the trust store, and at most eight keys are allowed.

```bash
read -r NEW_KEY_ID NEW_PUBKEY < <(~/release-sign keygen ~/keys/patchplan-home-release-2.pem)
python3 -c 'import json,sys; sys.stdout.write(json.dumps({"add":[{"id":sys.argv[1],"publicKey":sys.argv[2]}],"edition":"home",
  "product":"patchplan-home","remove":[],"schema":"patchplan-home-key-rotation-v1","sequence":1,"signedBy":sys.argv[3]},
  sort_keys=True,separators=(",",":")))' "$NEW_KEY_ID" "$NEW_PUBKEY" "$RELEASE_KEY_ID" > rotation.json
~/release-sign sign ~/keys/patchplan-home-release.pem < rotation.json > rotation.sig
```

The document must be byte-for-byte canonical: sorted keys, no spaces, no trailing newline. Otherwise the tool refuses it. Then run on each host:

```bash
sudo patchplan-home-maint trust rotate rotation.json rotation.sig
```

```powershell
& 'C:\Program Files\Patchplan Home Guard\Maint-Windows.ps1' -Operation TrustRotate -Statement rotation.json -Signature rotation.sig
```

Remove the old key in a subsequent rotation once all hosts have the new one. That rotation contains `"remove":["<old id>"]`, a higher `sequence` and is signed with the new key.

**If the old key may be compromised:** do not use rotation, because an attacker can also sign rotations. Compare the new key with a newly and independently published sheet and add it locally on each host with `trust add-local --key "$NEW_PUBKEY"` or `-Operation TrustAddLocal -Key <new public key>`. Then remove the old key using a rotation signed by the new key.
