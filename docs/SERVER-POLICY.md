# Deployment-managed server policy

The Home server loads its policy at startup from `PATCHPLAN_SERVER_POLICY_FILE`. Without a file it uses the built-in defaults. Policy fields in Settings are intentionally read-only, even for an administrator. The SMTP test is separate and does not save alert recipients.

## Configure the policy

In the private deployment directory (not the Git checkout), create `server-policy.json` using a text editor. For example, to enable automatic email alerts:

```json
{
  "alerts": "ops@example.com,admin@example.org"
}
```

If a policy already exists, edit only the desired keys; do not replace the file with this minimal example. Omitted keys use built-in defaults, not previously saved database settings. To disable alerts, set `alerts` to an empty string. Keep a protected backup of the existing policy before editing.

On a conventional rootful Linux Docker host (container UID/GID 1000):

```bash
sudo chown root:1000 server-policy.json
sudo chmod 640 server-policy.json
```

Use the appropriate mapped group for rootless/user-namespace installations. Keep the parent directory protected from untrusted writers. Never commit the live policy: it may disclose addresses, account IDs, team names and maintenance schedules. Keep a local Git exclusion if working near a checkout.

### Compose overlay

The supplied [compose.policy.yaml](../compose.policy.yaml) sets the container path and a read-only bind mount. Set the host path in the private `.env`:

```dotenv
PATCHPLAN_SERVER_POLICY=./server-policy.json
```

Append `compose.policy.yaml` to the **existing** Compose file selection, retaining all TLS, secret, integration and other deployment overlays. For example, for a loopback-proxy deployment using the password-file overlay:

```bash
# In .env, once, so that every later start uses it: COMPOSE_FILE=compose.yaml:compose.secrets.yaml:compose.policy.yaml
docker compose config --quiet
docker compose up -d --no-build --force-recreate workspace
```

For direct HTTPS or a TLS backend retain `compose.home-https.yaml` as well. If a systemd unit or management UI owns the project, persist the same selection there and use its normal restart procedure, preserving firewall startup ordering.

### Single Compose file alternative

For an existing consolidated deployment YAML, add these entries to the existing `services.workspace.environment` and `services.workspace.volumes` sections respectively. Do not create duplicate sections or put the bind mount under top-level named volumes.

```yaml
      PATCHPLAN_SERVER_POLICY_FILE: /run/patchplan/server-policy.json
```

```yaml
      - type: bind
        source: ./server-policy.json
        target: /run/patchplan/server-policy.json
        read_only: true
        bind:
          create_host_path: false
```

Validate with `docker compose config --quiet`, then recreate the workspace using the same project and approved image, without building. The policy is read at startup; editing the file alone is insufficient. Verify `docker compose ps`, `docker compose logs --tail 60 workspace`, Settings > General (policy SHA-256 and contact threshold), and the relevant Settings tab. If startup fails, restore the previous policy and recreate again. Do not remove the data volume or weaken the container checks.

## Complete default example

Copy this JSON into a private `server-policy.json` if you want an explicit starting point. It is not a recommendation to relax an existing policy.

```json
{
  "alerts": "",
  "contactThreshold": 48,
  "interval": 6,
  "days": 30,
  "securityDays": 7,
  "backupHours": 24,
  "keep": 7,
  "busyRetries": 5,
  "windows": []
}
```

| Key | Default | Accepted values and purpose |
|---|---|---|
| `alerts` | `""` | String, max 1000 characters; comma-separated plain mailbox addresses, no display names or trailing comma. Empty disables automatic alerts. |
| `contactThreshold` | 48 | Integer 1–8760 hours; offline contact threshold. |
| `interval` | 6 | Integer 1–12 hours; inventory interval. Failed/partial update scans retry after one hour. |
| `days` | 30 | Integer 1–365 days; other patch deadline from first offer. |
| `securityDays` | 7 | Integer 1–365 days; security patch deadline from first offer. |
| `backupHours` | 24 | Integer 0–168 hours; automatic SQLite backup interval. An explicit 0 disables automatic backups. The default was 0 in 3.3.0. |
| `keep` | 7 | Integer 1–90; backup copies to retain. An old copy is removed only after a new one has been verified, so there is room for one more while a backup runs. |
| `busyRetries` | 5 | Integer 0–5; automatic retries while the package manager of a host is busy. 0 switches them off. The other limits are fixed: 60–330 seconds between attempts, 30 minutes in all, never after the start window. New in 3.4.1; an older server does not start with this key. |
| `windows` | `[]` | Array, up to 500 maintenance rules. |

Unknown top-level keys, invalid JSON or invalid values fail policy loading at startup. Numbers and booleans must not be quoted. Window values must be nonempty trimmed strings, at most 256 characters, without ASCII control characters U+0000–U+001F.

### Retired: `restrict` and `teams`

These keys limited operator accounts. Home has only an administrator, whom they never limited, so 3.4.0 has removed them. A policy file that contains them still starts; the log names them with `PPH_POLICY` and, for `"restrict": true`, says that it had no effect. Remove them when you next edit the file (3.3.0 does not need them either). The team of a host is still a label, a filter and a key for maintenance windows. To limit what a host accepts, use its local profile.

### Maintenance windows

```json
{
  "windows": [
    {"key": "group", "value": "Production", "days": [6], "start": "22:00", "end": "04:00"}
  ]
}
```

Keys are `team`, `system` or `group`; matching is exact. `days` contains 1–7 integer weekday entries (0 Sunday through 6 Saturday). Times use `HH:MM` in the configured server timezone; start and end must differ. Overnight windows belong to the start day, so the example ends Sunday at 04:00 (exclusive). Alternatives within a matching dimension are combined with OR; matching dimensions must all be open. Hosts with no matching rule are unrestricted by server windows. These are start restrictions for installations and restarts, not a guarantee of completion within the window. Local Guard rules still apply independently.

## Email alerts and SMTP

Automatic alerts cover offline agents, jobs that fail, are refused or end unknown, pending restarts and failed automatic backups. Every such job is an alert of its own, with its name and the time when it ended; a later job or inventory does not take it back. The server reads the jobs in the order in which they ended and keeps what a recipient still lacks, so neither a success in the same minute nor a restart of the server loses one. At most 200 are open at once; the next ones follow when those are delivered. Nobody who is new on the list gets old jobs, only what is still open for others and what lasts: an unknown outcome, a pending restart, an offline agent. While `alerts` is empty no job is collected. An unbroken series of failed backups is one alert; after a backup has succeeded, a new failure is a new alert. Who has accepted an alert gets it once; the others are tried again. Nobody gets a message because something was solved. An alert is no task: reading or missing one changes no job, no hold and no right. While the database cannot be read or written, this is kept in memory, the GUI and the log (`PPH_STATE`) say so, and it is joined with the earlier record and saved as soon as possible. A failed backup is mailed even when the state of the hosts or the earlier alerts cannot be read. Alerts about hosts then wait: none is sent, resolved or forgotten, and the GUI and the log (`PPH_ALERTS`) say that the alerts are incomplete. If the server stops before the status is saved, or before the answer of the mail server has arrived, an alert can come twice: mail and database cannot be made to agree in every crash. Without recipients or SMTP nothing is sent: Operations and Settings show a warning and the log has `PPH_ALERTS`. A successful SMTP test verifies submission, not automatic recipient configuration or inbox delivery. See [SMTP setup](SMTP.md) for provider-neutral transport configuration and a Gmail example. After setting `alerts`, verify the recipients in Settings > Notifications and observe a real alert when a relevant condition occurs; do not deliberately disrupt production hosts to generate a test. Alert delivery status is shown in that tab.

### Recipients and data

Alert recipients can be changed only in this file, so that a stolen administrator session cannot silence or redirect alerts. Scheduled reports are different: an administrator chooses their recipients in the GUI, and a report contains host names and patch status. A stolen session can therefore send reports to any address.

*Not implemented, for a later release:* an optional key in this file with the allowed recipient addresses or domains for reports, test messages and alerts. An entry outside the list would be refused when it is saved and again when it is sent, and a file without the key would behave as today.

## Backup

The server makes a backup when none exists and then every `backupHours`. It checks the free space (the size of the database and at least 16 MiB more), writes a copy under a temporary name, verifies it and only then gives it its final name and removes the oldest one. The check comes before the copy. It is no guarantee: the live database and its log can grow meanwhile. Settings, Backup shows the last success, the last failure and the next planned time. After a failure the server tries again every five minutes and keeps every earlier backup.

The five minutes are measured, so a changed clock does not stop or hurry the attempts. A backup whose time is in the future was made while the clock was wrong (or the clock is wrong now). It is shown apart, does not count for the plan, and is the first to go when old copies are removed. Unfinished copies of a killed process are removed at the next start or backup.

The copies are on the data volume. They help after a mistake, not after the loss of the disk or the host. Copy them, this file, `.env` and the secret files to other protected storage, and [test a restore](../README.md#restore-a-backup).

## Security boundary

The deployment administrator owns this file; the container must only read it. The startup checks reject writable configuration paths in the locked image. Server policy cannot change local Guard permissions, release trust, replay protection, TLS keys, SMTP credentials or the administrator password. A compromised process can still misuse its own runtime capabilities, including SMTP access; the read-only policy is not an attestation or a guarantee against data exfiltration. See [Security model](SECURITY-MODEL.md).

Implementation references: [`server-lock.mjs`](../server-lock.mjs), [`operations.mjs`](../operations.mjs), [`backup.mjs`](../backup.mjs), [`public/operations.js`](../public/operations.js).
