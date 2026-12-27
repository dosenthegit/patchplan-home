# SMTP and email notifications (Home 3.4.0)

Home supports SMTP providers and private SMTP relays that offer STARTTLS or implicit TLS. Any provider with username and password or an authorized relay works; nothing in Home depends on one provider, and Gmail is only an example. The deployment administrator configures the transport; permanent automatic alert recipients are configured separately in [server-policy.json](SERVER-POLICY.md).

## Transport configuration

Set these values in the private deployment `.env`, using the actual provider settings:

```dotenv
PATCHPLAN_SMTP_HOST=smtp.example.com
PATCHPLAN_SMTP_PORT=587
PATCHPLAN_SMTP_MODE=starttls
PATCHPLAN_SMTP_FROM_NAME="Patchplan Home"
PATCHPLAN_SMTP_FROM=alerts@example.com
PATCHPLAN_SMTP_USER=alerts@example.com
PATCHPLAN_SMTP_PASSWORD=
PATCHPLAN_SMTP_PASSWORD_FILE=/run/secrets/patchplan-smtp-password
```

| Variable | Meaning |
|---|---|
| `PATCHPLAN_SMTP_HOST` | Hostname or IP, no URL scheme. |
| `PATCHPLAN_SMTP_PORT` | 1–65535; defaults to 587 for STARTTLS or 465 for implicit TLS. |
| `PATCHPLAN_SMTP_MODE` | `starttls` (default) or `tls`. Home rejects plaintext SMTP. |
| `PATCHPLAN_SMTP_FROM` | One sender mailbox, authorized by the relay; optional inline display name. |
| `PATCHPLAN_SMTP_FROM_NAME` | Optional display name, defaults to inline name or Patchplan; max 128 characters, no angle brackets. |
| `PATCHPLAN_SMTP_USER` | SMTP username; omit for an authorized unauthenticated TLS relay. |
| `PATCHPLAN_SMTP_PASSWORD_FILE` | Read-only mounted password file, takes priority over the password environment variable. |
| `PATCHPLAN_SMTP_PASSWORD` | Legacy alternative; leave empty when using a file. |

Use credentials accepted by your provider. This implementation uses username/password SMTP authentication, not an interactive OAuth flow. For an unauthenticated relay omit both username and password settings (including the password-file mount). Do not disable TLS certificate validation. Ensure the container can resolve the relay and reach its configured TCP port.

## Password file and Compose

For a new SMTP secret on a conventional rootful Linux Docker host, from the private deployment directory:

```bash
sudo install -d -m 700 secrets
# Run only if the file does not already exist.
sudo install -m 600 -o 1000 -g 1000 /dev/null secrets/smtp-password
sudo nano secrets/smtp-password
```

Enter the password alone, without quotes. A single final newline is removed by the server. Use the mapped UID/GID for rootless/user-namespace deployments. Never commit or print the secret. Do not overwrite an existing working file accidentally.

The supplied base Compose file already forwards SMTP environment variables. Add the following bind mount to the existing `services.workspace.volumes` list in your private deployment copy (not the top-level `volumes` mapping):

```yaml
      - type: bind
        source: ./secrets/smtp-password
        target: /run/secrets/patchplan-smtp-password
        read_only: true
        bind:
          create_host_path: false
```

If using a consolidated Compose file, ensure it forwards the SMTP variables listed above, especially `PATCHPLAN_SMTP_PASSWORD_FILE`. The supplied `compose.secrets.yaml` mounts the Home login password, not the SMTP password. Preserve all existing overlays, TLS settings, image digest and security restrictions.

```bash
docker compose config --quiet
docker compose up -d --no-build --force-recreate workspace
docker compose exec workspace test -r /run/secrets/patchplan-smtp-password
```

Use the same Compose selection/project and normal management procedure (including any systemd firewall prerequisites) as the original deployment. The final command checks readability without exposing the secret.

## Provider example: Gmail

For a Google account that permits app passwords, enable two-step verification and create an [app password](https://myaccount.google.com/apppasswords). Use the Gmail address as username and an authorized sender address, and put the app password without display spaces in the protected password file. Do not use the normal account password. App passwords may be unavailable due to account or organization policy; consult the provider or use an authorized alternative relay.

| Setting | Example |
|---|---|
| Host | `smtp.gmail.com` |
| Port / mode | `587` / `starttls` (or `465` / `tls`) |
| User / sender | `your-account@gmail.com` |
| Password | Google app password |

## Test and enable automatic alerts

In Settings > Notifications, enter a test recipient and select Send test email. SMTP acceptance does not guarantee inbox delivery; check spam and relay logs as needed. This action does not save the recipient.

To enable automatic alerts, set `alerts` in the deployment-managed [server policy](SERVER-POLICY.md), mount it read-only and recreate the workspace. The Email alerts field remains read-only by design. Scheduled reports are a separate feature with their own recipients, chosen in the GUI; see [Recipients and data](SERVER-POLICY.md#recipients-and-data).

While SMTP or recipients are missing, Operations and Settings say that alerts are off, and the log has `PPH_ALERTS` at every start. Since 3.4.0 failed automatic backups are reported too, once for each series of failures and recipient. In rare cases an alert comes twice; see [Server policy](SERVER-POLICY.md#email-alerts-and-smtp).

If the test works but automatic alerts are absent, check the displayed policy recipients, whether a relevant alert condition exists and the last delivery/error status. Do not bypass the disabled input or relax container security.
