# Upgrade, rollback and recovery

Hosts are maintained locally. Nothing here needs the server unless it says so. Commands: README, *Agent maintenance*.

## Upgrade the server

1. Read the changelog. Take a snapshot in the GUI and copy the data volume, `.env` and secret files to a safe place.
2. Read `APPROVED-IMAGE.txt` from the official new release and verify its identity. In the deployment Compose copy use its approved manifest digest (`image: <repo>@sha256:…`), with no `build:` entry. Review any documented configuration changes while keeping the same project name, volume, environment and selected overlays. Run `docker compose pull workspace && docker compose up -d --no-build workspace` (with the same Compose file selection as the existing project). Never use `docker compose down -v`, a mutable tag alone or a locally built image for a production upgrade.
3. If the release has a newer database schema, the server first writes `/data/backups/before-schema-<n>-<time>.sqlite`, checks that copy and then migrates in one transaction. An interruption leaves the old schema; start the server again.
4. Check that you can sign in, that hosts report, and `docker compose logs workspace` for `PPH_` messages.

**Go back:** restore the earlier approved image reference and compatible deployment configuration, pull it and start with `docker compose up -d --no-build workspace`. Keep the same data volume. If the schema did not change, that is all. If it did, the older server says `PPH_DATABASE_NEWER` and changes nothing: stop it, move `patchplan-home.sqlite*` aside, copy the newest `before-schema` file (the log names it; an older one can be the unfinished copy of an interrupted start) to `patchplan-home.sqlite` (owner 1000:1000), start again. Everything recorded after the upgrade is then missing, and tokens revoked after the copy must be revoked again.

| Message | Meaning and action |
|---|---|
| `PPH_DATABASE_UNSUPPORTED` | The database was not created by 3.3.0 or later. Nothing was changed, also no `-wal` or `-shm` file beside it. Keep the volume and use a new one. |
| `PPH_DATABASE_NEWER` | A newer server has used this database. Use that release, or the copy from before its migration. |
| `PPH_DATABASE_UNREADABLE` | Damaged file. Nothing was changed. Restore a snapshot. |
| `PPH_DATABASE_NOT_CHECKED` | After an unclean stop the check needs room for a temporary copy in the data folder. Nothing was changed. Make room or correct the permissions, then start again. |

Restore a snapshot: README, *Restore a backup*.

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
| `OUTCOME_UNKNOWN` | An operation may have run but left no verifiable result | Check the packages (`dpkg --audit`, `dnf check`, `zypper verify`, `apk fix --simulate`, Windows Update history). Repair if needed, then release. |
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
