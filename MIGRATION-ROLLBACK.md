# Patchplan Home 3.3.0 – migration and rollback

Applies only to Patchplan Home Edition. **3.3.0 is a development candidate – NOT RELEASE-APPROVED.** Patchplan Home 3.2.3 remains the official baseline. These instructions describe the intended use of the release. Nothing here has been performed against production systems.

## 1. Sequence

1. **Release builder:** create the key once, build and sign agent packages and publish the release trust sheet through an independent channel (section 2).
2. **Server:** back up and upgrade to 3.3.0 with the signed packages (section 3).
3. **Each host:** migrate locally to agent 3.2.0 (section 4). Between steps 2 and 3, older agents report inventory but receive no maintenance jobs (H-09).

Back up before each step. Never use `docker compose down -v`.

## 2. Release keys, signing, verification and rotation

The private key must never be in the repository, server image or agent package. `build.py` rejects keys inside the source tree.

### 2.1 Generate the keys (once, on a separate protected machine)

Two keys with distinct roles are required:

- **Release key:** signs packages and index.
- **Acceptance key:** signs reviewed test evidence (`docs/RELEASE-ACCEPTANCE.md`).

The gate rejects identical keys.

```bash
(cd tools/release-sign && go build -trimpath -o ~/release-sign .)
install -d -m 700 ~/keys
~/release-sign keygen ~/keys/patchplan-home-release.pem       # PKCS#8 PEM, mode 0600
~/release-sign keygen ~/keys/patchplan-home-acceptance.pem
read -r RELEASE_KEY_ID RELEASE_PUBKEY < <(~/release-sign pubkey ~/keys/patchplan-home-release.pem)
read -r ACCEPTANCE_KEY_ID ACCEPTANCE_PUBKEY < <(~/release-sign pubkey ~/keys/patchplan-home-acceptance.pem)
echo "release key $RELEASE_KEY_ID, acceptance key $ACCEPTANCE_KEY_ID"
```

The key ID is the first 16 hexadecimal characters of the SHA-256 of the public key. Store private keys offline and back them up encrypted. If the release key is lost, new releases can only become trusted through `trust add-local` on each host (section 2.5).

### 2.2 Build and sign

Build from a clean checkout of the commit to be released:

```bash
test -z "$(git status --porcelain --untracked-files=no)" && RELEASE_COMMIT=$(git rev-parse HEAD)
docker build --target go-agent -t pph-go .                    # Go 1.27.5, also runs Go tests
id=$(docker create pph-go); docker cp "$id":/out ./bin-home; docker rm "$id"
PATCHPLAN_RELEASE_KEY=~/keys/patchplan-home-release.pem PATCHPLAN_RELEASE_PUBKEY="$RELEASE_PUBKEY" \
  PATCHPLAN_RELEASE_SIGN_TOOL=~/release-sign python3 packaging/build.py . bin-home release-packages
```

The build performs the following:

- Every package ZIP receives `release.json` with product, edition, platform, architecture, version and each file's name, size and SHA-256. The manifest is canonical JSON with sorted keys, no spaces and integers only. Each package also receives `release.sig` with the Ed25519 signature.
- Each package contains exactly the files in `packaging/release-contents.json`.
- `RELEASE-INDEX.json` and `RELEASE-INDEX.sig` cover all packages and launchers.
- `RELEASE-STATUS` becomes `SIGNED`.
- `RELEASE-TRUST.txt` contains the key ID, public key and SHA-256 for each launcher and package.
- The build checks that the private key matches `PATCHPLAN_RELEASE_PUBKEY` and refuses to proceed otherwise.

### 2.3 Signing check (not release acceptance)

```bash
python3 -I scripts/release-gate.py release-packages --pubkey "$RELEASE_PUBKEY" --scope signing
~/release-sign verify "$RELEASE_PUBKEY" release-packages/RELEASE-INDEX.json release-packages/RELEASE-INDEX.sig
```

The signing check demonstrates that the release set is complete, signed and consistent (K-06). It does not show that the release has been tested and is never sufficient for release approval.

### 2.4 Full release acceptance

Four things are required:

- Base images in the repository's committed `Dockerfile` must be pinned by digest (section 3 of `docs/RELEASE-ACCEPTANCE.md`). `--dockerfile` must point to that exact file, identical to the version in `RELEASE_COMMIT`.
- PASS evidence for every mandatory test case on every mandatory platform, produced according to `ACCEPTANCE-TEST-PLAN.md` and signed with the acceptance key after review (schema `patchplan-home-acceptance-evidence-v2`).
- The server image must be built with `PATCHPLAN_PACKAGES=prebuilt` and the release public key as the only build arguments, without additional build contexts; build metadata, OCI manifest/index and the Trivy report for that exact image must be included in the evidence (section 4.4 of `docs/RELEASE-ACCEPTANCE.md`).
- Run the gate from a clean checkout of `RELEASE_COMMIT`.

```bash
python3 -I scripts/release-gate.py release-packages --pubkey "$RELEASE_PUBKEY" --dockerfile Dockerfile \
  --evidence evidence --evidence-pubkey "$ACCEPTANCE_PUBKEY" --git-commit "$RELEASE_COMMIT"
```

All arguments are mandatory. On PASS, the gate prints the approved image reference with manifest digest and image ID. Deploy that exact digest (`image: <repo>@sha256:…` in Compose), not a tag. 3.3.0 is currently rejected intentionally: base images are not pinned, native evidence is missing and packages have not been signed with the owner's key (see TEST-MATRIX).

Evidence recorded in older schema v1 (before K-13) is not accepted and must be recorded again. Product data, configuration, database and agents are unaffected by the schema change; it applies only to release-process evidence.

### 2.5 Publish the release trust sheet

Publish `RELEASE-TRUST.txt` and the acceptance key ID through a channel not controlled by the Home server, for example a separate website, signed email or internal wiki with independent access control. The administrator compares the launcher SHA-256 in the GUI command with this sheet before running it. This is the sole trust decision, as the launcher carries the key and verifier.

### 2.6 Rotation and compromise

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

## 3. Upgrade the server from 3.2.3

1. **Back up** the volume and configuration and verify the backup (K-09). Use the existing 3.2.3 image so that no external image is needed:

   ```bash
   project=$(docker compose config --format json | python3 -c 'import json,sys;print(json.load(sys.stdin)["name"])')
   volume=${project}_home-data
   docker volume inspect -f '{{index .Labels "com.docker.compose.project"}} {{index .Labels "com.docker.compose.volume"}}' "$volume"   # should display: "<project>" home-data
   docker compose stop workspace
   docker run --rm --network none --user 0:0 --entrypoint sh -v "$volume":/data:ro -v "$PWD":/backup patchplan-home:3.2.3 \
     -c 'tar -C /data -czf /backup/home-data-3.2.3.tgz .'
   sha256sum home-data-3.2.3.tgz > home-data-3.2.3.tgz.sha256
   tar -tzf home-data-3.2.3.tgz | grep -qx './patchplan-home.sqlite' && echo 'backup contains the database'
   install -d -m 700 /secure/location/home-3.2.3 && cp -a .env home-data-3.2.3.tgz home-data-3.2.3.tgz.sha256 /secure/location/home-3.2.3/
   [ -d secrets ] && cp -a secrets /secure/location/home-3.2.3/
   ```

   If any command fails, stop and do not continue. No errors are suppressed.

2. **Replace the source files** with 3.3.0. Preserve `.env`, the project name and the volume.
3. **Choose backend transport.** This is new and mandatory.

   | Deployment | Setting |
   |---|---|
   | Proxy on the same host (default) | `PATCHPLAN_BACKEND_TRANSPORT=loopback-proxy`, `PATCHPLAN_LISTEN_IP=127.0.0.1` |
   | Synology or other proxy across LAN | `compose.home-https.yaml` with `PATCHPLAN_TLS_DIR`. The certificate must cover `PATCHPLAN_ORIGIN`, and the proxy verifies it. |
   | Dedicated isolated segment (explicit opt-in with risk) | `PATCHPLAN_BACKEND_TRANSPORT=isolated-http`, `PATCHPLAN_TRUSTED_PROXIES=<proxy>/32` |

   Also add a DOCKER-USER rule or equivalent (README, *Docker and firewalls*).
4. **Passwords in files** (recommended): `docker compose -f compose.yaml -f compose.secrets.yaml …` with `secrets/home-password` (0600). Existing environment variables continue to work, but the server warns on startup.
5. **Build with signed packages.** Copy `release-packages/` into the source tree and run:

   ```bash
   docker compose build --build-arg PATCHPLAN_PACKAGES=prebuilt --build-arg PATCHPLAN_RELEASE_PUBKEY="$RELEASE_PUBKEY" workspace
   docker compose up -d --no-build
   docker compose logs --tail 60 workspace     # "Patchplan backend transport: …", no PPH_SECURITY warnings
   ```

6. **Verify** that `/login` responds via the proxy and a forged header returns 403 (README, *Network boundary and transport*). Confirm Agent status displays *Update required · Inventory only* for 3.1.x hosts and the GUI does not show the unsigned-build warning.

The database gains two columns (`schedule_result.late_report`, `schedule_runner.local_hold`). Nothing is removed or rewritten.

## 4. Migrate hosts from 3.2.3 (agent 3.1.x) to 3.2.0

The agent must be idle. Saved journals are preserved and processed by the new agent before new jobs.

### Linux

1. Copy the installation command from Agent status and compare the launcher SHA-256 with the trust sheet.
2. Run the command. The launcher downloads and verifies the package (signature, all files, edition, architecture, no downgrade) before any package code runs. It displays the key ID; type it to establish `/etc/patchplan-home-release-trust`.
3. Choose **1) Migrate** and type `UPGRADE`. The package's `setup.sh` verifies the package again and performs the transactional upgrade: backup, marker, file replacement, verification. It then installs `patchplan-home-maint`.
4. Check the result:

   ```bash
   sudo patchplan-home-maint status
   ```

   Agent status should display 3.2.0, Guard 3.2.0 and *Up to date*.

### Windows

1. Compare the launcher SHA-256 and run the command in elevated 64-bit PowerShell.
2. Choose **2) Upgrade** and type `UPGRADE`. Both channels (Windows Update and WinGet) share Guard and are upgraded together.
3. Verify with `& 'C:\Program Files\Patchplan Home Guard\Maint-Windows.ps1' -Operation Status`.

### If something is interrupted

- **Power failure or crash during upgrade:** the upgrade marker becomes a local hold (`UPGRADE_INCOMPLETE`). Run `sudo patchplan-home-maint repair` (Linux) or `-Operation RecoverUpgrade` followed by `-Operation Repair` (Windows). The recorded backup is restored, and only files whose SHA-256 matches the recorded value are used.
- **Verification failure:** the installation remains unchanged.
- **Hold after migration** (`OUTCOME_UNKNOWN`, `JOURNAL_QUARANTINED`): inspect package status locally and release the hold with `release-hold <CODE>` or `-Operation ReleaseHold`. The server cannot release it.

## 5. Subsequent upgrades (from 3.2.0)

```bash
sudo patchplan-home-maint upgrade --download        # or --zip <verified file>
```

```powershell
& 'C:\Program Files\Patchplan Home Guard\Maint-Windows.ps1' -Operation Upgrade -Download -Channel windows-update
```

Only a newer release signed with a locally trusted key is accepted. The server cannot trigger an upgrade.

## 6. Rollback

### 6.1 Host (agent)

```bash
sudo patchplan-home-maint rollback                                                      # Linux
```

```powershell
& 'C:\Program Files\Patchplan Home Guard\Maint-Windows.ps1' -Operation Rollback        # Windows, both channels
```

Both return one step to the release saved by the last successful upgrade (`/var/lib/patchplan-home-maint/previous` and `Guard\previous-release`, respectively). Failed upgrades are automatically reverted, and interrupted upgrades or rollbacks are recovered using `repair` or `-Operation RecoverUpgrade`.

- Rollback verifies the saved release against the local trust store before restoring it. Tampered backups are rejected.
- Policy, token, Guard identity, replay markers, journals and holds are preserved. No rollback re-enables jobs.
- Only one previous step exists, and the saved release is consumed.
- Each saved file must match the preceding approved release manifest, and Guard policy may differ only in the release pin. Rollback therefore never changes local permissions.
- Both channels must be idle. No installation is interrupted.
- Rollback to a pre-3.3.0 release (3.1.x without local maintenance tooling and signature) is rejected on both platforms. Uninstall and reinstall instead (section 8).
- Windows rollback is implemented but not executed (BLOCKED, no Windows).

### 6.2 Server (K-09)

Server rollback restores the pre-upgrade backup to a **new, separate volume**. The existing volume remains untouched until the restore has been verified. Nothing is deleted in a volume in use, so hidden files from the newer version cannot remain and the wrong volume cannot be cleared.

```bash
set -euo pipefail
project=$(docker compose config --format json | python3 -c 'import json,sys;print(json.load(sys.stdin)["name"])')
current=${project}_home-data
restore=${project}_home-data-restore-$(date -u +%Y%m%dT%H%M%SZ)
# 1. Verify the backup before changing anything.
sha256sum -c home-data-3.2.3.tgz.sha256
tar -tzf home-data-3.2.3.tgz | grep -qx './patchplan-home.sqlite'
# 2. Restore to a new empty volume (never the active one).
docker volume create --label patchplan.restore-of="$current" "$restore"
docker run --rm --network none --user 0:0 --entrypoint sh -v "$restore":/data -v "$PWD":/backup:ro patchplan-home:3.2.3 \
  -c 'test -z "$(ls -A /data)" && tar -C /data -xzf /backup/home-data-3.2.3.tgz && chown -R 1000:1000 /data'
# 3. Check the database in the new volume.
docker run --rm --network none --entrypoint node -v "$restore":/data:ro patchplan-home:3.2.3 \
  -e 'const {DatabaseSync}=require("node:sqlite");const r=new DatabaseSync("/data/patchplan-home.sqlite",{readOnly:true}).prepare("PRAGMA integrity_check").get();if(r.integrity_check!=="ok")process.exit(1);console.log("integrity ok")'
# 4. Stop 3.3.0 (never with -v). The old volume remains.
docker compose down
```

Then check out the 3.2.3 source and run it against the restored volume using a local, uncommitted override file, `compose.restore.yaml`:

```yaml
volumes:
  home-data:
    external: true
    name: <project>_home-data-restore-<timestamp>
```

```bash
docker compose -f compose.yaml -f compose.restore.yaml up -d --no-build
docker compose -f compose.yaml -f compose.restore.yaml logs --tail 60 workspace
```

Retain `<project>_home-data` (3.3.0 data) until 3.2.3 has been verified and a new backup taken. If rollback fails, return to 3.3.0 with its untouched volume and without the override file. Remove the old volume only after making an explicit decision: `docker volume rm <project>_home-data`.

Consider these consequences:

- **Data created after the backup disappears from the server.** This includes results, reports, new schedules and enrollments.
- **Agent tokens.** The server receives tokens present at backup time. Hosts enrolled afterwards are unknown and need re-enrollment. Tokens revoked after backup become valid again in the 3.2.3 database. Revoke them again in the GUI immediately after startup, or revoke all and re-enroll hosts.
- **Local holds.** Host holds persist and cannot be released from either server version. Release locally using `release-hold` / `ReleaseHold`.
- **Already migrated agents (3.2.0).** They retain their trust store and local tools. They are unsupported against a 3.2.3 server (`docs/COMPATIBILITY.md`). The 3.2.3 server packages are unsigned, so the 3.3.0 tools refuse to install them.
- **Recommendation:** fix forward rather than rolling back the server once hosts have migrated.

### 6.3 Restore a snapshot (3.3.0)

See README, *Restore a backup*.

- `--tokens=revoke` replaces all agent tokens; re-enroll each host with a new one-time code. Local Guard, policy, journals and replay protection remain intact.
- `--tokens=keep` retains only tokens still present in the current database for the same host and channel. Revoked tokens never become valid again. Without a readable current database, `keep` is refused.
- Plans and report delivery are paused in the restored database. Queued jobs are cancelled and active jobs become `unknown`, so no host is released by restoration. A 404 on a result after restore is archived locally with diagnostics (N-08).

## 7. Re-enrollment

1. Add or retain the host in Host inventory and create a new one-time code for the correct channel.
2. Run the installation command.
   - On Linux choose RECOVER to retain previous local permissions, otherwise CLEAN.
   - On Windows, RECOVER or CLEAN appears after verified download if Guard remains.
3. Never delete Guard, replay markers, the trust store or journals to force installation.

## 8. Uninstall (offline)

```bash
sudo patchplan-home-maint uninstall            # --full moves Guard into protected history after the last channel
```

```powershell
& 'C:\Program Files\Patchplan Home Guard\Maint-Windows.ps1' -Operation Uninstall -Channel winget [-Full]
```

Uninstall refuses to proceed during a potentially active mutation and never kills the package manager. Inactive job evidence is saved in `retained-<timestamp>-*.json` on Linux and `Guard\retained-*` on Windows. Guard and the trust store are preserved. Then revoke the token or confirm removal in the GUI.

## 9. Post-migration checklist

- [ ] `RELEASE-STATUS` is `SIGNED` and the GUI does not show an unsigned-build warning.
- [ ] The trust sheet is published outside the server and the launcher SHA-256 matches it.
- [ ] The server logs the selected backend transport. Forged headers return 403 and direct LAN backend access is blocked.
- [ ] Each host displays agent 3.2.0, Guard 3.2.0 and *Up to date*. No host remains on *Inventory only*.
- [ ] `patchplan-home-maint status` or `Maint-Windows -Operation Status` shows no hold, or a hold that has been investigated.
- [ ] A new snapshot has been taken following migration.
