# Patchplan Home 3.3.0 RC2 — Synology lab continuation

**Historical isolated-test source only (K37.4):** GitHub lab workflows are retired. The instructions below document previous tests and must not be used to publish or distribute a lab image. No production Legacy edition is approved.


**K27 candidate; NOT RELEASE-APPROVED.** RC1 (K26) failed to start on the lab
NAS because the signed distribution files were root-owned mode 0400. RC2
normalizes only the public package directory in the Docker build. The previous
3.2.3 stable baseline remains unchanged.

## 1. GitHub

Apply the complete K27 source tree to the existing repository's main branch.
Keep the existing clone's `.git` directory and local deployment files; do not
replace them with the archive's Git metadata. Include hidden source files,
especially `.github/workflows/rc2-lab.yml`, `.github/workflows/ci.yml` and
`.dockerignore`. Review the diff, commit and push. The repository variable
`PATCHPLAN_HOME_323_ZIP_URL` must remain configured for migration CI.

Wait for all jobs of **ci** to pass at the pushed commit. In addition to the
existing suites, Linux now builds and starts both the unsigned development
image and a signed test image using a fresh disposable CI key. Both final image
starts must pass. The latter uses restrictive input modes (umask 077).

Then go to GitHub Actions → **RC2 lab image (not release-approved)** → Run
workflow → main. The workflow refuses to build unless CI succeeded for the
exact main commit selected by the dispatch. It uses the existing
`RC1_LAB_RELEASE_KEY` repository secret: do not create a new key, submit a
production key, or share the PEM. The older RC1 workflow, if still present,
must not be used for RC2.

The lab workflow builds actual agent and Guard binaries, checks the signed
distribution set, runs the normal final image as UID 1000 with a fresh data
volume, and requires a healthy server before exporting it. Download
`patchplan-rc2-lab-amd64` only from a successful run. Record its source commit
and run URL. The trust sheet's public key must match the independently retained
lab public key (not the disposable CI key).

## 2. NAS: load RC2 without overwriting RC1

Copy the extracted artifact files to
`/volume1/docker/patchplan-rc1/rc2-artifact/` on the NAS. Verify all five files
against the artifact's checksum list, then load the image:

```sh
cd /volume1/docker/patchplan-rc1/rc2-artifact
sha256sum -c SHA256SUMS
sudo docker load -i patchplan-rc2.tar.gz
test "$(sudo docker image inspect patchplan-home:3.3.0-rc2 --format '{{.Id}}')" = "$(cat IMAGE-ID.txt)"
cat SOURCE-COMMIT.txt
```

Stop if a checksum or image ID differs, or the source commit is not the one
that passed CI. RC1 and RC2 are distinct tags; do not retag RC1.

## 3. Reuse the current Synology lab deployment

Keep the existing `.env`, `compose.secrets.yaml`, secret password file,
reverse proxy, project name, and named volume. Do not copy the repository's
development compose file over the NAS configuration. Do not regenerate the
password or delete a volume. In particular, keep the already applied DSM
compatibility adjustment: no `cpus:` setting if the NAS kernel does not
support CFS quotas. The observed PID-limit warning is a host limitation;
record it in the acceptance evidence.

Change only the image reference in the current NAS compose file:

```sh
cd /volume1/docker/patchplan-rc1
sudo docker compose -f compose.yaml -f compose.secrets.yaml stop
cp -p compose.yaml compose.rc1-backup.yaml
sed -i 's|image: patchplan-home:3.3.0-rc1|image: patchplan-home:3.3.0-rc2|' compose.yaml
grep 'image:' compose.yaml
sudo docker compose -f compose.yaml -f compose.secrets.yaml config --quiet
sudo docker compose -f compose.yaml -f compose.secrets.yaml up -d --no-build --pull never
sudo docker compose -f compose.yaml -f compose.secrets.yaml ps
sudo docker compose -f compose.yaml -f compose.secrets.yaml logs --tail 80 workspace
```

If `compose.rc1-backup.yaml` already exists, preserve it and take a new backup
with a different name. The existing secret must still be readable by UID 1000
and not writable by the application. Do not disable image integrity checking,
read-only mode, capability dropping, no-new-privileges or the non-root user.

After startup, verify the real container health probe:

```sh
sudo docker compose -f compose.yaml -f compose.secrets.yaml exec -T workspace node healthcheck.mjs
```

Expected: zero exit status, container eventually `healthy`, no EACCES errors.
Confirm HTTPS login through the configured HTTPS origin (`PATCHPLAN_ORIGIN`) with the
existing password. Verify from a separate LAN host that direct NAS port 8087
access is blocked, including requests carrying forged proxy headers. Stop
testing until isolated if it is reachable. Keep the existing HTTPS origin and
local proxy configuration; do not allow HTTP or disable TLS verification.

## 4. Acceptance

Record the RC1 startup failure and the new RC2 source commit, image ID and
successful/failed checks in the existing acceptance tracker. Old lab evidence
does not approve a new commit. Only after these checks pass proceed to fresh
Linux and Windows agent enrollment and the remaining acceptance plan. The
agent and Guard versions are still 3.2.0; the server version is still 3.3.0.
The RC2 tag identifies the candidate. A lab-signed image is not a production
release and cannot satisfy the full release gate.
