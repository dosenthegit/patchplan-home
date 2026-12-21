# Patchplan Home 3.3.0 RC5 — Synology Lab (NOT RELEASE APPROVED)

**Historical isolated-test source only (K37.4):** GitHub lab workflows are retired. The instructions below document previous tests and must not be used to publish or distribute a lab image. No production Legacy edition is approved.


**For isolated functional acceptance tests only. Never expose this variant to
the internet, use it for production endpoints, or present its test results as
full server-security acceptance.**

RC5 introduces K36 full-removal fix and interactive-console clarification. The strict kernel boundary,
login source and original final-image smoke remain identical to frozen RC2.
The lab overlay remains separate from the standard Dockerfile and checks the
frozen security-critical source hashes before applying its explicit exception.

## Exception and safeguards

The DS1019+ test environment reported a kernel without seccomp, with
NoNewPrivs and Seccomp absent from /proc/self/status. The derivative accepts
missing NoNewPrivs reporting only (an explicitly disabled or malformed value
still fails), and missing or zero Seccomp. It still requires UID 1000, all
capability sets zero, read-only root and executable trees, correct trust and
state mounts, and no container runtime sockets. It is not a substitute for
those kernel protections. No other checks are bypassed. The lab container
requires the explicit acknowledgement `PATCHPLAN_SYNOLOGY_LAB_ACK=isolated-test-only`.
The standard image ignores this setting and remains strict.

The overlay re-seals only modified server code/HTML and a lab marker, then
checks the seal at UID/GID 1000. All signed public packages are byte-identical
to the freshly built strict RC5 image in the same workflow. Every browser
page including login has a non-dismissible warning. Startup logs disclose
the measured fields or their absence. The image has a distinct tag and
labels, a separate local-only Dockerfile rejected by the existing release
gate, and a distinct artifact with no release evidence. No registry push is
performed; do not make a release using the lab image. A party with control of
the image builder could of course forge labels or modify code: these are
deployment safeguards, not remotely enforced attestation.

## 1. GitHub (existing clean clone)

Apply the complete RC5 source ZIP to the existing clean checkout; retain its
Git history and local deployment files. Review and commit tracked changes via
the normal protected-branch process. Do not copy a new Git history, force-push,
or modify frozen tags.

After the mandatory CI job passes for the new main commit, open Actions →
**RC5 Synology Lab (NOT RELEASE APPROVED)** → Run workflow → main. It checks
the RC5 package version and that the strict kernel boundary, login and smoke
match the frozen commit, tests the overlay,
proves the lab Dockerfile is rejected by the release gate, builds and smoke
tests the strict signed base using the existing **lab-only** secret
`RC1_LAB_RELEASE_KEY`, then derives and tests the lab image. The final image
smoke is performed in a no-network disposable container with seccomp explicitly
disabled. The isolated test demonstrates strict rejection and lab acceptance
on the runner; it is not proof of kernel compatibility on the NAS itself.

Download artifact **patchplan-rc5-synology-lab-amd64-NOT-RELEASE-APPROVED**
only from the successful workflow. Check its source commit against the
successful CI and workflow, and its RELEASE-TRUST.txt key against the previously
retained lab public key. Do not upload the private signing key.

## 2. NAS: verify the new image

First restrict the existing HTTPS reverse proxy to your isolated test network.
Remove external forwarding / public exposure and verify from a separate client
that outsiders cannot connect. Do not use production devices, real credentials
other than test-only credentials, or production mail/notification settings.
Keep HTTPS enabled and retain all existing Compose hardening. The
acknowledgement does not itself enforce the firewall or network isolation.

Use a separate artifact staging directory, e.g.
`/volume1/docker/patchplan-rc1/synology-lab-artifact/`, for all extracted files.
On the NAS:

```sh
cd /volume1/docker/patchplan-rc1/synology-lab-artifact
sha256sum -c SHA256SUMS
cat SOURCE-COMMIT.txt
cat NOT-RELEASE-APPROVED.txt
sudo docker load -i patchplan-rc5-synology-lab.tar.gz
test "$(sudo docker image inspect patchplan-home:3.3.0-rc5-synology-lab --format '{{.Id}}')" = "$(cat IMAGE-ID.txt)"
sudo docker image inspect patchplan-home:3.3.0-rc5-synology-lab --format '{{index .Config.Labels "org.patchplan.release-approved"}}'
```

All checksums must be OK, the image ID must match (stop on a mismatch), and
the last command must print false.

## 3. Start with an independent test database

Keep the existing NAS Compose files and password bind mount, but use an
independent Compose project and named database volume. Before proceeding,
make sure the existing compose uses a project-scoped named `home-data` volume,
not an external volume, explicit fixed volume name or bind mount at /data.
Inspect privately; do not share expanded Compose configuration or secrets.
Do not start if /data would be shared with another deployment. Use a fresh
lab-only password, preferably through a read-only secret file readable by
UID 1000, and test-only enrollment credentials. Do not reuse production
credentials. The existing Compose must retain user 1000:1000, read_only,
cap_drop ALL, no-new-privileges, and the DSM resource-limit adjustments.

```sh
cd /volume1/docker/patchplan-rc1
sudo docker compose -f compose.yaml -f compose.secrets.yaml stop
sudo docker compose -p patchplan-synology-lab \
  -f compose.yaml -f compose.secrets.yaml \
  -f synology-lab-artifact/compose.synology-lab.yaml config --images

sudo docker compose -p patchplan-synology-lab \
  -f compose.yaml -f compose.secrets.yaml \
  -f synology-lab-artifact/compose.synology-lab.yaml up -d --no-build --pull never

sudo docker compose -p patchplan-synology-lab \
  -f compose.yaml -f compose.secrets.yaml \
  -f synology-lab-artifact/compose.synology-lab.yaml ps

sudo docker compose -p patchplan-synology-lab \
  -f compose.yaml -f compose.secrets.yaml \
  -f synology-lab-artifact/compose.synology-lab.yaml logs --tail 60 workspace
```

Expected image: patchplan-home:3.3.0-rc5-synology-lab. Expected log:
SYNOLOGY LAB - NOT RELEASE APPROVED and actual kernel status. Verify the
container healthcheck and browser banner. Confirm the new /data volume
is named for the dedicated Compose project before enrollment. An unsupported
PID limit is a recorded host limitation, not a passed acceptance check.
A startup rejection for other security checks must be investigated, not
bypassed. Never set privileged, change the UID, disable the read-only root,
or mount the Docker socket.

## 4. Test and roll back

Record this variant separately in the test tracker. Functional tests of
agent enrollment, inventory, patching, reboot, job recovery, reporting and
local Guard may run on dedicated test devices. Full server security and
release acceptance still require the unmodified RC5 on a compliant host;
3.2.3 remains the stable baseline. Stop the lab project at the end of the
test, before restoring any previously running deployment:

```sh
sudo docker compose -p patchplan-synology-lab \
  -f compose.yaml -f compose.secrets.yaml \
  -f synology-lab-artifact/compose.synology-lab.yaml stop
```

Keep the independent lab volume for evidence until you explicitly decide to
remove it. Do not use down -v. Keep the existing RC5 image and original
Compose files intact. Re-enable public access only for a separately approved,
fully compliant deployment.
