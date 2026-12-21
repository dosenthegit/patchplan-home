# K38 | Risk-based Home release acceptance

**NOT RELEASE-APPROVED.** K37.10 remains the frozen security reference. K38
changes development and release acceptance tooling. It does not change the
server, GUI, agents, Guard, production trust roots or agent permissions.

## Release decisions

The mandatory test catalogue is unchanged. The first K38 production baseline
needs complete genuine signed platform evidence. A subsequent release may
combine fresh platform documents with original directly signed platform
documents from earlier commits. Previous RC observations without the
required evidence and signatures are regression context only.

| Changes | Required new acceptance |
|---|---|
| Documentation only | Fresh server-image evidence; native evidence eligible for verification |
| Server version alone, CSS, central scanner, reviewed Node/Trivy base references | Fresh server-image evidence; native evidence eligible for verification |
| Specifically scoped Linux timer or Windows inventory changes | Fresh server and affected platform family; other family eligible for verification |
| Other code, agent permission/Guard/signing, policy/test infrastructure, dependencies, unexpected paths, missing or divergent history | Full acceptance |

The list is deliberately narrow. The planner uses actual Git commit objects,
ancestry, raw diff and mode changes. It never trusts a caller-supplied list of
changed files. Package.json and lockfile version-only changes are inspected
semantically. Dockerfile edits are only scoped if all bytes apart from the
specific allowed FROM references match. All external images still need
their pinned digests and complete current build provenance.

Every reuse decision also requires the full gate to verify the original
document's signature with the pinned independent acceptance key, platform,
source, original release binding, dates, exact required test IDs, PASS
results and corresponding original log hashes. Start and finish must be within
the preceding 365 days. Requirements, risk-policy and trust roots must be
identical at the two commits. The old commit must be an ancestor of the new one.
The actual newly signed required package and launcher names and hashes must
match the prior evidence byte for byte. Agent/package version changes often
invalidate reuse, even if the change planner suggests eligibility. No relabeling,
rewriting, derived signature or chain of reused reports is required or permitted.
Keep the original document, detached signature and all referenced logs unchanged.
A missing old source, key rotation, failed log check or artifact mismatch means
run that platform again. Keep both old and newly signed evidence privately.

The server-image document is always current and signed. Fresh CI attestation,
candidate attestation, package verification, image provenance, scan freshness,
critical exception and protected publication requirements all remain mandatory.
No CVE waiver crosses automatically to another candidate.

## Run the advisory planner

After a verified earlier baseline exists, select **K38 risk-based acceptance
plan** in Actions on main and enter its full commit ID. It publishes only a fixed
schema plan with no paths, credentials or private logs. Locally:

```bash
git fetch origin main
python3 -I scripts/risk-release.py --base "$BASELINE_COMMIT" \
  --commit "$(git rev-parse HEAD)"
```

The plan's reusable counts are conditional. It has not yet verified prior
evidence or current packages. The release gate independently makes the actual
decision. A non-ancestor or absent baseline yields full acceptance. The
protected publication workflow fetches full history. Keep older commits in
main's ancestry if you want to reuse their evidence.

## Automatically collect actual candidate observations

The production workflow already verifies CI, production signatures, provenance,
smoke checks and scan identity. K38 emits `k38-candidate-observations` with
attested hashes for actual docker-build, ci-linux and ci-windows observations.
If no CRITICAL finding remains, it also records image-scan. If a critical
decision is still needed, image-scan remains pending until reviewed and
recorded using the existing evidence tool. Nothing here signs acceptance.

Download and unpack the artifact separately from candidate metadata. From the
frozen source checkout, with a current authenticated GitHub CLI:

```bash
python3 -I scripts/candidate-observations.py import \
  /private/candidate-observations /private/candidate-metadata/candidate.json \
  /private/evidence --repo dosenthegit/patchplan-home \
  --scan-report /private/candidate-metadata/scan/server-image.trivy.json
```

The importer verifies the publisher workflow's attestation and source commit,
candidate index and manifest, and each log digest. It refuses to overwrite an
existing observation. Keep the original artifact, CI and candidate verification
receipts privately for independent review. Assemble the existing server-image
document with the candidate metadata, scan and real remaining observations.
A refreshed scan needs a new reviewed image-scan observation inside the test
period. Existing signed evidence must never be edited in place.

## Native test automation

Use a separate, access-controlled lab controller and disposable VM snapshots.
Never attach a self-hosted runner to the public product repository.
K38 provides reusable orchestration for the exact native case IDs:

```bash
python3 -I scripts/native-acceptance.py template ubuntu-24.04 > /private/ubuntu.json
```

In that private configuration, replace a null value with argv for an actual
test program that asserts the case in the specified VM. Use private scripts
with no secrets in argv, redacted output, bounded timeouts, reset and recovery
logic. The controller can survive a guest reboot, disk exhaustion or power
cycle. Only do destructive tests against approved disposable guests. The
test process must return a nonzero exit on any unexpected result. A test that
is not implemented remains pending.

```bash
python3 -I scripts/native-acceptance.py run --platform ubuntu-24.04 \
  --config /private/ubuntu.json --dir /private/evidence \
  --packages /private/packages --candidate /private/candidate.json \
  --pubkey /private/production-public-key.txt --commit "$CANDIDATE_COMMIT" \
  --disposable-lab isolated-native-vm
```

Run it from a private workflow using a dedicated controller with access only to
the lab. The controller verifies the production package set before executing
and binds logs to the candidate commit. The assertion scripts and VM provisioning
must be implemented/configured for the actual lab. K38 does not supply or claim
to have executed all 274 native cases. Existing synthetic regression tests
cannot substitute for required native observations. Do not upload raw native
logs publicly. All required evidence must be reviewed before offline signing.

## Promotion

Use the existing assembly tool for fresh platform documents. Copy eligible
previous platform documents, signatures and referenced logs without changes.
Use the local full release gate with the actual new packages and both trusted
public keys. Store the complete evidence artifact in the private repository.
Production Publish performs the same independent gate checks. Do not approve
a plan alone or change the full gate to force publication through.
