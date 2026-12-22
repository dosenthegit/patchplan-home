# Making a release

There is one CI (`ci`), one protected candidate workflow (`Production candidate`), one authoritative gate (`scripts/release-gate.py`) and one protected publication (`Production release`). A lab key, a local build or a tag is never a release. The owner decides; nothing here approves itself.

## 1. Configure GitHub once

| Where | Setting |
|---|---|
| Branch rule for `main` | Pull request, green CI, *Require review from Code Owners* (`.github/CODEOWNERS` lists the files that could weaken a release), no force push. Verification code must never be able to approve its own weakening: with one maintainer, review such a change on another day or with an independent reviewer. |
| Environment `production-signing` | Required reviewer, `main` only. Secret `PATCHPLAN_PRODUCTION_RELEASE_KEY` (PKCS#8 PEM). |
| Environment `production-publish` | Required reviewer, `main` only. Secrets `PATCHPLAN_PRIVATE_EVIDENCE_REPO` (owner/name of a private repository) and `PATCHPLAN_PRIVATE_EVIDENCE_TOKEN` (read access to its Actions artifacts only). No signing key. |
| Variables | `PATCHPLAN_PRODUCTION_RELEASE_PUBKEY`, `PATCHPLAN_ACCEPTANCE_PUBKEY`, `PATCHPLAN_LAB_RELEASE_PUBKEY`. They must equal `release/trust-roots.json`. |
| Packages | `<repository>` and `<repository>-candidate` exist in GHCR; the candidate package is private. |
| Code security | Secret scanning with push protection, Dependabot alerts. |

Compare the three fingerprints in `release/trust-roots.json` with your offline records before the first signing. The acceptance private key stays offline and is never a GitHub secret. If required reviewers are not available on your plan, stop and use an environment that has them; do not remove the review.

## 2. Freeze and run CI

Freeze the commit on `main`. `ci` must be green for exactly that commit: Go, Node, Python and PowerShell suites, dependency audit, chroot installation flows, real image builds in both package modes and a start as UID 1000. `release-readiness` attests the result.

## 3. Build the candidate

Run **Production candidate** with the CI run ID and approve the environment. The workflow verifies the CI attestation, signs the packages in a step without Docker, builds from a clean checkout, pushes to the private registry, binds registry bytes, manifest, config and local pull, starts the image, scans the exact digest, writes a CycloneDX bill of materials and exports:

- `candidate-metadata-NOT-RELEASE-APPROVED`: provenance, index, manifest, scan, SBOM
- `candidate-observations`: attested results for docker-build, ci-linux, ci-windows and, without CRITICAL findings, image-scan
- `candidate-digest-diagnostics-NOT-RELEASE-APPROVED`: also when the build is refused; fixed fields, digests and counts only

Refused? Read `checkpoint`, `candidateGate` and `scanDecision` in the diagnostics. Never relax a check to get a green run.

### The CVE rule

`scan_decision` in `scripts/release-gate.py` is the only rule. Candidate, gate and publication call it with the same policy.

- No CRITICAL finding may be unresolved. Prefer a newer base image. HIGH and lower are counted, shown and reviewed.
- Missing or malformed results, an operating system out of support, an uncovered scanner binary, and findings that were fixed before are refused; a waiver cannot override that.
- A waiver covers one finding. It is written by the owner, in the signed evidence, never by a tool:

```json
{"id": "CVE-2026-0000", "package": "example", "installedVersion": "1.2.3-r0", "location": "app/node_modules/example",
 "imageDigest": "sha256:…", "scanReportSha256": "…", "reason": "Why it cannot be exploited here (at least 20 characters)",
 "approver": "Name", "approvedAt": "2027-01-10T12:00:00Z", "expiresAt": "2027-02-09T12:00:00Z"}
```

Copy the first four values from `scanDecision.unresolved` and the next two from `scanDecision`. Another package, version, location, image or scan needs its own decision. The maximum is 30 days and the time is checked again when publishing.

## 4. Collect acceptance evidence

1. Import the observations: `python3 -I scripts/candidate-observations.py import <observations> <candidate.json> <evidence> --repo <owner/repo> --scan-report <report>`.
2. Extract the signed packages from the candidate image and run the lab: [lab/README.md](../lab/README.md).
3. Record what a person must judge: [ACCEPTANCE-TEST-PLAN.md](../ACCEPTANCE-TEST-PLAN.md).
4. Assemble one document per platform (`scripts/acceptance-evidence.py assemble`), review the logs, sign offline with the acceptance key.
5. Run the full gate locally: [RELEASE-ACCEPTANCE.md](RELEASE-ACCEPTANCE.md).

Every tool in this step needs the signed package set and the candidate metadata (`--packages`, `--candidate`). An observation carries their digests, so it cannot be used for another set, also not one with the same version number.

For a later release, [RISK-BASED-RELEASE.md](RISK-BASED-RELEASE.md) tells which platforms can reuse evidence.

If the scan is older than seven days at publication, scan the same digest again, renew possible waivers, and record and sign the server-image document again. Do not rebuild.

## 5. Publish

Upload the evidence directory as artifact `patchplan-release-evidence` in the private repository. Run **Production release** with the CI run ID, the candidate index digest and the artifact ID, and approve the environment. The workflow repeats the full gate and the CVE rule, checks the registry bytes and attestation, refuses an existing version, copies the approved digest without rebuilding and publishes the signed packages.

The job log ends with one entry (product version, package version, index digest) for `release/published-packages.json`. Commit it at once: the gate and the workflow then refuse the same package version with other contents, also under another product version. The workflow compares with the published GitHub releases as well, so a forgotten entry is noticed.

Then publish `RELEASE-TRUST.txt` through a channel that the Home server does not control, and deploy by digest. If publication stops half-way, keep everything and investigate: never overwrite a version.
