# Patchplan Home 3.3.0 – production release pipeline (K37)

**Not release-approved.** RC5 application, agent and Guard code is frozen. K37 adds digest pinning, production signing, a private candidate build, CI attestation verification, a scan of the exact candidate and gated promotion. Home still requires seccomp and all existing container security settings. Legacy is a separate future variant; the Synology lab derivative remains isolated-test-only.

Do not run a production workflow until its environment, keys, private registry and permissions have been configured. No keys, personal hostnames, tokens, private logs, configuration files or acceptance evidence belong in the public source repository.

## 1. Configure GitHub once

Open repository Settings → Environments and create:

- `production-signing`: require a trusted reviewer; restrict deployments to the protected main branch. Allow the private key only in this environment.
- `production-publish`: require a trusted reviewer; restrict deployments to main. It does not get the release private key or the acceptance private key.

Keep mandatory CI and pull-request protection on main. Do not approve workflow changes that would bypass either environment or the gate. If required-reviewer protection is unavailable on your plan, stop and use an adequately protected release environment rather than removing the review requirement.

Create distinct Ed25519 keys using the repository's `release-sign` tool. Build it on a trusted host with the required Go version, and store the private files outside your repository, with owner-only permissions. The production release key is for package signing; the acceptance key is for the human-reviewed acceptance documents and remains offline. Never reuse the lab key, a test key, or the acceptance key to sign production packages.

Required **repository/environment variables** (public base64 raw Ed25519 public keys as printed by `release-sign pubkey`; not PEM):

| Name | Value |
|---|---|
| PATCHPLAN_PRODUCTION_RELEASE_PUBKEY | Independently verified production public key |
| PATCHPLAN_ACCEPTANCE_PUBKEY | Independently verified acceptance public key |
| PATCHPLAN_LAB_RELEASE_PUBKEY | Public key of the existing RC1_LAB_RELEASE_KEY used through RC5; use the independently saved lab trust sheet |

Required **environment secrets**:

| Environment | Secret | Purpose |
|---|---|---|
| production-signing | PATCHPLAN_PRODUCTION_RELEASE_KEY | Entire production PKCS#8 private PEM; never sent to Docker or a subsequent step |
| production-publish | PATCHPLAN_PRIVATE_EVIDENCE_REPO | Owner/repository name of a separate private evidence repository |
| production-publish | PATCHPLAN_PRIVATE_EVIDENCE_TOKEN | Least-privilege token with read-only metadata and Actions artifact access to that private evidence repository |

The public source repository can remain public. An existing private repository can hold an Actions artifact without committing the native evidence to it. Never add native evidence to a public Actions artifact: users with access to a public repository may download workflow artifacts. The production workflow checks the evidence repository's actual private visibility before fetching anything. Do not store either signing private key in the evidence repository.

For the repository `<owner>/patchplan-home`, pre-create two GHCR container packages:

- `ghcr.io/<owner>/patchplan-home-candidate` (**private**, with only intended testers and the source repository's Actions granted access).
- `ghcr.io/<owner>/patchplan-home` (production destination; grant the source repository's Actions write access; no 3.3.0 or v3.3.0 image tag).

If packages do not yet exist, create them with an innocuous placeholder image under a non-release tag, using your own authorized registry credentials. No Patchplan package or secret is needed for setup. Check visibility and Actions access in package settings. The pipeline refuses to treat a missing package, inaccessible package or failed API check as authorization. The production destination may initially stay private; only make it public after the full gate and controlled release succeed. Never change the candidate package to public.

## 2. Run ordinary CI on the K37 commit

The ordinary `ci` workflow remains mandatory and contains no production secrets or publication. It now tests K37's fail-closed orchestration. The four external base-image digests come from the successfully resolved RC5 Lab build log, not guesses. All are pinned in Dockerfile; new CI must verify that the pins are pullable and the image still builds. This is a new commit, so old RC5 acceptance or CI cannot automatically stand for it.

Wait for a green `ci` run on main. Copy its Actions **run ID** from the run URL (not a job ID). The production workflows independently download the CI result and verify its GitHub attestation, signer workflow, source commit, main ref, all mandatory jobs and the exact migration baseline.

## 3. Build the private production candidate

In Actions choose **K37 production candidate (private, not release-approved)**, run on main and enter the green CI run ID. Review the environment deployment. The job:

1. Checks the pinned Dockerfile, clean checkout, distinct public keys, successful CI and private staging registry.
2. Builds the actual Go agents and Guard using the pinned/tested Dockerfile target. A short isolated step signs the complete 3.2.3 agent package set; the production key never enters Docker. The same bytes must be used for native acceptance and the final release.
3. Builds the final amd64 image with BuildKit max provenance and stages it under a unique commit/run/attempt tag in the private candidate package. Loads by exact platform digest, runs the normal strict runtime smoke, then scans that exact digest with the pinned Trivy distribution and a fresh vulnerability database cache.
4. Captures build metadata, exact OCI index/manifest, candidate IDs and Trivy report. The K-13 structural check must pass; CRITICAL findings are called out for review, never interpreted as an approval. A GitHub attestation binds the candidate index digest to this workflow and commit.
5. Exports **only** the non-secret candidate metadata/scan input artifact `k37-candidate-metadata-NOT-RELEASE-APPROVED`. Signed production packages are not uploaded to the public workflow artifact. The key and temporary files are removed.

K37.2 diagnostic follow-up: download `k37-candidate-digest-diagnostics-NOT-RELEASE-APPROVED` after the candidate step succeeds or fails (if the metadata-read checkpoint was reached). The separate JSON file records the Buildx output and config digest field states, selected OCI index and manifest digests, allowlisted descriptor fields and config digest comparison, before the original strict comparison takes place. It contains neither raw Buildx metadata/provenance nor raw OCI config, arbitrary annotations, logs, environment variables, package contents or credentials. The public artifact is diagnostic only and never acceptance evidence. An absent, invalid or mismatched Buildx config digest still fails the workflow. No failed candidate is attested or promoted by this change.

Record `candidate.json`: `commit`, `indexDigest` (workflow's publication input), `manifestDigest` (runtime/scan target), and `imageId` (config digest) are different identities. Do not use a mutable tag for approval.

If the job blocks on BuildKit provenance shape, registry privacy, scan identity or other validation, do not bypass the check. Review the real metadata versus the existing release gate and fix the source with a new CI/evidence cycle. No native production build or registry operation was executed in the K37 implementation environment.

## 4. Collect actual acceptance evidence

Follow [ACCEPTANCE-TEST-PLAN.md](../ACCEPTANCE-TEST-PLAN.md) and [RELEASE-ACCEPTANCE.md](RELEASE-ACCEPTANCE.md). These requirements are unchanged (12 platforms, 274 mandatory platform/test pairs). No RC5 lab, cross-compilation, mock or synthetic test can be substituted for an actual required test on the production candidate. Record the exact new commit and candidate digest, actual package bytes, OS/architecture, logs, result and review each document.

On an authorized test host, authenticate to GHCR using a read-only token supplied through standard input (not pasted into the command line), then pull the exact candidate manifest digest. Extract the public package files from that same image without executing it:

```bash
read -r -p 'Candidate manifest reference (from candidate.json): ' CANDIDATE_REF
docker pull --platform linux/amd64 "$CANDIDATE_REF"
cid=$(docker create "$CANDIDATE_REF")
docker cp "$cid":/app/home-packages ./release-packages
docker rm "$cid"
python3 -I scripts/release-gate.py release-packages --pubkey "$PRODUCTION_PUBKEY" --scope signing
```

This is only the signing check. The production and lab trust roots are deliberately different. Use disposable, initially clean native test hosts and explicitly verify the production key against the owner's public trust sheet. Do not treat replacing the lab key or reinstalling the same package version as an ordinary signed production upgrade; follow the existing independent local trust/recovery procedures. Do not deploy the candidate on production hosts.

Copy candidate metadata `build/`, `image/`, `scan/` into the private evidence directory. Record tests via the existing `acceptance-evidence.py record` command with the actual commit and image metadata/digest; native tests need their actual environment. For server image evidence the scan CreatedAt must be inside the test period. If older than seven days at promotion, scan that same manifest again, update the evidence/logs and re-sign (no rebuild or image substitution). Every CRITICAL finding must have a written, explicitly reviewed exception in signed evidence or be fixed before release; never suppress findings.

Assemble and sign each platform document with the offline acceptance key, as described in the existing acceptance guide. Run the full gate locally against the intended packages/evidence before uploading. Keep only the known gate file structure at the archive root: platform JSON and signatures; logs/<platform>/; build/, scan/, image/, attestations/. Candidate.json is an unsigned handoff file, not a platform document. Do not include it, private keys, package binaries, arbitrary configs or unrelated logs in the evidence artifact.

Have a trusted workflow in your separate private repository upload the directory's **contents** as an artifact named `patchplan-release-evidence`. Record the numeric artifact ID. This can be done without committing any production evidence to the public repo. Native logs must be reviewed/redacted before storage; the signed bytes must not be changed after signing. The publication workflow downloads a specific artifact and safely extracts only recognized evidence files. It never uploads native evidence or raw gate diagnostics to the public repo.

## 5. Promote only after the full release gate passes

In Actions choose **K37 production release (full gate required)** on the exact same main commit. Enter the green CI run ID, the full candidate **index** digest (sha256:...), and the private evidence artifact ID. Review the protected environment deployment.

The workflow verifies the CI and candidate GitHub attestations, private staging status, production-signed package set extracted from that candidate, and runs the existing **full** `scripts/release-gate.py` against the signed evidence with the independently pinned release and acceptance public keys. It binds the approved private registry manifest/config/index to the selected candidate, rejects stale scans and refuses existing production tags or releases. No production private key is available to this job.

Only after all checks pass, Skopeo copies the exact full index with all its manifests and preserves the digests. The production tag is read back and checked against the approved index. Only then is a GitHub draft release created with the complete verified package set, checksums, public trust sheet and APPROVED-IMAGE.txt; after successful asset upload, it is published. There is no automatic latest tag or lab/Legacy publication. If the image or draft exists following a partially failed publication, the no-overwrite check blocks retry: review that exact approved digest and reconcile the partial publication locally rather than overwriting or changing the approved artifact. Registry and GitHub publication are not an atomic transaction.

If gate validation fails, the workflow reports the blocker without dumping private native logs; run the full gate locally with the same evidence for individual failure details. Never lower acceptance requirements or fabricate evidence. K37 is release **infrastructure**, not a production approval.

See [VERIFICATION-K37.md](../VERIFICATION-K37.md).
