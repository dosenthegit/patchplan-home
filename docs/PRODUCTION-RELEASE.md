# Patchplan Home 3.3.0 – production release pipeline (K37)

K38: see [risk-based release acceptance](RISK-BASED-RELEASE.md) for the conditional reuse of original signed native documents and automated candidate observations. The complete catalogue remains mandatory for the first baseline.

See [K37.10 scanner rebuild and candidate checks](../VERIFICATION-K37.10.md) for the current review procedure.

See [K37.7 security hardening and verification](../VERIFICATION-K37.7.md) for the runtime changes, scanner review and remaining checks.


**Not release-approved.** RC5 application, agent and Guard code is frozen. K37 adds digest pinning, production signing, a private candidate build, CI attestation verification, a scan of the exact candidate and gated promotion. K37.3 corrects OCI-index config identity verification without relaxing acceptance. K37.4 separates signing inputs from pristine source, pins trust roots and Actions, and retires lab publication workflows. K37.5 adds automatic safe frontend-parameter diagnostics. K37.6 constrains the reviewed named-context pair, verifies the real builder before signing, and extends the critical CVE review without granting an exception. Home still requires seccomp and all existing container security settings. Legacy is a separate future variant; the Synology lab derivative remains isolated-test-only.

Do not run a production workflow until its environment, keys, private registry and permissions have been configured. No keys, personal hostnames, tokens, private logs, configuration files or acceptance evidence belong in the public source repository.

## 1. Configure GitHub once

Open repository Settings → Environments and create:

- `production-signing`: require a trusted reviewer; restrict deployments to the protected main branch. Allow the private key only in this environment.
- `production-publish`: require a trusted reviewer; restrict deployments to main. It does not get the release private key or the acceptance private key.

Keep mandatory CI and pull-request protection on main. Require an independent reviewer and prevent self-review if supported. The maintainer previously chose CI signing; a compromise of repository administration or approved workflow execution remains a risk. Source pins provide defense in depth, not protection against an administrator who can change and approve both source and settings. The alternative is offline signing on a trusted release host with only verified signed public packages supplied to the build. Do not remove environmental review to make a run pass. Do not approve workflow changes that would bypass either environment or the gate. If required-reviewer protection is unavailable on your plan, stop and use an adequately protected release environment rather than removing the review requirement.

For a new installation of the release infrastructure, create distinct Ed25519 keys using the repository's `release-sign` tool. For the existing repository do not regenerate or rotate these keys merely to apply K37.4; verify the existing public roots against offline trust sheets. Build it on a trusted host with the required Go version, and store the private files outside your repository, with owner-only permissions. The production release key is for package signing; the acceptance key is for the human-reviewed acceptance documents and remains offline. Never reuse the lab key, a test key, or the acceptance key to sign production packages.

Required **repository/environment variables** (public base64 raw Ed25519 public keys as printed by `release-sign pubkey`; not PEM):

| Name | Value |
|---|---|
| PATCHPLAN_PRODUCTION_RELEASE_PUBKEY | Independently verified production public key |
| PATCHPLAN_ACCEPTANCE_PUBKEY | Independently verified acceptance public key |
| PATCHPLAN_LAB_RELEASE_PUBKEY | Historical lab public key only; compare with the saved lab trust sheet. No active lab signing workflow remains. |

Required **environment secrets**:

| Environment | Secret | Purpose |
|---|---|---|
| production-signing | PATCHPLAN_PRODUCTION_RELEASE_KEY | Entire production PKCS#8 private PEM; never sent to Docker or a subsequent step |
| production-publish | PATCHPLAN_PRIVATE_EVIDENCE_REPO | Owner/repository name of a separate private evidence repository |
| production-publish | PATCHPLAN_PRIVATE_EVIDENCE_TOKEN | Least-privilege token with read-only metadata and Actions artifact access to that private evidence repository |

The public variables must exactly match the three roots, key IDs and raw-public-key SHA-256 fingerprints in `release/trust-roots.json`. These values were taken from the public-key variables visible in the K37.3 candidate log. The owner must independently compare the three fingerprints against offline trusted records before committing/approving; never upload the private key to perform this check. Publish the verified production fingerprint via an independent trusted channel. A trust-root change requires a separately reviewed source commit and normal local trust/rotation procedures.

K37.4 replaces all nine historical RC lab workflows with no-build/no-sign/no-upload retirement stubs, so an archive overlay cannot retain the old active workflow. The Synology lab sources remain for historical isolated test reproducibility; no lab or Legacy binaries are distributed. Remove the obsolete repository secret `RC1_LAB_RELEASE_KEY` from GitHub after checking that no other authorized workflow uses it. Keep the offline lab key protected if needed to identify or retire test installations; retain the public lab variable. Review and remove obsolete lab image artifacts, registry tags/versions and logs containing private data; do not remove the production candidate package or migration baseline. Review other branches/tags and remote history, enable secret scanning and push protection where available, and rotate any exposed credentials. These are owner-side GitHub settings/actions, not automatic changes from this ZIP.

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

1. Checks the pinned Dockerfile, pristine checkout, distinct committed public trust roots, successful CI and private staging registry.
2. Builds the actual Go agents and Guard using the pinned/tested Dockerfile target. A short isolated step signs the complete 3.2.3 agent package set; the production key never enters Docker. The same bytes must be used for native acceptance and the final release. The signed package directory is generated only beneath the runner temporary directory, outside Git. Before and after the build, the source must have no changed, untracked or ignored entries.
3. Builds the final amd64 image with BuildKit max provenance, explicit Git dirty detection and only the local named `release-input` package context (bound to the signed release index SHA-256 in provenance and verified inside the image) and stages it under a unique commit/run/attempt tag in the private candidate package. Loads by exact platform digest, independently hashes the raw registry config and checks the actual local image reference, runs the normal strict runtime smoke, then scans that exact digest with the pinned Trivy distribution and a fresh vulnerability database cache.
4. Captures build metadata, exact OCI index/manifest, a fixed-schema config verification receipt, candidate IDs and the Trivy report (all findings retained; only `Metadata.ImageConfig` is removed). The K-13 structural check must pass; CRITICAL findings are called out for review, never interpreted as an approval. A GitHub attestation binds the candidate index digest to this workflow and commit.
5. Exports **only** the non-secret candidate metadata/scan input artifact `k37-candidate-metadata-NOT-RELEASE-APPROVED`. Signed production packages are not uploaded to the public workflow artifact. The key and temporary files are removed.

K37.3 corrects the actual K37.2 failure: Buildx emitted an OCI index and a valid config descriptor in the selected linux/amd64 manifest, but did not emit `containerimage.config.digest` in the build metadata. An absent field is distinct from an invalid or conflicting value. The original metadata is never rewritten. The narrow missing-field path requires a hashed OCI index, matching Buildx output descriptor (digest, media type and byte size), exactly one selected linux/amd64 manifest, a valid config descriptor, linked BuildKit attestation descriptor(s) for that manifest and BuildKit provenance. Present null, empty, malformed or mismatched values remain blockers. The shared gate still validates all provenance fields and pinned bases; the descriptor link alone is not proof of an attestation signature.

The candidate is not accepted on that basis alone. From the immutable platform-manifest reference, Skopeo retrieves `--config --raw` using the runner-local Docker login. Raw config size and SHA-256 must match the verified manifest; OS and architecture must match linux/amd64. The pulled Docker reference and platform must match. Docker's local `.Id` may name the config or the exact manifest depending on its image store; the config digest is always the independently hashed `imageId`, never the index or manifest digest. A fixed `image/config-verification.json` receipt binds the checked config, manifest, index, platform, local ID, size and commit. The raw config is not persisted or printed. The full gate binds the receipt's SHA-256 into the independently signed server-image evidence. The publication runner repeats the raw registry config and pulled-image checks before copying.

Download `k37-candidate-digest-diagnostics-NOT-RELEASE-APPROVED` after the candidate succeeds or fails (if the metadata-read checkpoint was reached). The allowlisted JSON records the Buildx output and config field states, selected OCI index and manifest, config binding mode, `configVerified`, and the progress checkpoints `metadata-read`, `index-verified`, `manifest-verified`, `config-verified`, `gate-inspection`, `scan-verified`. `configDigestMatches: false` is expected when the metadata field is missing; only the later verified config and scan checkpoints can establish those checks. `releaseApproved` always remains false. No raw image config, arbitrary annotations, logs, environment variables, package contents or credentials are exported in this diagnostic file. K37.4 additionally records pristine-source status counts, the exact/dirty/other/missing provenance-revision state and allowed context presence. After scanning, it records a bounded critical-CVE projection and selected Debian MiniZip/zlib package inventory from the exact digest-pinned, read-only, network-disabled container. No raw Git status paths, credentials, config or full package inventory are exported in the failure diagnostic. The successful candidate metadata artifact contains only seven explicitly named files. Trivy's raw report may contain image environment/history; it stays runner-local, and the exported scan removes only `Metadata.ImageConfig`, preserving every result and identity field. No failed candidate is attested or promoted.

K37.5 runs the new provenance check inside the existing candidate job as soon as the Buildx metadata is read and again immediately before the gate evaluates it. No operator PAT, `jq`, manual GHCR login, new secret, permission or workflow input is required. The JSON path `provenance.frontendParameters` contains:

- `argumentsPresent`: whether the normalized SLSA argument object exists.
- `unexpectedCount`: the exact number of rejected frontend parameter names, or null if arguments are absent/malformed.
- `unexpectedPublicNames`: at most 32 fixed public option labels found among those rejected.
- `withheldCount`: the number of rejected names omitted because they are outside the diagnostic vocabulary or output bound.

The public diagnostic vocabulary is deliberately separate from the acceptance allowlist. It is not safe to dump arbitrary keys: a key can itself contain a private hostname, path, credential or personal identifier. No parameter values are printed or exported in the failure projection. A withheld name still causes gate failure. If any names are withheld, do not request the entire provenance file in a public log; expand the fixed diagnostic vocabulary from reviewed upstream source, or conduct an independently authorized private examination. The runner also records `candidateGate.blocked`, `blockerCount` and `criticalReviewRequired` after the gate checks. `blocked: false` is not production approval. The normal candidate and publication gates still reject unknown parameters, and the complete acceptance requirements apply independently.

Record `candidate.json`: `commit`, `indexDigest` (workflow's publication input), `manifestDigest` (runtime/scan target), and `imageId` (config digest) are different identities. Do not use a mutable tag for approval.

If the job blocks on BuildKit provenance shape, registry privacy, scan identity or other validation, do not bypass the check. The K37.3 log showed a -dirty revision even though the Git preflight passed. The exact Buildx cause has not been independently reproduced; K37.4 eliminates generated files from the production source context and fails closed if Buildx still reports a dirty revision or an unexpected named-context representation. Review the real metadata versus the existing release gate and fix the source with a new CI/evidence cycle. No native production build or registry operation was executed in the K37 implementation environment.

K37.6 adds `namedInputOptions` to the frontend diagnostic: fixed option names and match states only. The reviewed pair is the exact capability `moby.buildkit.frontend.contexts+forward` and the literal key `sharedkey:localdir:release-input` with a value of `release-input:` plus 16 lowercase hex digits. Both must accompany the exact local context if either appears. The second name was inferred from upstream metadata, not observed in the K37.5 artifact. The new synthetic BuildKit probe in ordinary CI and in the protected job before signing establishes whether the actual runner matches those constraints; unexpected metadata remains a blocker. Production signing stages packages in a runner-local directory named `release-input`, never the Git checkout. See [VERIFICATION-K37.6.md](../VERIFICATION-K37.6.md).

### CVE decision rule (one rule in all three places)

`scan_decision` in `scripts/release-gate.py` is the only code that decides about scan findings. The candidate workflow, the full release gate and the publication preflight call the same function with the same policy (`serverImage` in `release/acceptance-requirements.json`):

- The report must cover the exact image, the Alpine packages, the Node packages and the bundled scanner binary. An empty or partial scan, a distribution without security support, a scanner module below the reviewed version or the return of a previously fixed finding is an error and cannot be waived.
- Each CRITICAL finding (CVE + package + installed version) needs an exception that is signed as part of the server-image evidence, names those three values, a reason and an approver, and is valid for at most 30 days.
- No CVE, package or base image has a rule of its own. The former Debian zlib/MiniZip (CVE-2023-45853) review is removed together with the Debian base image.

The candidate is evaluated without exceptions, because none can be signed before the exact image exists. If CRITICAL findings remain, the candidate is kept with `reviewRequired: true`, no `image-scan` PASS is generated, and `scanDecision.unresolved` in the diagnostics lists exactly the fields an exception must name. Prefer a new base image digest over an exception. At publication the rule is evaluated again at that moment, so an exception that has expired since signing stops the publication.

### Server base image

The server image is based on `node:26.15.1-alpine3.25`, pinned by digest. The image build refuses Node.js 26 below 26.15.1 (CVE-2026-143945). `trivy-review.yml` compares the pinned digest with the current upstream `node:26-alpine`. Update both `FROM` lines (and `integrations/Dockerfile`) in one commit; `scripts/risk-release.py` treats a digest-only change of the same image family as a server-only change.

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

Copy candidate metadata `build/`, `image/`, `scan/` into the private evidence directory, including `image/config-verification.json`. The assembly tool automatically includes this fixed receipt path if present; alternatively pass `--image-config-verification image/config-verification.json` explicitly. Do not edit the receipt, metadata, OCI bytes or scan findings. If rescanning, remove only `Metadata.ImageConfig` using `python3 -I scripts/production-pipeline.py export-scan <raw-report> <new-report>` (output must not already exist); retain all findings and identity fields. Record tests via the existing `acceptance-evidence.py record` command with the actual commit and image metadata/digest; native tests need their actual environment. For server image evidence the scan CreatedAt must be inside the test period. If older than seven days at promotion, scan that same manifest again, update the evidence/logs and re-sign (no rebuild or image substitution). Every CRITICAL finding must have a written, explicitly reviewed exception in signed evidence or be fixed before release; never suppress findings.

Assemble and sign each platform document with the offline acceptance key, as described in the existing acceptance guide. Run the full gate locally against the intended packages/evidence before uploading. Keep only the known gate file structure at the archive root: platform JSON and signatures; logs/<platform>/; build/, scan/, image/, attestations/. Candidate.json is an unsigned handoff file, not a platform document. Do not include it, private keys, package binaries, arbitrary configs or unrelated logs in the evidence artifact.

Have a trusted workflow in your separate private repository upload the directory's **contents** as an artifact named `patchplan-release-evidence`. Record the numeric artifact ID. This can be done without committing any production evidence to the public repo. Native logs must be reviewed/redacted before storage; the signed bytes must not be changed after signing. The publication workflow downloads a specific artifact and safely extracts only recognized evidence files. It never uploads native evidence or raw gate diagnostics to the public repo.

## 5. Promote only after the full release gate passes

In Actions choose **K37 production release (full gate required)** on the exact same main commit. Enter the green CI run ID, the full candidate **index** digest (sha256:...), and the private evidence artifact ID. Review the protected environment deployment.

The workflow verifies the CI and candidate GitHub attestations, private staging status, production-signed package set extracted from that candidate, and runs the existing **full** `scripts/release-gate.py` against the signed evidence with the independently pinned release and acceptance public keys. It binds the approved private registry manifest/config/index to the selected candidate, requires the signed config receipt and independently hashes the raw registry config again and checks the local pulled image, rejects stale scans and refuses existing production tags or releases. No production private key is available to this job.

Only after all checks pass, Skopeo copies the exact full index with all its manifests and preserves the digests. The production tag is read back and checked against the approved index. Only then is a GitHub draft release created with the complete verified package set, checksums, public trust sheet and APPROVED-IMAGE.txt; after successful asset upload, it is published. There is no automatic latest tag or lab/Legacy publication. If the image or draft exists following a partially failed publication, the no-overwrite check blocks retry: review that exact approved digest and reconcile the partial publication locally rather than overwriting or changing the approved artifact. Registry and GitHub publication are not an atomic transaction.

If gate validation fails, the workflow reports the blocker without dumping private native logs; run the full gate locally with the same evidence for individual failure details. Never lower acceptance requirements or fabricate evidence. K37 is release **infrastructure**, not a production approval.

See [VERIFICATION-K37.md](../VERIFICATION-K37.md), [VERIFICATION-K37.2-DIAGNOSTICS.md](../VERIFICATION-K37.2-DIAGNOSTICS.md) and [VERIFICATION-K37.3.md](../VERIFICATION-K37.3.md).
