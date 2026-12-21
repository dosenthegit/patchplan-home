# Patchplan Home – release acceptance and evidence (K-01, K-03, K-06, K-12, K-13)

K38: see [risk-based release acceptance](RISK-BASED-RELEASE.md) for the conditional reuse of original signed native documents and automated candidate observations. The complete catalogue remains mandatory for the first baseline.

Applies only to Patchplan Home Edition. This document describes what `scripts/release-gate.py` requires before approving a release and how evidence is produced and verified. **3.3.0 is still NOT RELEASE-APPROVED.** K37 pins the Dockerfile and adds a protected GitHub production workflow. Actual production signing, digest-bound build/scan and signed native evidence remain outstanding. See [PRODUCTION-RELEASE.md](PRODUCTION-RELEASE.md). The full gate below remains mandatory and unchanged.

## 1. Two gate levels

| Level | Command | What it demonstrates |
|---|---|---|
| Signing check | `release-gate.py <packages> --pubkey <release-key> --scope signing` | Complete, signed release set (section 2). Runs in the image build for prebuilt packages. **Not release acceptance.** |
| Full release acceptance | `release-gate.py <packages> --pubkey <release-key> --dockerfile Dockerfile --evidence <directory> --evidence-pubkey <acceptance-key> --git-commit <40 hex>` | All signing checks plus digest pinning (section 3), signed native and build evidence for every mandatory platform (section 4), and a clean checkout of the exact commit covered by evidence. |

Every full-scope argument is mandatory. Missing items cause rejection; the gate cannot approve without evidence.

## 2. Complete release set (K-06)

`packaging/release-contents.json` (schema `patchplan-home-release-contents-v1`) is the sole definition of a complete Home release:

- Three agent packages: `patchplan-home-<version>-linux-amd64.zip`, `-linux-arm64.zip` and `-windows-amd64.zip`.
- Two launchers: `-linux-install.py` and `-windows-install.ps1`.
- Metadata: `RELEASE-INDEX.json`, `RELEASE-INDEX.sig`, `RELEASE-STATUS`, `RELEASE-TRUST.txt`, `SHA256SUMS` and `INSTALL-SHA256SUMS`.
- Exact per-platform file list inside each package, including Guard, agent runtime, local maintenance tools (`maint-linux.py`, `patchplan-home-maint` and `Maint-Windows.ps1`) and verifiers.

The definition is copied verbatim to Guard (`guard/release-contents.json`, embedded with go:embed), Python verifier and PowerShell verifier. `scripts/check-shared-sources.py` verifies identical copies. The server reads the file directly.

| Check | Where |
|---|---|
| Signed package missing mandatory file rejected | Python launcher, `setup.sh`, maint, Guard `release-verify` (Go), `ReleaseVerify.ps1`, Windows launcher |
| Release index has exact fields, valid version, strictly sorted unique entries (including case-insensitive comparison), reasonable sizes and hashes | Python, PowerShell (maint download), server (canonical JSON, no duplicate keys) |
| Index lists every mandatory package and launcher | Installed tools: minimum set to permit additions in future releases. Gate: exact set. |
| Packages contain exact defined file list, index version and package.json component versions and are built for the target in their names | Gate |
| No unexpected files or case-insensitive name collisions; `SHA256SUMS`, `INSTALL-SHA256SUMS` and `RELEASE-TRUST.txt` agree with index | Gate |

Installed verifiers require the minimum set instead of the exact set so that older tools can install later releases adding files. The gate enforces exact contents at release time.

## 3. Base-image digest pinning (K-03)

The gate interprets Dockerfiles as BuildKit does (K-12): arbitrary spaces and tabs, case-insensitive instructions, line continuations interspersed with comments and blank lines, JSON-form COPY/ADD, parser directives, global and local ARG, FROM --platform=…, named and numbered stages and scratch. Syntax it cannot interpret safely is rejected: unknown flags, heredocs, escape characters other than backslash, unreadable JSON form, unreadable --mount and annotations, unknown instructions and unfinished continuations. Every external image must be pinned by full digest (`name[:tag]@sha256:<64 lowercase hex characters>`). This applies to:

- `FROM`;
- `COPY --from` and `ADD --from`;
- `RUN --mount=…from=`;
- parser directive `# syntax=`.

The gate rejects:

- References to stages not previously defined, including numbered stages.
- `RUN --network` other than default/none and `RUN --security` other than sandbox.
- Unresolvable variables.
- Build arguments in image references without an allowlist (`# release-gate: arg NAME=a|b`) or with an allowed value resulting in an unpinned image.
- `ADD` from a URL.
- `ONBUILD`.

`PATCHPLAN_PACKAGES` is the only allowed variable (values build and prebuilt). The build-args stage additionally refuses all other values.

To update a base image:

1. Retrieve the digest of the reviewed tag: `docker buildx imagetools inspect <image:tag>`.
2. Replace the reference with `image:tag@sha256:…` in a commit.
3. Build twice and check reproducibility (`scripts/reproducible-build.test.py`).
4. Include resolved digests in server-image evidence (`build.baseImages`). The gate requires exact agreement with Dockerfile and the digests actually resolved by BuildKit according to build provenance (section 4.4).

Never invent a digest. The 3.3.0 development environment lacks registry access, so base images remain unpinned (BLOCKED).

## 4. Evidence (K-01)

### 4.1 Requirements

`release/acceptance-requirements.json` (schema `patchplan-home-acceptance-requirements-v2`) lists mandatory platforms and cases:

- Debian 12 and 13, Ubuntu 24.04 (amd64 and arm64), Rocky Linux, Fedora, Alpine Linux and openSUSE Leap.
- Windows 11, Windows Server 2022 and 2025.
- `server-image`, covering Docker build, CVE scan, reproducible build, Linux and Windows CI, Synology proxy, direct backend denial, backup/restore during jobs and browser testing.

Linux and Windows platforms must be tested in `vm` or `physical`. Cross-compilation, mocks, chroot and containers are not native. Arm64 is required because a linux-arm64 package is distributed.

### 4.2 Document format

The evidence directory contains:

```
<platform>.json            canonical JSON (sorted keys, no spaces), schema patchplan-home-acceptance-evidence-v2
<platform>.json.sig        base64 Ed25519 signature over exact bytes, made with the acceptance key
logs/<platform>/<test>.log raw log for each test case
attestations/<file>        attestation bundle for CI evidence
build/<file>.json          server-image: buildx --metadata-file with BuildKit provenance
image/<file>.json          server-image: OCI manifest and, if pushed, OCI index (raw bytes)
image/config-verification.json  K37.3: config and local pull verification receipt (not raw config)
scan/<file>.json           server-image: Trivy report (JSON) for exact approved image
```

Old schema `patchplan-home-acceptance-evidence-v1` is explicitly rejected with a message requiring re-recording; never silently accepted.

Document fields:

| Field | Contents |
|---|---|
| `synthetic` | Must be false. Synthetic fixtures (`scripts/acceptance_fixture.py`) use true and are always rejected. |
| `release` | serverVersion, agentVersion, guardVersion, apiVersion, full gitCommit, releaseIndexSha256 (SHA-256 of RELEASE-INDEX.json), dockerfileSha256 (SHA-256 of Dockerfile in gitCommit). |
| `source` | kind (ci/manual), id, url, operator, attestation |
| `environment` | builder and tools (tools and versions) |
| `platform` | id, os, osVersion (must match requirement), arch, kind |
| `build`, `image`, `scan` | Only for server-image (otherwise null); see section 4.4 |
| `startedAt`, `finishedAt` | RFC 3339 UTC; not in the future |
| `artifacts` | name and sha256 of tested artifacts, matching index hashes and covering platform package and launcher |
| `tests` | Per case: id, result, log, logSha256, startedAt, finishedAt. Each mandatory case exactly once with PASS. FAIL, BLOCKED, SKIPPED and NOT_APPLICABLE rejected; unknown and duplicate IDs rejected. |

Each log must contain `COMMIT <40 hex>`, `TEST <id>` and `RESULT PASS`, matching logSha256. Server-image logs must additionally contain `IMAGE <manifest or index digest>` for the exact approved image. Logs from previous or different builds are therefore rejected.

### 4.3 Trust model

Self-declared PASS is never sufficient and a CI identifier is not proof by itself. The gate accepts only evidence signed by the **acceptance key**:

- Separate Ed25519 key from the release key. Identical keys are rejected.
- Owner stores it offline and pins it with `--evidence-pubkey`.
- Owner publishes the key ID with the release trust sheet.

Before signing evidence, the owner verifies:

1. **CI evidence** (source.kind = ci). CI uploads results and logs as artifacts with a GitHub artifact attestation (`actions/attest-build-provenance`). Owner verifies via `gh attestation verify <file> --repo <owner/repo>` and checks correct workflow, commit and artifact hash. Bundle goes in attestations/; the gate verifies its hash. The gate cannot verify Sigstore offline and relies on the owner's signature for that step.
2. **Manual native evidence** (source.kind = manual). Tester runs ACCEPTANCE-TEST-PLAN.md in VM or physical machine, provides document and logs. operator identifies tester. Owner reviews logs, hashes, commit and cases before signing.

Sign with release-sign and acceptance key:

```bash
~/release-sign sign ~/keys/patchplan-home-acceptance.pem < evidence/debian-12.json > evidence/debian-12.json.sig
```

Document must be canonical: sorted keys, no spaces, no trailing newline. Otherwise the tool refuses.

If the acceptance key is compromised, generate a new key, publish the new key ID and re-sign all evidence. Old signatures are rejected because only the key specified by --evidence-pubkey is trusted.

### 4.4 Binding commit → Dockerfile → build → image → scan (K-13)

The gate approves a server image only when the entire chain appears in one signed document and matches the commit.

| Link | Gate requirements |
|---|---|
| Commit → Dockerfile | --dockerfile must be the repository's own Dockerfile, no other path or symlink. Exact bytes of `git show <commit>:Dockerfile`. File absent from commit or uncommitted changes rejected. Pinning checked on committed bytes. |
| Dockerfile → evidence | Every document has release.dockerfileSha256. build.dockerfile must be Dockerfile; build.dockerfileSha256 must match commit hash; build.sourceTree must be commit's Git tree. Changed Dockerfile or source means new commit; previous evidence rejected. |
| Build configuration | build.buildArgs exactly PATCHPLAN_PACKAGES=prebuilt, PATCHPLAN_RELEASE_PUBKEY=&lt;--pubkey&gt; and PATCHPLAN_RELEASE_INDEX_SHA256 equal to the exact verified RELEASE-INDEX.json hash, no others. build.target null (final stage), build.platform linux/amd64, build.buildContexts exactly the release-input name mapped to that same signed index hash. Arbitrary external contexts are forbidden. |
| Build provenance | build.metadata points to buildx --metadata-file. Gate requires BuildKit provenance (SLSA v0.2 or v1), Dockerfile name Dockerfile, exact source revision (no -dirty), matching build args, exactly context:release-input=local:release-input and the corresponding local name, no other context:/input: parameters or local contexts, no unknown frontend parameters and resolved base-image digests exactly as pinned. |
| Build → image | image.manifestDigest (OCI manifest), image.indexDigest (OCI index or null) and image.imageId (OCI config digest, not necessarily Docker local .Id) are distinct. Hash of image.manifestFile must equal manifestDigest; manifest config.digest must equal imageId. If index exists, hash image.indexFile to indexDigest; index must identify exactly this manifest for linux/amd64. Metadata containerimage.digest must equal index digest (or manifest digest without index); a present containerimage.config.digest must exactly equal imageId. If absent, only a verified OCI index with matching output descriptor, linked BuildKit attestation descriptors and the signed config verification receipt is accepted (K37.3). Present invalid/mismatched values fail. |
| Tag | image.ref must be &lt;repo&gt;@sha256:&lt;digest&gt; with approved digest; tags never approved. Gate PASS output specifies approved manifest digest. |
| Config verification | Production candidates include image.configVerification, the SHA-256 file reference to image/config-verification.json. The receipt binds commit, immutable reference, index, manifest, actual raw registry config digest/size, platform and verified local identity. Production promotion independently repeats the registry config and local pull checks. No raw registry config is needed in evidence. |
| Image → scan | scan.target is the exact repository and @&lt;manifestDigest&gt;. Trivy report ArtifactName = scan.target, Metadata.ImageID = config digest, exact scan target in Metadata.RepoDigests. CreatedAt within evidence period. Every CRITICAL finding requires a written exception in scan.exceptions with exactly `id`, `package`, `installedVersion`, `reason` (at least 20 characters), `approver`, `approvedAt` and `expiresAt` (RFC 3339 UTC, at most 30 days apart). It covers that CVE in that package version only. Expired, general and unapproved exceptions, and exceptions for nonexistent findings, are rejected. Pass them to `assemble` with `--scan-exceptions <file>.json`. |
| Build → tests | Every server-image log contains IMAGE &lt;digest&gt; for approved image. |

Use mode=max because build arguments in provenance are mandatory. Never pass secrets as build arguments. Scan must contain valid nonempty Results with at least one OS package result; a valid vulnerability-free report is accepted.

Owner procedure: use the protected [production candidate workflow](PRODUCTION-RELEASE.md). Do not build or push a production candidate to a public tag manually. The workflow supplies the signed package directory from outside the clean checkout via `--build-context release-input=<runner-local signed package directory>` and records its signed index SHA-256 in the build. The Dockerfile verifies the signatures and index hash; the actual pulled candidate's index is checked again. The acceptance assembler derives the expected context binding and index build argument from the actual signed package set. The gate rejects additional inputs or a mismatched release index; the separate production workflow independently verifies the same candidate and signed evidence before promotion.

For production use the protected [K37.4 candidate workflow](PRODUCTION-RELEASE.md) and its unchanged evidence files, rather than a manual build. Include `image/config-verification.json` (auto-detected by `assemble`, or explicitly `--image-config-verification image/config-verification.json`). The missing metadata config digest path requires the receipt. Production promotion requires it even when the metadata config digest is present. With containerd image storage, Docker may report a manifest or index digest as its local ID; `imageId` is always the OCI config digest. K37.3 hashes config bytes retrieved with Skopeo and validates the actual pulled manifest reference; only the config or exact selected manifest is accepted as local `.Id`, never the index. The receipt is independently rechecked at promotion, not treated as an unsigned approval. A Trivy report exported by the production workflow excludes only `Metadata.ImageConfig` to avoid exposing environment/history; all results and other fields remain intact.

Limitation: K37.2 real diagnostics established the missing-field shape; K37.3 regression tests reconstruct it with synthetic bytes and exercise the full offline gate. K37.3 actual registry/config fetch and runtime smoke passed, but provenance and CRITICAL scan review blocked the candidate. K37.4 must be tested on a new CI and production candidate run. The gate fails closed for any unexpected structure; do not remove checks.

### 4.5 Synthetic fixtures

`scripts/acceptance_fixture.py` generates evidence solely for regression tests, including synthetic build metadata, OCI manifest/index and Trivy report for server-image. Positive CLI tests use a disposable repository with committed, pinned fixture Dockerfile. Documents are created in a temporary directory and signed with a disposable key. They carry synthetic: true, operator SYNTHETIC FIXTURE, and each log begins SYNTHETIC TEST FIXTURE - NOT A REAL TEST RUN. None of this is committed; the gate rejects synthetic: true.

## 5. Summary

Release acceptance requires all of the following simultaneously:

- Signed, complete release set.
- Pinned base images.
- Clean checkout of the exact commit covered by evidence, with its own committed Dockerfile.
- Server image bound to Dockerfile, build configuration, provenance, manifest, index, image ID and scan (section 4.4).
- Signed PASS evidence for every mandatory test case on every mandatory platform.

If any part is absent, the gate rejects it. There is no bypass flag.
