# Release acceptance and evidence

What `scripts/release-gate.py` requires before it approves a release, and how evidence is made and verified. The way through a release: [PRODUCTION-RELEASE.md](PRODUCTION-RELEASE.md).

## 1. Three scopes of one gate

| Scope | What it shows | Approves a release |
|---|---|---|
| `--scope signing` | Complete, signed release set (section 2). Runs in the image build for prebuilt packages. | No |
| `--scope release` (default) | Signing checks, digest pinning (section 3), a clean checkout of the exact commit, an unused version (section 4.5) and the automatic evidence of this release (section 4). | It is the necessary decision. Publication adds the live checks of section 4.3. |
| `--scope extended` | The signed evidence of the 272 cases on real machines (section 5). | No |

```bash
python3 -I scripts/release-gate.py <packages> --pubkey <release key> --dockerfile Dockerfile --evidence <directory> --git-commit <40 hex>
```

## 2. Complete release set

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

## 3. Base-image digest pinning

The gate reads the small part of the Dockerfile language that this repository uses and refuses everything else. It does not try to understand what it does not know.

- Allowed instructions: `FROM`, `RUN`, `COPY`, `ARG`, `ENV`, `WORKDIR`, `USER`, `EXPOSE`, `HEALTHCHECK`, `CMD`. Uppercase, one instruction per logical line, `\` as the only continuation.
- `FROM` is `scratch`, an earlier named stage, or `image:tag@sha256:<64 hex>`. The only variable is `packages-${PATCHPLAN_PACKAGES}`, whose two values are both checked.
- `COPY --from` names an earlier stage. No other option except `--chown`.
- Refused: `ADD`, `ONBUILD`, `SHELL`, options on `RUN`, parser directives, heredocs, other variables in references.

What BuildKit really resolved is checked separately against the build provenance (section 4.4).

To update a base image:

1. Retrieve the digest of the reviewed tag: `docker buildx imagetools inspect <image:tag>`.
2. Replace the reference with `image:tag@sha256:…` in a commit.
3. Build twice and check reproducibility (`scripts/reproducible-build.test.py`).
4. Include resolved digests in server-image evidence (`build.baseImages`). The gate requires exact agreement with Dockerfile and the digests actually resolved by BuildKit according to build provenance (section 4.4).

Never invent a digest.

The runtime stage, and `integrations/Dockerfile` in the same way, also installs exact versions of three BusyBox packages, because the pinned base image has uncorrected ones. Alpine keeps only the newest revision, so a later correction makes the build stop. Then either pin a base image that has the correction and remove the step, or commit the new version after reviewing it, and scan the image again.

The optional integration service has an image of its own (`integrations/Dockerfile`, `compose.integrations.yaml`). `scripts/integration-image.sh` builds, runs, scans and compares it in CI and refuses a finding of any severity. The scan, the bill of materials and the files are tied by digest to the image that was built; packages and files that changed without a documented reason are refused. The upgrade of BusyBox adds the locked system account `klogd` and so changes six files in `/etc`; the comparison accepts exactly this reviewed change, for this base image and these package revisions, and reads the accounts in the images themselves. Another base image or revision needs a new review of `REFERENCE` in `scripts/check-integration-scan.py`. The real server image of the same run is tested together with it, on networks without a way out. Its results are in the artifact `evidence-linux-<n>` of the run, separate from those of the server image.

## 4. The automatic evidence

### 4.1 What every release must pass

`release/ci-contract.json` is the list. Every run of the complete CI (`ci`, started by hand) executes all of it, on GitHub's own runners, and one missing, failed, skipped, unknown or duplicated result refuses the run.

An exit status of zero is not enough. For each test the contract says how its log proves that it ran to its end (`count`) and how many results it must have (`minimum`): the summary of the Node.js tests with every number consistent, each Go test begun and passed, a complete `unittest` result, the end markers of the Python and PowerShell suites, or every check and the last line of an agent case. A log with a skipped, blocked, failed, empty, shortened or contradictory result is refused, by the recorder and again when the results are assembled. Only five tools are judged by their exit status, each with its reason in the contract.

| Basis | Tests | Environment |
|---|---|---|
| B1 Regression | Go, Node.js (also as root), Python, PowerShell 5.1 and 7; workflows, scripts, static analysis, shared sources, credentials in files, dependency audit; both kinds of server image built | Linux, Windows |
| B2 Local security | Guard, policy, tokens, replay, hostile offers, signatures, ACL and file rights: Guard's own suite natively on both systems, and the cases `local-policy`, `revoked-token`, `tampered-package`, `compromised-server` | Linux, Windows, agent container |
| B3 Lifecycle | Linux, **17 cases on each architecture**: the real signed package with systemd, apt and the real server: install, patch exactly one package, five orders while another program uses apt, changes on the host during the preparation, interruption, crash, unknown outcome, repair, upgrade, rollback, removal with and without the server. Windows: the real signed package with the real server on the runner (`windows.signed-package`): the command from the server, signature, installed files, ACL, scheduled task, start and stop, local policy against hostile offers, repair, altered packages, upgrade, rollback, removal; besides that the component tests in PowerShell 5.1 and 7 | Debian 12 container on amd64 and arm64; Windows Server 2025 runner of GitHub |
| B4 Server | image started as UID 1000, read-only, without network; sign-in, all pages, one job, refresh and PDF in Chrome; TLS, proxy and direct access, SMTP, backup and restore; migration, power loss and refusal of the database | Docker, Linux |
| B5 Supply chain | complete signed set, altered and incomplete sets refused, pinned base images, two builds on one machine and one on another architecture with identical bytes, BuildKit provenance | amd64, arm64 |
| B6 Integration | G01–G09: build twice, runtime with TLS and queues, scan, bill of materials, comparison of files and accounts, together with the real server | Docker |
| B7 Candidate | the production-signed set and the exact private image: signature, start, registry bytes, configuration, provenance, bill of materials, scan with **no finding of any severity**, **five** of the agent cases (`candidateCases` in the contract) with those packages, on amd64 | release workflow |
| B8 Evidence and risk | risk plan, contract, attestations, policy revision, versions and ledger; the refusals of all of them | CI and release workflow |

What this does **not** test for every release is listed in [COMPATIBILITY.md](COMPATIBILITY.md). A container shares the kernel of its host: these cases are recorded as `container`, never as a machine.

### 4.2 Files

`release-evidence.json` (schema `patchplan-home-release-evidence-v1`) names every other file with its SHA-256. An additional, missing, altered or linked file is refused.

| File | From |
|---|---|
| `ci/ci-results.json` | CI: each test with job, result, number of checks, time and hash of its log; both scans; the hash of the integration image that was scanned; the hashes of the packages built twice |
| `candidate/agent-container.json` | the agent cases with the candidate |
| `build/`, `image/` | BuildKit metadata with provenance, OCI index and manifest, configuration receipt (section 4.4) |
| `scan/` | Trivy report, CycloneDX bill of materials, time of the vulnerability database, decision |

The manifest also has the versions, commit, source tree, every package hash, the risk plan, and the revision and digest of the release policy under which the packages were signed. The gate calculates plan and policy again and does not believe a stated value.

### 4.3 Why it can be trusted

A file that says PASS proves nothing. `scripts/production-pipeline.py` therefore asks GitHub, before signing and again right before publishing:

1. `gh attestation verify` for the CI results, the candidate and the evidence: this repository, exactly this workflow, this commit, `main`, a GitHub-hosted runner. The certificate of the verified attestation must also name exactly this run and attempt.
2. The CI run as GitHub reports it now: started by hand on `main`, finished, successful, every job successful on a hosted runner. The newest run of the commit decides; an unfinished, cancelled or failed one is never hidden by an older green one, neither at the start nor right before publishing. A run of a pull request, a fork or another branch neither helps nor blocks.
3. Artifacts by run, attempt, ID and digest, never "the newest".
4. The commit is still the head of `main`, and both environments still have a reviewer.
5. The release chain is the one that the owner approved outside the commit ([PRODUCTION-RELEASE.md](PRODUCTION-RELEASE.md)).
6. The bytes in the registry, the configuration and a new local pull; and a new scan of the same digest with a database loaded at that moment.
7. A new scan of the integration image, with the same scanner. CI keeps the archive that it scanned, its hash is in the attested results, and the release scans exactly those bytes. Nothing is built again.

When something is published, both scans are at most two hours old. The CI run may be at most seven days old: its scans are not the ones that decide, and its tests do not age by the day. An answer that does not come is a refusal.

The scanner of a release is built from the approved policy revision, not from the commit that is judged, and its stages and base images are part of the protected chain.

**The CVE rule** is `scan_decision` in `scripts/release-gate.py`. CI, candidate, gate and publication use the same script and the same rule: no finding of any severity, complete results, the reviewed scanner modules, a supported operating system, no finding that was corrected before. There is no exception in a release.

### 4.4 Binding commit → Dockerfile → build → image → scan

The gate approves a server image only when the entire chain appears in one document and matches the commit. The rules are the same for the automatic evidence and for a signed `server-image` document.

| Link | Gate requirements |
|---|---|
| Commit → Dockerfile | --dockerfile must be the repository's own Dockerfile, no other path or symlink. Exact bytes of `git show <commit>:Dockerfile`. File absent from commit or uncommitted changes rejected. Pinning checked on committed bytes. |
| Dockerfile → evidence | The document has release.dockerfileSha256. build.dockerfile must be Dockerfile; build.dockerfileSha256 must match commit hash; build.sourceTree must be commit's Git tree. Changed Dockerfile or source means new commit; previous evidence rejected. |
| Build configuration | build.buildArgs exactly PATCHPLAN_PACKAGES=prebuilt, PATCHPLAN_RELEASE_PUBKEY=&lt;--pubkey&gt; and PATCHPLAN_RELEASE_INDEX_SHA256 equal to the exact verified RELEASE-INDEX.json hash, no others. build.target null (final stage), build.platform linux/amd64, build.buildContexts exactly the release-input name mapped to that same signed index hash. Arbitrary external contexts are forbidden. |
| Build provenance | build.metadata points to buildx --metadata-file. Gate requires BuildKit provenance (SLSA v0.2 or v1), Dockerfile name Dockerfile, exact source revision (no -dirty), matching build args, exactly context:release-input=local:release-input and the corresponding local name, no other context:/input: parameters or local contexts, no unknown frontend parameters and resolved base-image digests exactly as pinned. |
| Build → image | image.manifestDigest (OCI manifest), image.indexDigest (OCI index or null) and image.imageId (OCI config digest, not necessarily Docker local .Id) are distinct. Hash of image.manifestFile must equal manifestDigest; manifest config.digest must equal imageId. If index exists, hash image.indexFile to indexDigest; index must identify exactly this manifest for linux/amd64. Metadata containerimage.digest must equal index digest (or manifest digest without index); a present containerimage.config.digest must exactly equal imageId. If absent, only a verified OCI index with matching output descriptor, linked BuildKit attestation descriptors and the signed config verification receipt is accepted (K37.3). Present invalid/mismatched values fail. |
| Tag | image.ref must be &lt;repo&gt;@sha256:&lt;digest&gt; with approved digest; tags never approved. Gate PASS output specifies approved manifest digest. |
| Config verification | Production candidates include image.configVerification, the SHA-256 file reference to image/config-verification.json. The receipt binds commit, immutable reference, index, manifest, actual raw registry config digest/size, platform and verified local identity. Production promotion independently repeats the registry config and local pull checks. No raw registry config is needed in evidence. |
| Image → scan | scan.target is the exact repository and @&lt;manifestDigest&gt;. Trivy report ArtifactName = scan.target, Metadata.ImageID = config digest, exact scan target in Metadata.RepoDigests. CreatedAt within evidence period. The CVE rule: section 4.3. |
| Build → tests | The agent cases name the approved image and the release index. In extended evidence every server-image log contains IMAGE &lt;digest&gt;. |

Use mode=max because build arguments in provenance are mandatory. Never pass secrets as build arguments. Scan must contain valid nonempty Results with at least one OS package result; a valid vulnerability-free report is accepted.

Only the release workflow builds a candidate. It supplies the signed package directory from outside the clean checkout via `--build-context release-input=<runner-local directory>` and records the SHA-256 of its signed index in the build. The Dockerfile verifies signatures and index hash; the index in the pulled candidate is checked again.

### 4.5 A published package version never changes

`release/published-packages.json` lists for every published product version its package version, its commit and the SHA-256 of the release index, which names every package with its digest. The gate reads it at the release commit and in its whole Git history. A package version that is listed with other contents is refused, whatever the product version is; so is an entry that was removed or changed. `production-pipeline.py package-history` reads three more traces, before signing results are used and again before publication: the reservations (branches `ledger/v*`, written before the first public byte), the version tags of the public image, and the GitHub releases. A version that is in one of them but not in the ledger stops the next release, so an interrupted publication cannot be forgotten ([PRODUCTION-RELEASE.md](PRODUCTION-RELEASE.md), *When something stops*).

### 4.6 Synthetic fixtures

`scripts/acceptance_fixture.py` generates evidence solely for regression tests, including synthetic build metadata, OCI manifest/index and Trivy report for server-image. Positive tests use a disposable repository with a pinned fixture Dockerfile and disposable keys. The documents carry `synthetic: true`, which the gate rejects. `scripts/release-flow.test.py` runs the real scripts of a whole release against a fake GitHub and registry. It proves the order and the refusals, not the services.

## 5. Extended validation

The 272 cases on twelve systems remain, with their lab ([lab/README.md](../lab/README.md)) and their signed evidence. They are a choice, for example before a large change of the agents or for a new version of an operating system. A release never waits for them, and their result never replaces a mandatory test: `--scope extended` ends with *NOT a release approval*. A finding from the lab is corrected like any other fault, and gets a test in the contract where one is possible.

### 5.1 Requirements

`release/acceptance-requirements.json` (schema `patchplan-home-acceptance-requirements-v2`) lists mandatory platforms and cases:

- Debian 12 and 13, Ubuntu 24.04 (amd64 and arm64), Rocky Linux, Fedora, Alpine Linux and openSUSE Leap.
- Windows 11, Windows Server 2022 and 2025.
- `server-image`: supply chain, server and GUI. The cases are listed in [ACCEPTANCE-MATRIX.md](../ACCEPTANCE-MATRIX.md).

Linux and Windows platforms must be tested in `vm` or `physical`. Cross-compilation, mocks, chroot and containers are not native. Arm64 is required because a linux-arm64 package is distributed.

### 5.2 Document format

The evidence directory contains:

```
<platform>.json            canonical JSON (sorted keys, no spaces), schema patchplan-home-acceptance-evidence-v3
<platform>.json.sig        base64 Ed25519 signature over exact bytes, made with the acceptance key
logs/<platform>/<test>.log raw log for each test case
attestations/<file>        attestation bundle for CI evidence
build/<file>.json          server-image: buildx --metadata-file with BuildKit provenance
image/<file>.json          server-image: OCI manifest and, if pushed, OCI index (raw bytes)
image/config-verification.json  config and local pull verification receipt (not raw config)
scan/<file>.json           server-image: Trivy report (JSON) for exact approved image
```

The older schemas v1 and v2 are rejected with a message that requires new tests; never silently accepted.

Document fields:

| Field | Contents |
|---|---|
| `synthetic` | Must be false. Synthetic fixtures (`scripts/acceptance_fixture.py`) use true and are always rejected. |
| `release` | serverVersion, agentVersion, guardVersion, apiVersion, full gitCommit, releaseIndexSha256 (SHA-256 of RELEASE-INDEX.json), dockerfileSha256 (SHA-256 of Dockerfile in gitCommit), candidateManifestDigest (manifest digest of the tested candidate image). |
| `source` | kind (ci/manual), id, url, operator, attestation |
| `environment` | builder and tools (tools and versions) |
| `platform` | id, os, osVersion (must match requirement), arch, kind |
| `build`, `image`, `scan` | Only for server-image (otherwise null); see section 4.4 |
| `startedAt`, `finishedAt` | RFC 3339 UTC; not in the future |
| `artifacts` | name and sha256 of tested artifacts, matching index hashes and covering platform package and launcher |
| `tests` | Per case: id, result, log, logSha256, startedAt, finishedAt. Each mandatory case exactly once with PASS. FAIL, BLOCKED, SKIPPED and NOT_APPLICABLE rejected; unknown and duplicate IDs rejected. |

Each log must contain `COMMIT <40 hex>`, `TEST <id>` and `RESULT PASS`, matching logSha256. A native log must also **start** with the exact header of the tested set, written by the tools and never by the test:

```
COMMIT <commit>
PLATFORM <platform>
TEST <case>
RELEASE-INDEX <SHA-256 of RELEASE-INDEX.json>
CANDIDATE <manifest digest>
ARTIFACT <name> <SHA-256>        one line for each package and launcher of the platform
```

The output must contain exactly one kind of `GUEST <system> | <version> | <architecture>` line, read from the tested machine. It must meet the requirement and equal `platform` in the document: what somebody types when assembling is compared, never trusted.

The gate computes these lines from the approved release and compares them. Observations of different sets can therefore not be combined, and an old observation cannot be assembled for a new set. `LAB_REUSE` is refused in every formal run, and the lab compares the installed files and the server's index with the set under test. Server-image logs must additionally contain `IMAGE <manifest or index digest>` for the exact approved image. Logs from previous or different builds are therefore rejected.

### 5.3 Signature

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

An extended document may contain a time-limited, signed exception for one finding (`verify_scan_exceptions`). It has no effect on a release.
