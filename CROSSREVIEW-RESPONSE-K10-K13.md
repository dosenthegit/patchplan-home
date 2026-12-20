# Patchplan Home 3.3.0 – cross-review response K-10–K-13

**DEVELOPMENT CANDIDATE – NOT RELEASE-APPROVED.** Patchplan Home 3.2.3 remains the official baseline. Home Edition only; no Enterprise code introduced. This is the translated historical review record; line numbers refer to the original review delivery.

## 0. Starting point and scope

| Item | Value |
|---|---|
| Assignment | `Patchplan-Home-3.3.0-Uppdrag-Claude-K10-K13.md` (original filename) |
| Input | `patchplan-home-3.3.0-dev-crossreview-fixed-EJ-RELEASEGODKAND.zip`, SHA256 `e6c2dc7d51e9d35f9e5f5df624ea269abef48e4546eaa20cd278de246326231f`; agrees with SHA256SUMS, tree identical to commit 116570a. |
| Versions (unchanged) | Server 3.3.0, agent, package and Guard 3.2.0, agent API 1 |
| Preserved | K-01–K-09, H-01–H-15 and N-01–N-16. All previous negative tests retained and passing. |
| Not done (per assignment) | Production signing, publication, official baseline change, complete native acceptance testing |
| Commits | 7996a47 (K-12), 02800e4 (K-11), 6f1d74b (K-10), 02d215c (§6), 3ab67d5 (K-13), then documentation delivery commit |

All findings independently verified in source before changes. No simulation is represented as a Docker build. The environment had no Docker daemon or registry access; `scripts/docker-build-sim.py` reconstructs stages and labels every output `SIMULATION (not a Docker build)`.

## K-10 (P0) – package.json missing in packages-prebuilt

**Confirmed issue and root cause.** The Dockerfile packages-prebuilt stage copied verifier, gate and packages but not package.json. verify_packages (scripts/release-gate.py lines 107–108) reads ROOT / 'package.json' to compare component versions. Signing scope therefore raised FileNotFoundError instead of verifying packages. The entire signed build path was unusable. K-06 added component verification without updating the stage COPY list; no test ran it with its own filesystem structure.

**Fix:** Dockerfile lines 108–113 now copy verifier, gate, package.json and packages, with explanatory comment. Removed unnecessary COPY Dockerfile Dockerfile. Component verification unchanged; no private keys in stage. Signing check and approval remain separate; output identifies that it is NOT a release approval, and full acceptance requires the entire gate.

**Files:** Dockerfile 108–113, new scripts/docker-build-sim.py and docker-build-sim.test.py, .github/workflows/ci.yml line 32 (suite mandatory in Linux job), scripts/ci-workflow.test.py.

**Regression tests:** docker-build-sim.test.py reconstructs actual Dockerfile/.dockerignore structure.

| Case | Outcome |
|---|---|
| Correct signed prebuilt packages | PASS; output contains NOT a release approval |
| Variant without COPY package.json package.json | FAIL, missing package.json, reproducing bug |
| Attacker-signed packages | Rejected |
| Foreign public key | Rejected (Not a Patchplan Home release index) |
| Tampered package | Rejected |
| Incorrect component version (agent 3.1.9) | Rejected (Package component versions differ) |
| Incomplete set | Rejected (does not list exactly the files) |

**Actual:** PASS simulation; real docker build --build-arg PATCHPLAN_PACKAGES=prebuilt BLOCKED. **Residual risk:** real Docker build may reveal apt-get or base-image differences not captured. Release builder performs first build. **Commit:** 6f1d74b.

## K-11 (P0) – workflow file missing from build context

**Confirmed issue and cause:** ci-migration.test.py read .github/workflows/ci.yml, excluded by .dockerignore allowlist beginning with *. test-python stage would fail. Functional migration and static workflow checks were combined, and context was not checked against test file dependencies.

**Fix:** ci-migration.test.py now exclusively functional (line 58 points to static check). New ci-workflow.test.py checks no failure masking, readiness dependency on all other jobs, if: always() only for uploads, exact migration command, no baseline digest in CI variable, readiness requires correct-commit migration PASS, mandatory Linux suites, and all PowerShell tests in Windows job. .dockerignore lines 33–35 allow exactly !.github/workflows/ci.yml after *, no other .github files. Both suites run in Dockerfile line 89 and ci.yml line 32. Simulator verifies moby matching (last matching rule wins); subsequent exclusions for __pycache__, node_modules and .env do not match.

**Files:** .dockerignore 33–35, ci-migration.test.py, new ci-workflow.test.py, Dockerfile 89, ci.yml 32.

**Tests:** isolated context includes only ci.yml under .github. Minimal COPY . . test stage with both suites PASS; without allowlist rule FAIL mentioning ci.yml. Migration test never passes on failed migration or missing/tampered baseline. Workflow test checks readiness dependency and absence of masking.

**Actual:** PASS static and simulation, no suite skipped; CI BLOCKED. **Residual risk:** CI not executed. **Commit:** 02800e4.

## K-12 (P1) – robust Dockerfile parsing

**Confirmed issue:** digest check could be bypassed using FROM with tab, RUN with tab before --mount=from=…, JSON-form ADD, or COPY with tab before --from. Root cause: line parser with fixed prefixes and space assumptions rather than BuildKit lexical rules.

**Fix:** new Instruction class (line 150), parse_dockerfile (158), _expand (239) and check_dockerfile (258) in release-gate.py. Supports arbitrary spaces/tabs, case-insensitive instructions, line continuations with comments/blank lines skipped, parser directives (syntax, escape, check) only at top, per-instruction flag allowlists, JSON COPY/ADD, RUN --mount keys, --platform, named/numbered prior stages, global/local ARG, digests with exactly 64 lowercase hex characters.

Explicitly rejects unknown flags/instructions, heredocs, escape other than backslash, unreadable JSON/mounts/annotations, unterminated continuation, unresolved variables, network other than default/none, security other than sandbox, remote URL source, ONBUILD, instructions before first FROM, unpinned external syntax frontend. External contexts handled by K-13.

**Files:** release-gate.py 140–365, release-gate.test.py dockerfile_tests line 178, docs/RELEASE-ACCEPTANCE.md section 3.

**Tests:** 7 allowed and 49 rejected covering whitespace/tabs, case, continuations/comments, JSON forms, flags, mounts, BuildKit directives, frontends, stages, global/local ARG and digests. Earlier negative K-03 cases retained; unpinned repository Dockerfile still rejected. **Actual:** PASS. **Residual risk:** unknown future syntax fails closed; reviewed extension required. **Commit:** 7996a47.

## K-13 (P1, mandatory before release) – commit → Dockerfile → build configuration → image → CVE scan → signed evidence

**Confirmed issue and cause:** main read arbitrary args.dockerfile regardless of commit. Server-image evidence only contained image: {ref, digest} and baseImages, without links to Dockerfile contents, build arguments/contexts or scan. A tag could be reference; logs from other builds could be reused. K-01 bound commit and index but treated build digest as self-declared.

| Assignment requirement | Implementation in release-gate.py |
|---|---|
| 1. Committed matching Dockerfile | committed_dockerfile line 682 requires ROOT/Dockerfile, no alternate path or symlink; bytes compared with git show &lt;commit&gt;:Dockerfile; pinning checked on committed bytes |
| 2. Alternative Dockerfile cannot approve | As above; build.dockerfile == "Dockerfile", provenance entryPoint/path and filename = Dockerfile |
| 3. Signed Dockerfile SHA-256 | release.dockerfileSha256 in every document and build.dockerfileSha256 in server-image, both compared against commit blob |
| 4. Effective build args and external contexts | Exactly PATCHPLAN_PACKAGES=prebuilt and PATCHPLAN_RELEASE_PUBKEY=&lt;--pubkey&gt;; build.buildContexts empty. Matching provenance args, no context:/input: parameters, extra locals or unknown frontend params (allowlist in acceptance-requirements.json line 455) |
| 5. Resolved base digests | build.baseImages exactly pinned set; provenance pkg:docker materials exactly those digests (SLSA v0.2/v1) |
| 6. Final image digest bound to build and scan | Metadata containerimage.digest equals index or manifest digest; config digest equals image ID. Scan target/report cover manifest digest; every server-image log contains IMAGE &lt;digest&gt;. |
| 7. Exact image scan | ArtifactName = scan.target (…@&lt;manifestDigest&gt;), Metadata.ImageID = image ID, manifest digest in RepoDigests; CreatedAt within evidence period. CRITICAL requires written exception; exceptions without finding rejected. |
| 8. Changed tag cannot approve | image.ref = &lt;repo&gt;@sha256:&lt;approved digest&gt;; PASS prints approved manifest digest and rejects tags |
| 9. Changed source, Dockerfile, configuration or artifact invalidates | New source commit/tree, new Dockerfile hash, changed build args/provenance, changed artifact and index hashes |
| 10. Separate manifest, index and local image digest | Three distinct fields; manifestFile hashed to manifestDigest, config.digest = imageId, indexFile hashed to indexDigest and lists exact linux/amd64 manifest |

Release key, acceptance key, local trust, CI attestations and manual native evidence unchanged. Schema becomes patchplan-home-acceptance-evidence-v2, requirements patchplan-home-acceptance-requirements-v2. v1 explicitly rejected with re-recording message.

**Other files:**

- release/acceptance-requirements.json: v2, obsoleteEvidenceSchemas, serverImage policy.
- scripts/acceptance-evidence.py: record --image/--image-metadata writes required IMAGE line for server-image; assemble derives Dockerfile hash/tree from commit (--repo) and digests from manifest/index/metadata.
- scripts/acceptance_fixture.py: synthetic build metadata, manifest, index and Trivy report; rehash.
- ci.yml lines 38–46: development image metadata saved with --metadata-file; CI never builds or publishes a release image, checked by ci-workflow.test.py.
- docs/RELEASE-ACCEPTANCE.md 4.2/4.4, ACCEPTANCE-TEST-PLAN.md docker-build/image-scan/7, docs/COMPATIBILITY.md, README.md, MIGRATION-ROLLBACK.md 2.4.

**Regression tests:** release-gate.test.py 378–630. Temporary fixtures and throwaway keys; positive CLI tests in disposable repository with committed pinned fixture Dockerfile.

| Assignment case | Test |
|---|---|
| Dockerfile outside commit | CLI: Dockerfile is not part of commit |
| Changed Dockerfile | Uncommitted (differs from the Dockerfile in commit; uncommitted changes), committed after evidence (Dockerfile SHA-256 differs) |
| Alternative Dockerfile | CLI different path, Dockerfile.alt, symlink; build.dockerfile; provenance entryPoint/path and filename |
| Wrong hash | release.dockerfileSha256 and build.dockerfileSha256 |
| Wrong build args | Development value, different key, extra arg, mismatching provenance |
| Forbidden contexts | build.buildContexts, context: parameter, extra locals, unknown parameter |
| Different base digests | build.baseImages and provenance materials |
| Scan of another image | Different ImageID/RepoDigests, target tag, old report |
| Missing image digest | Missing manifestDigest, empty imageId, identical digests, tag reference, different digest in reference |
| Evidence from another commit/build | Wrong commit, changed sourceTree, logs with another image digest |
| Tampered/unsigned evidence | Changed metadata/manifest/report hashes, changed document signature, missing signature |
| Synthetic evidence | synthetic: true rejected by function and CLI |
| Other | v1, CRITICAL without/with valid exception, short/stale exceptions; target/platform; manifest without image-ID reference; index without manifest; provenance missing vcs revision or -dirty; accepted/rejected SLSA v1 |

Recorder and assemble tested for server-image with --image-metadata; gate accepts output. Record without --image rejected. Five mutations cause test failures: disable IMAGE binding, source-tree check, materials check, scan-time check or blob comparison.

**Actual:** PASS (48 rejected, 2 accepted K-13 cases, all CLI cases, recorder).

**Residual risks:**
- Real buildx metadata/provenance parser follows documented SLSA v0.2/v1 structures but not executed against actual build; different field placement (e.g. vcs revision) fails closed and requires a reviewed adjustment, not removal.
- Gate cannot verify Sigstore offline; owner review and acceptance signature required.
- Context bound by commit, tree and provenance revision. Builder deliberately using different tree but falsely claiming revision only detected by CI attestation and owner verification.

**Commit:** 3ab67d5.

## §6 – build chain as a whole (separate review)

Reviewed all COPY/ADD, .dockerignore moby patterns/last matching rule, files read by tests, transitive final-stage imports, exit codes and markers (*.passed, packages-mode), version consistency (check-shared-sources and gate), dev build versus signed prebuilt.

| Finding | Root cause | Fix | Test | Commit |
|---|---|---|---|---|
| I-1: test-node missing compose.yaml; frontend-safety.test.mjs "web cache version and compose image tag follow the server version" reads it, so Docker Node suite would fail | Excluded, not copied | .dockerignore line 10 !compose.yaml; Dockerfile lines 76–77 COPY compose.yaml compose.yaml | A30 initially ENOENT, then PASS; context regression test | 02d215c |
| I-2: Unnecessary COPY Dockerfile Dockerfile in packages-prebuilt | Leftover | Removed with K-10 | A29 | 6f1d74b |
| I-3: CI image identity not saved | No requirement | --metadata-file and upload (dev only) | A28 | 3ab67d5 |
| I-4: IMPLEMENTATION_STATUS risk R-W1 still stated 12-hour limit despite K-04 | Stale docs | Row and T34 superseded by T42 | Review | Delivery commit |

No other missing files found. Simulator ran build, build-args, packages-build, test-node (130 Node tests) and test-python (all Python suites) with host tools, PASS. **Not verified:** apt-get, go-agent build (fixture binaries; Go suites A2–A6 separately), final RUN, COPY from external trivy image (/usr/local/bin/trivy and CA file).

Final RUN separately simulated in /tmp (A31). npm ci --omit=dev and image-integrity sealing/check produced no forbidden symlinks. Local imports/read files exist; nodemailer and pdf-lib resolve. Signing scope inside packages-prebuilt simulated with signed fixtures (A29). Full release acceptance cannot be fully simulated because real evidence is required.

## §7 – test results

| Suite | Original result |
|---|---|
| Node: node --test scripts/*.test.mjs | PASS 130/130 |
| Go: guard, release-sign, agents/windows/go (vet/test), GOOS=windows vet/build, guard GOOS=windows vet | PASS |
| Go: agents/go with alt.mod (1.24.7 instead of 1.27.5) | PASS |
| Python: release-verify, release-gate, home-build, home-online, home-enrollment, local-guard-policy, reproducible-build, ci-migration, ci-workflow, windows-task-policy, docker-build-sim | PASS (11/11) |
| check-shared-sources, check-git-files, check-ps-structure | PASS |
| Chroot install and migration from 3.2.3 (unshare -Ur) | PASS |
| Actual migration check against pinned 3.2.3 (ci-migration-test.py --baseline) | PASS, baseline 5e1ea256…b715 |
| Build chain and final stage simulations (A30/A31) | PASS, not Docker build |
| docker compose config -q | PASS with mandatory variables; without them intentionally fails |
| npm audit (all and --omit=dev) | PASS, 0 vulnerabilities |
| Docker build, CI, PowerShell, native matrix, registry, govulncheck, Go 1.27.5, buildx provenance and Trivy | BLOCKED |
| Production signing | NOT APPLICABLE (intentionally no owner key) |

No requirements lowered and no test skipped to achieve a green result.

## §8 – delivery

Original archive `patchplan-home-3.3.0-dev-crossreview-final-EJ-RELEASEGODKAND.zip` contains a Git-ready repository with complete history and logical commits, plus SHA256SUMS. A clean clone check before packaging found no private keys, passwords, tokens, databases, .env, node_modules or alt.mod.

**Status: DEVELOPMENT CANDIDATE – NOT RELEASE-APPROVED.** The gate intentionally rejects 3.3.0. Native evidence, Docker build, digest pinning, provenance/scan release build and signing with owner's key outstanding.
