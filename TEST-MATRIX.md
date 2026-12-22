# Patchplan Home 3.3.0 – test matrix

See [K37.7 security hardening and verification](VERIFICATION-K37.7.md) for the runtime changes, scanner review and remaining checks.


**Status: DEVELOPMENT CANDIDATE – NOT RELEASE-APPROVED.** Updated after cross-reviews K-01–K-09 (CROSSREVIEW-RESPONSE.md) and K-10–K-13 (CROSSREVIEW-RESPONSE-K10-K13.md). Patchplan Home 3.2.3 is the official baseline. Native matrix, Docker build, CI and production signing are BLOCKED in the development environment.

Results: **PASS** means a test was executed successfully in the original review environment. **FAIL** means executed and failed. **BLOCKED** means the environment is unavailable, never PASS. **NOT APPLICABLE** includes a justification. Mocks and cross-compilation are not native. The following records the original implementation review results, not a new acceptance run.

## K37.6 follow-up

Local regression tests cover constrained named-context options, the actual candidate inspector and full gate, rejected variants, safe output, and a bounded static MiniZip review using a synthetic tar/ZIP and mocked stopped-container lifecycle. Ordinary CI and the protected candidate builder run a real synthetic BuildKit probe. The supplied K37.5 run does not establish K37.6 success. The required Go-dependent tests, actual Docker/BuildKit execution and native acceptance remain outstanding; no mandatory test is removed. See [VERIFICATION-K37.6.md](VERIFICATION-K37.6.md).

## K37.5 follow-up

Local regression cases exercise SLSA v0.2/v1 frontend parameters, missing/malformed arguments, bounded public-name diagnostics, private-looking keys/values, actual candidate gate failures and retained diagnostics, and unchanged full-gate rejection. The exact K37.5 candidate metadata and native tests must still be obtained in GitHub and on the required platforms. No mandatory acceptance requirement is removed. See [VERIFICATION-K37.5.md](VERIFICATION-K37.5.md).

## K37.3 follow-up

The K37.2 ordinary CI passed Linux, Windows (both PowerShell editions), pinned 3.2.3 migration and release readiness. The real candidate diagnostic reached the verified OCI manifest but showed `containerimage.config.digest` absent in Buildx metadata. K37.3 checks the complete verified OCI chain, independently hashed registry config and exact local pull, an evidence-hashed receipt and exact Trivy target. Local synthetic regressions pass; actual K37.3 CI, candidate build, scan, native evidence and promotion are still pending. See [VERIFICATION-K37.3.md](VERIFICATION-K37.3.md). No native acceptance requirement has been removed.

## K37 update

The pipeline has local regression fixtures for CI/attestation checks, private staging and evidence validation, independent keys, stale scans, exact candidate identity and fail-closed publication ordering. The existing full release gate regression tests pass with a pinned Dockerfile. See [VERIFICATION-K37.md](VERIFICATION-K37.md). Actual production signing, private registry staging, BuildKit provenance, Trivy report and publication require GitHub testing; none is inferred from fixtures.

## RC5 update

See [K36 verification](VERIFICATION-K36.md) for reproduction of the RC4 defect, fixed isolated Linux CLI/menu tests, migration and the new mandatory Windows full-removal fixture in both PowerShell editions. Native Windows full removal and strict final-image testing remain required.

## RC4 update

See [RC4 verification and required re-test](VERIFICATION-K33-K35.md). The K33 native scheduler fixture is mandatory in both PowerShell editions. The K34 renderer and K35 interactive adapter have local regression tests; full native/browser acceptance remains pending.

## RC3 update

The latest K28–K31 checks are documented in [VERIFICATION-K28-K31.md](VERIFICATION-K28-K31.md).
The historical results below are not evidence of RC3 execution. Native
Windows, Go, Docker and strict server acceptance remain mandatory.
Online uninstall and adaptive refresh are added to the release gate matrix.

## Review environment

| Item | Value |
|---|---|
| OS | Ubuntu 24.04.5 LTS (container), kernel 6.18.44, no systemd as PID 1 |
| Node.js | v22.23.5; image uses node:26.15.1-alpine3.25 (K38; earlier 26-bookworm-slim) |
| Go | go1.24.7; image and CI use golang:1.27.5. Go 1.27 unavailable because proxy.golang.org is unreachable. |
| Python | 3.13.18; image package stage uses python:3.12-slim |
| OpenSSL | 3.0.13 |
| Docker | CLI 29.10.1 and Compose v5.8.1 available, but no daemon; compose config only. |
| PowerShell, Windows | Unavailable. PowerShell 7 installation blocked by session security. |
| Commit | See git log; matrix refers to HEAD of original review delivery ZIP. |

## Automated suites (executed in review environment)

| # | Suite | Command | Result | Coverage |
|---|---|---|---|---|
| A1 | Node, all suites | `PATCHPLAN_TIMEZONE=Europe/Stockholm node --test scripts/*.test.mjs` | **PASS 130/130** | schedule-claim 81, integrations 8, network-boundary 6, frontend-safety 5, job-integrity 5, login-limits 5 (K-08), home-package 3 (K-06), server-lock 3, smtp 3, trivy-limits 3 (K-07), windows-central 3, home-https 2, dst 1, home-download 1, operations-health 1 |
| A2 | Guard (Go) | `cd guard && go test ./...` | **PASS** (15 test functions) | Strict JSON, policy, replay boundary, rate, release-verify (also signed incomplete Linux/Windows packages, K-06), rotation-verify, Python verifier cross-check |
| A3 | release-sign (Go) | `cd tools/release-sign && go test ./...` | **PASS** (2) | Key generation, canonical signing, key ID |
| A4 | Windows engine (Go, job package) | `cd agents/windows/go && go test ./...` | **PASS** (14) | Journal v2, quarantine, holds, CLAIM_ABANDONED, delivery classes, boot identity, long install exceeding start window and 12 h without interruption (K-04) |
| A5 | Windows engine cross-compilation and vet | `GOOS=windows go vet ./... && GOOS=windows go build -o /dev/null .` | **PASS** (compilation and static analysis only, not native) | runner_windows.go, executor lock, --maintenance-check |
| A6 | Linux agent (Go) | `cd agents/go && GOTOOLCHAIN=local go test -modfile=alt.mod ./...` plus go vet | **PASS** (38), vet clean | Executor, journal, holds, maintenance-check, allowlist, delivery classes, recovery. **Deviation:** alt.mod (Go 1.24) substitutes locally for Go 1.27. |
| A7 | Release verification (Python) | `python3 -I scripts/release-verify.test.py` | **PASS** (7 sections) | RFC 8032 vectors, OpenSSL cross-check, Go-signed document, server-controlled key, forged key ID, wrong target/edition, downgrade, tampering, extra/missing files, links, duplicates, ZIP traversal; K-06: signed incomplete packages (Linux, Windows, wrong architecture) and indexes (incomplete, missing launcher, duplicate, case collision, ordering, unknown field, edition, path, sizes, different release, duplicate key) |
| A8 | Release gate | `python3 -I scripts/release-gate.test.py` | **PASS** | K-06: 15 invalid release sets, mostly valid owner signatures. K-03/K-12: 7 accepted and 49 rejected Dockerfile cases (tabs, mixed whitespace, case, continuations with comments, JSON forms, flags, directives, external frontends, local ARG, stages, digests), plus repository Dockerfile. K-01: 25+ evidence cases (minimal PASS JSON, incorrect commit/versions, missing platform/case, duplicates, BLOCKED/SKIPPED, artifact hash, tampered/unsigned evidence, no trust chain, synthetic evidence). K-13: 48 rejected and 2 accepted cases (v1 evidence, Dockerfile hash/name, source tree, target/platform, build args/contexts, SLSA v0.2/v1 provenance, mismatched base digests, index/manifest/image ID, tags, scan of another image, old scan, CRITICAL with/without exceptions, logs from different build). Recorder produces acceptable evidence including server-image. CLI in disposable repo with committed pinned fixture Dockerfile: positive path PASS with approved manifest digest; alternative, symlinked, uncommitted and removed Dockerfile, modified Dockerfile/source after evidence, unpinned Dockerfile and synthetic evidence rejected. Tests kill five mutations of new checks. |
| A9 | Package build | `python3 -I scripts/home-build.test.py` | **PASS** (2) | Signed build, every ZIP verified, index covers all files, key within source tree refused |
| A10 | Online launcher | `python3 -I scripts/home-online.test.py` | **PASS** (10) | Exact hash, tampering, redirect, error handling, verification before execution |
| A11 | Enrollment | `python3 -I scripts/home-enrollment.test.py` | **PASS** (2) | |
| A12 | Local Guard policy | `python3 -I scripts/local-guard-policy.test.py` | **PASS** (4) | |
| A13 | Reproducibility | `python3 -I scripts/reproducible-build.test.py` | **PASS** | Two clean builds produce 16 identical files (Go 1.24.7, deviation from 1.27.5) |
| A14 | Shared sources | `python3 -I scripts/check-shared-sources.py` | **PASS** | shared_strict.go identical in three modules, release contents definition identical in four places (K-06) |
| A15 | PowerShell structure | `python3 -I scripts/check-ps-structure.py agents/windows/*.ps1 packaging/*.ps1 scripts/*.ps1` | **PASS** (22 files) | Parentheses, braces and string structure only; **no PowerShell parser or execution** |
| A16 | Git content | `python3 -I scripts/check-git-files.py` | **PASS** (tracked files checked) | No keys, databases, node_modules or .env |
| A17 | Isolated Linux installation (chroot, user namespace) | `unshare -Ur python3 -I scripts/home-setup-isolated.test.py` | **PASS** (6 sections) | /tmp protection, tampered package, 401, Guard failure, recovery, idempotency, runtime tampering, Inventory, symlinks, offline repair, tampered maint files, server-controlled key refused, failed upgrade leaves everything unchanged, signed upgrade, no downgrade, verified local rollback, mid-upgrade crash, offline uninstall refuses possible mutation |
| A18 | Migration from 3.2.3 (chroot) | `PATCHPLAN_HOME_PREVIOUS_ZIP=<3.2.3-zip> unshare -Ur python3 -I scripts/home-setup-isolated.test.py` | **PASS** (8 sections) | 3.1.11 fixture from 3.2.3 source: Resume without replacing manifest/token, upgrade, rollback, preserved policy/token/replay |
| A19 | Compose configuration | `docker compose -f compose.yaml [-f compose.home-https.yaml \| -f compose.secrets.yaml] config -q` | **PASS** (rendering) | Configuration only; no container started |
| A20 | Dependency audit (npm) | `npm audit --omit=dev --json` | **PASS**: 0 vulnerabilities in 7 production dependencies | Against npm registry |
| A21 | govulncheck (Go) | `go install golang.org/x/vuln/cmd/govulncheck@v1.1.4` | **BLOCKED** | proxy.golang.org unreachable; Go modules have no external dependencies |
| A22 | CI migration runner (K-02) | `python3 -I scripts/ci-migration.test.py` | **PASS** | Correct baseline and successful test PASS; missing baseline BLOCKED; tampering, failure, SIGKILL, timeout, exit 0 without migration variant FAIL; no workflow masking, readiness depends on migration |
| A23 | Actual migration check against pinned 3.2.3 (chroot, not native) | `unshare -Ur python3 -I scripts/ci-migration-test.py --baseline patchplan-home-3.2.3.zip --result …` | **PASS** | MIGRATION 3.2.3: PASS with SHA-256 5e1ea256…b715 |
| A24 | Windows task policy, static (K-04) | `python3 -I scripts/windows-task-policy.test.py` | **PASS** (static, not native) | No finite limit, IgnoreNew, normalization at install/upgrade/resume/repair, no stop/kill, execute and WinGet upgrade without timeout |
| A25 | Windows task policy, PowerShell (K-04) | `scripts/windows-task-policy.test.ps1` | **BLOCKED** | No PowerShell; CI Windows job runs it (not executed) |
| A26 | Documented shell commands (K-05, K-09) | bash -n on every MIGRATION-ROLLBACK.md bash block; rotation example run with release-sign | **PASS** (syntax and rotation example) | Docker commands not executed (BLOCKED) |
| A28 | Static workflow check (K-11, K-13) | `python3 -I scripts/ci-workflow.test.py` | **PASS** | No error masking; readiness depends on all jobs, migration and simulation mandatory, CI image is development build with saved metadata, no push or prebuilt release in CI |
| A29 | Build-stage simulation regression (K-10, K-11) | `python3 -I scripts/docker-build-sim.test.py` | **PASS** (simulation, not Docker build) | packages-prebuilt with signed packages PASS; missing package.json fails; attacker-signed, foreign key, tampered, wrong component version, incomplete rejected. Only .github/workflows/ci.yml from .github in context; suites run there, without rule fail. Context includes compose.yaml, excludes keys, databases, .env, release-packages/ and alt.mod. |
| A30 | Whole build chain simulation (§6) | `python3 -I scripts/docker-build-sim.py --build-arg PATCHPLAN_PACKAGES=build --inject test-python:agents/go/alt.mod=repo/agents/go/alt.mod` | **PASS** (simulation, not Docker build) | Filtered context (moby patterns), all COPY sources exist; build, build-args, packages-build, test-node (130 tests), test-python (all suites) run using host tools. Recorded but not verified: apt-get, Go build (fixture binaries; real Go suites A2–A6), final RUN, COPY from external trivy image. alt.mod injected as environment substitute (Go 1.24), excluded from image. Before fix: FAIL, test-node lacked compose.yaml. |
| A31 | Final-stage runtime (§6, simulation) | npm ci --omit=dev in copy of final /app; hashTree and check from scripts/image-integrity.mjs; import closure from server.mjs, healthcheck.mjs and scripts/*.mjs | **PASS** (simulation in /tmp, not image /app) | No forbidden symlinks, sealing/check match, all local imports/read files exist, nodemailer and pdf-lib resolve |
| A32 | Actual Docker build chain | docker build / docker buildx build | **BLOCKED** | No Docker daemon or registry. A29–A31 are simulations, not a Docker build. |
| A27 | Registry base-image digests (K-03) | `curl https://registry-1.docker.io/v2/`, `https://ghcr.io/v2/` | **BLOCKED** | Proxy refuses; no digests invented |

Chroot tests use fixture Guard and runtime. Real Guard and agent maintenance-check tested in A2 and A6.

## Regression tests by finding

| ID | Regression tests (original review) | Result | Native |
|---|---|---|---|
| H-01 | A7, A9, A17 (server-controlled key and tampered package refused), A2 cross-check | PASS | Windows ReleaseVerify.ps1: BLOCKED |
| H-02 | network-boundary.test.mjs (6): forged X-Forwarded-Proto, untrusted source, CIDR normalization, HTTPS without TLS yields 403, modes | PASS | Docker bridge, Synology proxy, LAN: BLOCKED |
| H-03 | Dockerfile test stages and CI jobs exist; every suite used by stages run (A1–A16) | PASS locally | docker build and CI: BLOCKED |
| H-04 | A4 (CLAIM_ABANDONED), A6, job-integrity.test.mjs | PASS | BLOCKED |
| H-05 | A17 (offline repair/uninstall, tampered maint files) | PASS (Linux) | Windows maint: BLOCKED |
| H-06 | A2 (replay boundary, rate, corrupted boundary fails closed) | PASS | Actual filesystem full: BLOCKED |
| H-07 | A4, A6, schedule-claim (localHold advisory, release requires attestation) | PASS | BLOCKED |
| H-08 | login-limits.test.mjs (4) | PASS | NOT APPLICABLE (server logic) |
| H-09 | schedule-claim "Home 3.1.7 keeps polling…" and "server refuses old clients…" (inventory-only, claim denied, Update required); Guard version A2 | PASS | Real 3.1.x against 3.3.0: BLOCKED |
| H-10 | A6 (no deadline kill, executor unit, failureState), A4 (no timeout, executor.lock, MSI mutex) | PASS | Real kernel upgrade/reboot (Debian/Ubuntu/Rocky), WUA/WinGet: BLOCKED |
| H-11 | A17/A18 (mid-upgrade crash, rollback, tampered backup denied) | PASS (Linux) | Windows RecoverUpgrade, disk full: BLOCKED |
| H-12 | A6 authorizedCommand tests, windows-command-policy.test.ps1 (not run) | PASS (Linux unit) | Per-manager execution: BLOCKED |
| H-13 | schedule-claim: restore revoke, keep reconciliation (revoked/removed token replaced), keep without current database denied, separate paused database | PASS | Restore in container: BLOCKED |
| H-14 | A1 after removal; server-lock "Home has no Enterprise mode" | PASS | NOT APPLICABLE |
| H-15 | frontend-safety (5): CSP, no inline scripts/events or eval, escaped agent fields, version consistency; A20 | PASS | Browser and digest pinning: BLOCKED |
| N-01 | A6 executor unit arguments | PASS (static) | Hardening against real packages/kernel: BLOCKED |
| N-02 | A17, A7 | PASS (Linux) | Windows: BLOCKED |
| N-03 | A6, A4 | PASS | BLOCKED |
| N-04 | A1–A16 cover delivered code; legacy and Enterprise tests removed/ported | PASS | CI: BLOCKED |
| N-05 | job-integrity (lateReport, idempotency, binding) | PASS | NOT APPLICABLE |
| N-06 | A14, A2, A6, schedule-claim (uppercase KB exclusions) | PASS | Runner.ps1 Test-PackageName: BLOCKED |
| N-07 | docs/SECURITY-MODEL.md reviewed against guard/main.go and guard/replay.go | NOT APPLICABLE (documentation) | – |
| N-08 | A4, A6 (delivery classes), schedule-claim (deliveryDiagnostic) | PASS | Runner.ps1: BLOCKED |
| N-09 | Documentation, A19 | PASS (configuration) | DOCKER-USER on real host: BLOCKED |
| N-10 | dst.test.mjs (Europe/Stockholm spring/autumn, deduplication) | PASS | NOT APPLICABLE |
| N-11 | A19 (compose.secrets.yaml rendering), smtp.test.mjs (file priority, missing file clear error); startup env warning lacks automated test | PASS | NOT APPLICABLE |
| N-12 | A1; frontend-safety (no Enterprise routes); integrations (signing:true does not break export) | PASS | NOT APPLICABLE |
| N-13 | A4 (Go path) | PASS | Runner.ps1: BLOCKED |
| N-14 | A4 (boot identity, legacy comparison) | PASS | PrefetchParameters\BootId on Windows 11/Server 2022/2025: BLOCKED |
| N-15 | A19 (limits rendered) | PASS (configuration) | Load test: BLOCKED |
| N-16 | A13 | PASS (Go 1.24.7) | Go 1.27.5 and digest-pinned images: BLOCKED |
| K-01 | A8 (evidence, recorder, CLI) | PASS | Real evidence: BLOCKED (see acceptance plan) |
| K-02 | A22, A23 | PASS | CI run: BLOCKED |
| K-03 | A8 Dockerfile cases | PASS | Pinned digests: BLOCKED (no registry) |
| K-04 | A4, A24 | PASS (Go/static) | A25 and native Windows: BLOCKED |
| K-05 | A26 | PASS | – |
| K-06 | A2, A7, A8, A10, home-package.test.mjs | PASS | ReleaseVerify.ps1 execution: BLOCKED |
| K-07 | trivy-limits.test.mjs (3) | PASS | Load test: BLOCKED |
| K-08 | login-limits.test.mjs (K-08 case) | PASS | NOT APPLICABLE |
| K-09 | A26 | PASS (syntax) | Docker volume execution: BLOCKED |
| K-10 | A29 (packages-prebuilt and signing scope in reconstructed stage) | PASS (simulation) | Actual docker build --build-arg PATCHPLAN_PACKAGES=prebuilt: BLOCKED |
| K-11 | A28, A29, A22 | PASS (simulation/static) | CI run: BLOCKED |
| K-12 | A8 Dockerfile cases | PASS | NOT APPLICABLE |
| K-13 | A8 (K-13 cases, recorder, CLI), A28 | PASS (synthetic fixtures) | Real buildx with provenance, registry and Trivy: BLOCKED; real metadata parsing unverified |
| §6 build chain | A30, A31 | PASS (simulation) | A32 BLOCKED |

## RC3 K32 follow-up

| Check | Result | Scope |
|---|---|---|
| Original migration-323 artifact and pinned local reproduction | FAIL (expected reproduction) | Same-release upgrade denied |
| Corrected migration-323 runner with exact pinned 3.2.3 archive | PASS (local chroot) | All migration, maintenance, rollback and recovery assertions |
| Successor version regression / migration runner rejection matrix | PASS | Includes numeric rollover, invalid versions and exhausted version space |
| Current candidate on GitHub | PENDING | Fresh CI run required; not release-approved |

See [VERIFICATION-K32.md](VERIFICATION-K32.md) for the current results.
Earlier entries below preserve their original historical test scope.

## PowerShell tests (available, not executed)

| Test | Result | Reason |
|---|---|---|
| scripts/windows-task-policy.test.ps1 (K-04), windows-journal.test.ps1, windows-command-policy.test.ps1, windows-go-bridge.test.ps1, windows-runtime-upgrade.test.ps1, windows-signing.test.ps1, home-windows-lifecycle.test.ps1, home-guard.test.ps1, home-tls.test.ps1 | **BLOCKED** | No PowerShell or Windows; CI windows job in .github/workflows/ci.yml runs them on windows-latest with PS 5.1 and 7 but has not run. |

## Native test matrix (specification)

Scenarios per platform: clean install, inventory, local policy, patch, reboot, timeout, interrupted job, agent crash, offline repair/uninstall, signed upgrade, rollback, revoked token and tampered package.

| Platform | Package manager / init | Result | Reason |
|---|---|---|---|
| Debian 12 and 13 | APT / systemd, kernel update | **BLOCKED** | No VM; no systemd PID 1 |
| Ubuntu 24.04 | APT / systemd, kernel update | **BLOCKED** | Ubuntu container lacks systemd and actual root package jobs |
| Rocky Linux | DNF/RPM / SELinux | **BLOCKED** | No VM |
| Fedora | DNF5 | **BLOCKED** | No VM |
| Alpine | APK / OpenRC | **BLOCKED** | No VM |
| openSUSE Leap | Zypper | **BLOCKED** | No VM |
| Windows 11 | WUA, WinGet, PS 5.1/7 | **BLOCKED** | No Windows |
| Windows Server 2022 and 2025 | WUA, PS 5.1/7 | **BLOCKED** | No Windows |

Other specification requirements:

| Requirement | Result | Reason |
|---|---|---|
| Migration from 3.2.3 with realistic fixtures | **PASS** in chroot (A18), **BLOCKED** native | |
| Backup/restore during job | **PASS** in-process (H-13), **BLOCKED** in container | No daemon |
| Full Docker build and image scan | **BLOCKED** | No daemon or registry |
| Synology TLS and proxy isolation | **BLOCKED** | No Synology or LAN |
| Browser testing | **BLOCKED** | No browser against running server |
| Negative test against compromised server and stolen token | **PASS** for in-process/chroot coverage: server-controlled key (A17), forged headers (H-02), stolen token limited to its host/channel (schedule-claim). **BLOCKED** on isolated network. | |
| Production signing | **NOT APPLICABLE** here | Requires owner's key; fixtures only |

## Conclusion

All executable automated suites passed in the original review, including K-01–K-13 fixes. Build chain simulated stage by stage (A29–A31), but no Docker build. Outstanding BLOCKED release requirements:

- Native matrix.
- PowerShell and CI, including Windows and migration jobs.
- Docker build and image scan.
- Digest-pinned base images and Go 1.27.5.
- Signed acceptance evidence per mandatory platform.
- Owner-key signing.

The delivery is therefore **NOT RELEASE-APPROVED**. The full gate (`--dockerfile`, `--evidence`, `--evidence-pubkey`, `--git-commit`) intentionally rejects it. ACCEPTANCE-TEST-PLAN.md describes evidence production.
