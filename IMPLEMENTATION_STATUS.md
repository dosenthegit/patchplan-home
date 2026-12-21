# Patchplan Home 3.3.0 – implementation status

See [K37.7 security hardening and verification](VERIFICATION-K37.7.md) for the runtime changes, scanner review and remaining checks.


**DEVELOPMENT CANDIDATE – NOT RELEASE-APPROVED.** Native tests, production signing and Go 1.27 toolchain are unavailable in the original implementation environment. This record was updated and committed after each stage to allow resuming work without repeating analysis. The English edition preserves the historical decisions, results and traceability; full original wording remains in Git history.

## K37.6 — constrained metadata and deeper CVE review

K37.5 identified one rejected BuildKit option and withheld the other. K37.6 accepts only an exact reviewed pair bound to the single signed local input; the hypothesised second name must be confirmed by real runner probes before signing. CVE-2023-45853 remains under independent critical review, with added static image/ZIP indicators. Artifact Actions are updated to verified commit pins. RC5 runtime, trust roots and all mandatory acceptance requirements remain unchanged. See [VERIFICATION-K37.6.md](VERIFICATION-K37.6.md).

## K37.5 — automatic safe provenance diagnostics

The supplied K37.4 candidate passed clean-source, named-input, OCI identity, strict runtime smoke and digest-bound scan checks, then failed on an unrecognised frontend parameter. K37.5 reports recognised public option labels that are rejected by the unchanged release policy, and a count of all withheld names. The same classification is used by the full gate. The existing candidate workflow runs the diagnostic automatically, using its own Buildx metadata; no personal access token or separate registry request is needed. The CVE review and final acceptance remain outstanding. See [VERIFICATION-K37.5.md](VERIFICATION-K37.5.md).

## K37.4 — production candidate provenance and cross-review

The K37.3 candidate passed the registry index/manifest/config identity checks and runtime smoke, but BuildKit provenance carried a dirty source revision and Trivy reported CVE-2023-45853. K37.4 separates signed inputs from the clean Git worktree, binds the exact signed index hash in the build and acceptance gate, and produces safe package diagnostics even on a failed candidate. Public trust roots and workflow Actions are pinned, the lab workflows are retired, and release guidance is tightened. The scope remains release infrastructure: the frozen runtime, local Guard and 274 mandatory platform/test pairs are unchanged. See [VERIFICATION-K37.4.md](VERIFICATION-K37.4.md). Fresh CI and candidate evidence are required before native acceptance; no publication is approved.

## K37.3 – production candidate digest verification

K37.2 exposed an absent Buildx config digest on a valid provenance-bearing OCI index. K37.3 distinguishes absence from invalid/mismatched metadata, verifies exact index and platform manifest bytes and the original config blob, checks the local pull, binds the receipt into server-image acceptance evidence, and rechecks the registry/config/local identity before production promotion. The scan remains bound to the exact platform manifest and config. RC5 application/agent/Guard code and all mandatory acceptance requirements are unchanged. See [VERIFICATION-K37.3.md](VERIFICATION-K37.3.md). The new commit requires ordinary CI, candidate workflow and full release acceptance.

## K37 – production release infrastructure

RC5 application and agent code is frozen after green CI and the operator-reported 10/10 practical K36 tests. All external Dockerfile references now use the digests observed in the RC5 Lab build. Separate protected GitHub workflows sign and privately stage a candidate, verify CI/build attestations, scan the exact digest and publish only after the existing full release gate accepts the independently signed native evidence. See [production release procedure](docs/PRODUCTION-RELEASE.md) and [VERIFICATION-K37.md](VERIFICATION-K37.md). Actual GitHub production workflow execution and final acceptance remain outstanding.

## RC5 follow-up K36

The package release is now 3.2.3; server 3.3.0, runtime and Guard 3.2.0, API 1 remain unchanged. Full removal stages the exact approved Linux manifest, shares the deployment lock and preflights archive conflicts. Windows retains the shared Guard while either channel exists and preflights retirement before removing the final channel. The ISE clarification remains in the GUI and documentation. See [VERIFICATION-K36.md](VERIFICATION-K36.md). RC5 remains not release approved.

## RC4 follow-up K33–K35

The package release is now 3.2.2; runtime/Guard components remain 3.2.0, server 3.3.0 and API 1. Exact root task lookup, pre-replacement normalization, clearer agent management and local interactive maintenance menus are implemented. The pinned migration fixture passed locally. Native Windows, Docker, real browser and complete acceptance tests remain outstanding. See [VERIFICATION-K33-K35.md](VERIFICATION-K33-K35.md) for the test results and required re-test. RC4 is not release approved.

## RC3 follow-up K32

The migration job at commit `aa318264cfccb53a364348abef1d3c860937d2fe`
failed because the maintenance integration fixture attempted to upgrade
from package 3.2.1 to package 3.2.1. The strict rejection was correct.
K32 derives successor versions from the installed fixture and exercises
same-version and signed-downgrade rejection. See [VERIFICATION-K32.md](VERIFICATION-K32.md).
The pinned 3.2.3 migration runner passed locally with the corrected test;
new GitHub CI and native acceptance remain required. No production code,
package version, signing rules or security boundary changed.

## RC3 follow-up K28–K31

See [VERIFICATION-K28-K31.md](VERIFICATION-K28-K31.md) for implementation,
locally executed checks, blocked native tests and the acceptance procedure.
The signed package version is 3.2.1; runtime components and Guard remain 3.2.0,
server 3.3.0 and API 1. RC3 is not release approved.

## English documentation and license update

The English edition is based on K-14/K-15 integration commit 0d29938. Current Swedish documentation and the release gate's Swedish status messages have been translated. Historical review records have been rendered in more concise English while preserving finding identifiers, historical results and references; the complete original records remain available at commit 0d29938. The README contains the owner-requested copyright and AGPL notice. LICENSE, third-party notices, versions and release verification logic are unchanged. Swedish legacy label and CSV aliases in public/model.js are intentionally retained for compatibility; the Git history and original artifact filenames are retained for traceability.

Translation checks: Bash syntax for 30 documented shell blocks, Python release-gate syntax, shared-source consistency, tracked-file check, PowerShell structure (22 files), static CI workflow test, frontend safety (5/5), and Git diff check passed. These checks are not a new native acceptance run. K-14/K-15 integration checks are recorded in VERIFICATION-K14-K15.md. No release evidence has been generated or signed for this English edition.

## Cross-review K-10–K-13 and build chain (completed development candidate)

Assignment: Patchplan-Home-3.3.0-Uppdrag-Claude-K10-K13.md. Input: patchplan-home-3.3.0-dev-crossreview-fixed-EJ-RELEASEGODKAND.zip, SHA256 e6c2dc7d51e9d35f9e5f5df624ea269abef48e4546eaa20cd278de246326231f (verified against SHA256SUMS, tree identical to 116570a). Versions unchanged (server 3.3.0, agent/package/Guard 3.2.0, API1). 3.2.3 remains official baseline. Details: CROSSREVIEW-RESPONSE-K10-K13.md; TEST-MATRIX A8, A28–A32 and K rows.

| ID | Confirmed in code | Status | Commit |
|---|---|---|---|
| K-12 | Tabbed FROM, RUN --mount, COPY --from and JSON ADD bypassed pinning | DONE | 7996a47 |
| K-11 | ci-migration.test.py reads excluded .github/workflows/ci.yml | DONE (simulation; Docker/CI BLOCKED) | 02800e4 |
| K-10 | packages-prebuilt missing package.json, read by verify_packages | DONE (simulation; Docker BLOCKED) | 6f1d74b |
| §6 | test-node lacked compose.yaml, found via stage simulation | DONE | 02d215c |
| K-13 | arbitrary --dockerfile path and image.digest not bound to Dockerfile/configuration/scan | DONE, real buildx and scan BLOCKED | 3ab67d5 |

Decisions:

- **T44:** Separate static ci-workflow.test.py and functional ci-migration.test.py. Only .github/workflows/ci.yml admitted after * allowlist exclusion.
- **T45:** docker-build-sim.py reconstructs per-stage file structures with moby .dockerignore matching and host tooling. Simulation only; apt-get, Go build, final RUN and external COPY not verified.
- **T46:** Evidence and requirements schema v2; v1 explicitly rejected.
- **T47:** --dockerfile must be repository Dockerfile, byte-identical to --git-commit blob; check committed bytes. Evidence includes Dockerfile SHA-256 and source tree.
- **T48:** Server-image evidence cryptographically binds buildx metadata, BuildKit provenance (SLSA v0.2/v1), OCI index, manifest and config image ID. Distinct digests; only digest reference approved, never tag.
- **T49:** Trivy report must match manifest digest/image ID and be created during evidence interval. CRITICAL requires written exception; exceptions without corresponding finding rejected.
- **T50:** Each server-image log must include IMAGE &lt;digest&gt;; no reuse across builds.
- **T51:** External build contexts/context: and unknown frontend params rejected; allowlist in acceptance-requirements.json.
- **T52:** Positive CLI tests use disposable repo with committed pinned fixture Dockerfile, including Docker test stage; actual repo images unpinned due to no registry.

Remaining blockers unchanged; real buildx metadata/provenance parser tested against documented synthetic fixtures only. Different field placement fails closed and requires reviewed adjustment.

## Cross-review K-01–K-09 (completed development candidate)

Assignment: original ChatGPT review /mnt/user-data/uploads/fe3c498f-attachment.txt. Input 6fdfe66 (SHA256 f2d50f81…b979). Versions unchanged; not release-approved; 3.2.3 baseline. Details CROSSREVIEW-RESPONSE.md and TEST-MATRIX A1–A27.

| ID | Confirmed | Status | Commit |
|---|---|---|---|
| K-01 | Minimal version/PASS JSON accepted | DONE, real evidence BLOCKED | 5f0143a, 6d3da93 |
| K-02 | warning masked failed migration | DONE, CI BLOCKED | dd1103a |
| K-03 | Prefix matching and variable references skipped | DONE, pinning BLOCKED | 5f0143a |
| K-04 | 12 h ExecutionTimeLimit (R-05/R-W1) | DONE, PowerShell/native BLOCKED | f0768b2 |
| K-05 | Missing --dockerfile and invalid documented commands | DONE | fe224cf + delivery |
| K-06 | Incomplete index/package accepted, no duplicates checks | DONE | d26da1c, 5f0143a |
| K-07 | Report size checked after write | DONE | a5496be |
| K-08 | Raw username in log/audit | DONE | 687adef |
| K-09 | Destructive rm -rf ./* in active volume | DONE docs, Docker execution BLOCKED | f915374 |

- **T38:** Installed verifiers require minimum release contents so future releases can add files. Gate requires exact contents.
- **T39:** Separate acceptance key pinned through --evidence-pubkey; CI owner verifies artifact attestation; offline gate cannot verify Sigstore.
- **T40:** Baseline SHA-256 pinned in release/baseline-3.2.3.json rather than CI variable; missing input BLOCKED makes CI red.
- **T41:** Only PATCHPLAN_PACKAGES build arg permitted in image reference, explicit allowlist and build validation.
- **T42:** Windows PT0S and IgnoreNew; normalize only idle tasks, preserving Enabled.
- **T43:** Other-than-configured usernames logged as HMAC with per-start random key.

Changed/new files: git diff --stat 6fdfe66 HEAD and section 5 per finding in CROSSREVIEW-RESPONSE. Blockers: native matrix, PowerShell, Docker/CVE scan, CI including Windows/migration, digest-pinned images and Go 1.27.5, signed acceptance evidence and production signing. Next: independent review and tests per ACCEPTANCE-TEST-PLAN.md. No release or baseline change without owner approval.

## Source and traceability

| Item | Value |
|---|---|
| Source | source/patchplan-home-3.2.3.zip SHA256 5e1ea256ae025b4fd272b9ea52a722ad503bda9cf4bc6e49b8314e63ee38b715, verified 2026-12-19 |
| Handover | Patchplan-Home-3.3.0-Claude-Uppdrag.zip, every SHA256SUMS entry verified |
| Governing specification | IMPLEMENTATION.md identical to attachment; specification takes precedence over reports |
| Evidence | reports/Claude-review.docx (2026-12-19), reports/ChatGPT-review.docx (cross-review 5.2) |
| Edition | Home only, no Enterprise infrastructure/code. security.mjs and agent-download.mjs required reachability review before removal (H-14/N-12). |
| Original working copy | workspace/v330/repo, Git main. Ignored node_modules installed via npm ci --ignore-scripts. |

## Resume in a new session

1. Extract delivery ZIP or use repository; git log --oneline.
2. npm ci --ignore-scripts.
3. `PATCHPLAN_TIMEZONE=Europe/Stockholm node --test scripts/*.test.mjs`.
4. Go: cd guard && go test ./...; cd tools/release-sign && go test ./...; cd agents/windows/go && go test ./...; Linux cd agents/go && go test -modfile=alt.mod ./... . Original environment used local alt.mod with Go 1.24 because 1.27 unavailable (deviation). Create with `sed 's/^go 1.27$/go 1.24/' go.mod > alt.mod`; do not commit.
5. Python: `python3 -I scripts/<name>.test.py` for release-verify, release-gate, home-build, home-online, home-enrollment, local-guard-policy, reproducible-build, ci-migration, ci-workflow, windows-task-policy and docker-build-sim. Simulation: `python3 -I scripts/docker-build-sim.py --build-arg PATCHPLAN_PACKAGES=build --inject test-python:agents/go/alt.mod=repo/agents/go/alt.mod` (not Docker build). Chroot: `unshare -Ur python3 -I scripts/home-setup-isolated.test.py`; migration with PATCHPLAN_HOME_PREVIOUS_ZIP pointing to handoff/source/patchplan-home-3.2.3.zip. Signed-build tests need node fixture signer; release-verify needs go and openssl.
6. Read work in progress and next steps below.

## Stages and commits

| # | Commit | Contents | Findings |
|---|---|---|---|
| 0 | c1f6f6a | Unchanged 3.2.3 baseline | – |
| 1 | a4b3730 | Server late report, attested release, advisory hold | N-05,H-07,N-08 (server),C |
| 2 | 733b904 | Status document | – |
| 3 | f1c2a1d | Guard strict JSON, grammar, replay boundary, release/rotation verification, version | H-06,N-06,H-01,H-09 |
| 4 | a6529f2 | Linux executor/hold/journal/delivery/units; server codes/diagnostics | N-01,H-10,N-03,H-04,H-07,N-08,N-06,H-09 |
| 5 | 6e7a814 | Server 3.3.0, package/agents/Guard 3.2.0, API1 | – |
| 5b | 5c1607d | Linux-stage status | – |
| 6a | a59ecca | Runnable chroot (extension libraries, loader cache, stdlib) | Test environment |
| 6b | 7d1467c | Signing tool, Python Ed25519 verifier, local trust, Guard trust directory | H-01,N-02 |
| 6c | aeacafb | Linux --maintenance-check | H-04,H-05 |
| 6d | 271c845 | Signed releases, verifying launcher, offline maint, 3.2.3 migration | H-01,H-05,N-02,H-04 |
| 6e | fc25b10 | Stage 6 status | – |
| 7a | 2ae7a2b | Windows Go journal v2, hold, no execute kill, delivery classes, boot ID | H-10,N-03,H-04,H-07,N-08,N-14,N-06 |
| 7b | 4bf0ec8 | Runner.ps1 hold/exceptions/boot/delivery/actual Guard version/shared grammar | N-13,N-14,H-07,N-08,H-09,N-06,H-04 |
| 7c | 01a3022 | Windows PS verifier, launcher, Maint-Windows, offline uninstall | H-01,H-05,N-02 |
| 7d | e6491ba | Windows key rotation and local key | H-01 |
| 7e | ddcad5c | Windows-stage status | – |
| 8 | dc709b9 | Per-request transport, trusted proxy, no plaintext fallback | H-02,N-09 |
| 9a | 702c6db | Login limits per source/account | H-08 |
| 9b | 36afb22 | Transactional upgrade, crash recovery, verified rollback | H-11 |
| 9c | f547666 | Restore explicit --tokens=revoke or keep | H-13 |
| 9d | 7e314ac | DST policy | N-10 |
| 9e | 65ccb3f | Password files and env warning | N-11 |
| 9f | 199aa8d | Compose resource limits | N-15 |
| 9g | 9e82070 | Reproducible packages/two-build test | N-16 |
| 9h | d2bdbdc | P1/P2 status | – |
| 9i | 036e6b1 | Install upgrade-linux.py in maint (missed in 9b) | H-11 |
| 10a | 53e16c6 | Remove unreachable legacy/Enterprise after reachability check | H-14,N-12,N-04 |
| 10b | b0c35b0 | Windows Resume/upgrade not blocked by stale reservation | H-04 |
| 11 | 7f0868d | All suites in image build/CI, gate, signed prebuilt | H-03,N-04,H-01 |
| 11b | 237fba8 | Stage 10–11 status | – |
| 12a | 00602e1 | Remove Enterprise enrollment UI/server, strengthen CSP, frontend tests | H-15,N-12 |
| 12b | 0067531 | Remove nonexistent signing_agent integration query (signing:true export failure) | N-12 |
| 12c | 166c139 | Home SMTP message | N-12 |
| 12d | 933abf3 | Security/compatibility docs, correct status title overwritten in d2bdbdc and stale rows | H-09,H-12,N-07 |
| 12e | 682fe47 | Status hash for 12d | – |
| 13a | 8218b20 | README/CHANGELOG 3.3.0, historical notes | Delivery |
| 13b | fd47c3b | Correct stale web cache/Compose tags 3.2.3/2.0.98, test | Versions |
| 13c | b6b8e1b | Older agents inventory-only | H-09 |
| 13d | 7323e29 | Restore keep reconciles current DB | H-13 |
| 13e | 4ffe7cf | Stage 13 status | – |
| 14a | 4189be8 | Linux rejects pre-3.3.0 rollback, chroot regression | H-11 |
| 14b | 1f521a1 | Windows rollback, matrix and migration docs | H-11 |
| 14c | d0bcecf | Report 31 IDs and R-01–R-08 | Delivery |
| 15 | d26da1c…116570a | Cross-review K-01–K-09 | K-01–K-09 |
| 16a | 7996a47 | BuildKit-compatible Dockerfile parsing | K-12 |
| 16b | 02800e4 | Separate workflow/migration; ci.yml only | K-11 |
| 16c | 6f1d74b | package.json in prebuilt and simulator | K-10 |
| 16d | 02d215c | compose.yaml in test-node, simulation tests | §6 |
| 16e | 3ab67d5 | Commit→Dockerfile→build→image→scan evidence v2 | K-13 |
| 16f | c89f240 | Review documentation and status delivery | Delivery |
| 17 | 0d29938 | Integrate K-14 and K-15 release verification fixes | K-14,K-15 |

## Status by finding

DONE = implemented and regression tested; PARTIAL = outstanding requirement; IN PROGRESS; NOT STARTED; BLOCKED = missing environment. Native acceptance remains mandatory independently of implementation status. Detailed actions, paths, tests and remaining limitations for every finding are in IMPLEMENTATION-REPORT.md and TEST-MATRIX.md.

| ID | Priority | Status / verification | Remaining |
|---|---|---|---|
| H-01 | P0-A | DONE Linux; Windows static; signed releases/rotation/local verification (6b/6d) | Docker/CI gate and Windows native |
| H-02 | P0-D | DONE transport boundary; Docker network BLOCKED | Real bridge/proxy |
| H-03 | P0-E | DONE separate full Go modules (3.2.3 only copied main.go and main_test.go), all test-stage markers/CI/prebuilt | Docker build and real CI |
| H-04 | P0-C | DONE Linux/Windows Go, PS static; claiming abandonment, recovery | Windows native |
| H-05 | P0-A | DONE Linux; Windows static incl local maint operations and offline evidence | Windows native |
| H-06 | P1 | DONE Guard, durable replay boundary | Native full disk |
| H-07 | P0-C | DONE Linux/Windows Go, PS static; hold.json/journal/quarantine/local release | Windows native |
| H-08 | P1 | DONE source/account memory-bounded loginLimiter and security_audit | – |
| H-09 | P1 | DONE actual Guard version, inventory-only old agents, compatibility | – |
| H-10 | P0-B | DONE Linux/Windows Go, PS static; no execute kill, executor lock/MSI | Native |
| H-11 | P1 | DONE Linux chroot; Windows implemented: upgrade-transaction.json, previous-release, RecoverUpgrade/Rollback | Windows native, full disk |
| H-12 | P1 | DONE docs/code argument verification | Real distribution execution |
| H-13 | P1 | DONE restore revoke randomblob(32), keep reconciles DB, paused plans/unknown jobs/audit | Container run |
| H-14 | P2 | DONE reviewed reachability and removed dead components | – |
| H-15 | P2 | DONE reviewed sinks (esc/e/escape/display, encodeURIComponent/URLSearchParams, CSV), CSP, audit | Digest pinning and govulncheck |
| N-01 | P0-B | PARTIAL isolated executor, static only | Real kernel update Debian/Ubuntu/Rocky |
| N-02 | P0-A | DONE locally verified code, Windows static | Windows native |
| N-03 | P0-B | DONE possible mutation unknown/hold, valid pre-mutation denial action, invalid result unknown | Native |
| N-04 | P0-E | DONE delivered-code/Home permission tests | CI |
| N-05 | P0-C | DONE late_report, idempotency, binding/event | – |
| N-06 | P1 | DONE shared strict grammar, uppercase KB exclusions | – |
| N-07 | P1 | DONE security guarantees and limitations documented | – |
| N-08 | P0-C | DONE Linux/Windows Go, PS static; delivery class/archive and inventory | Windows native |
| N-09 | P0-D | DONE DOCKER-USER and loopback docs | Real host verification |
| N-10 | P2 | DONE resolveWall, DST gap/one run, dstNotice | – |
| N-11 | P2 | DONE _FILE secrets and warnings | – |
| N-12 | P2 | DONE removed Enterprise branches/dead TUF/releaseProof/versionIsNewer/bootstrapTicket/legacy proxy tips | Old signingMode/TUF fields inert |
| N-13 | P0-B | DONE static PS, worker exceptions unknown + hold | Windows native |
| N-14 | P1 | DONE Go unit, PS static; boot counter/tick and two-minute legacy tolerance | PrefetchParameters\BootId target verification; uptime fallback |
| N-15 | P2 | PARTIAL mem_limit/memswap_limit (2g), cpus (2), Trivy 270 s leased queue/report cap, PDF 500 rows per section | Load test |
| N-16 | P2 | PARTIAL uncompressed packages, 16 identical files on Go 1.24.7 | Pinned images and Go 1.27 |

## Changed files (cumulative)

The original detailed per-file register is preserved in the prior Git revisions. The following English register groups related files by stage; use git show on the listed commits for the full file-level diff.

| Stage | Files and changes |
|---|---|
| 1 | schedule.mjs (idempotent late_report/local_hold ALTER; late result, attested release/fresh inventory in transaction, advisory hold stops dispatch, result-list verification); public/scheman.js (attestation dialog, scan/release running, late evidence); schedule-claim.test.mjs (attestation/freshness); job-integrity.test.mjs (4 new tests). |
| 2–3 | IMPLEMENTATION_STATUS.md new; guard/main.go exact JSON tags/strictDecode/channel grammar/subcommands/version; shared_strict.go; replay.go monotonic replay; release.go/release_cli.go; lock_linux.go/lock_windows.go exclusive locks, hard-link checks, no symlinks; integrity.go correct manifest comment; hardening_test.go 11 new tests. |
| 4 | agents/go/main.go new work/execute/observe/recoverState/resume/deliver, httpError, tolerant decoding, Guard version, allowlist systemctl show/systemd-run fixed argv/dpkg --audit/rpm -qa --quiet/apk info -e, applyUpdates states, --execute/--release-hold/--hold-status. executor.go (systemd-run/session, runPackageManager/runBounded, failureState, packageStateConsistent, releaseHold), jobstate.go (journal/hold/active marker/result,/proc/locks, package detection), shared_strict.go identical copy, jobstate_test.go 18 tests; service TimeoutStartSec=1h and hardening, OpenRC rc_cgroup_cleanup="no"; schedule.mjs codes and deliveryDiagnostic. |
| 5 | package.json/package-lock.json, agents/go/main.go, Runner.ps1, build.py versions/Guard binding; home-build and home-setup-isolated read version/guard source. |
| 6a/6d | home-setup-isolated.test.py extension libraries/ld.so.cache/stdlib/bin/sh, signed owner/attacker fixtures, fixture Guard release-verify/bootstrap, runtime 3.2.0 maintenance-check, maint_suite offline repair/uninstall/tampering/foreign-key server/failed-successful upgrade/downgrade/migration. |
| 6b | tools/release-sign go.mod/main.go/main_test.go keygen/pubkey/sign/verify; canonical integer JSON, duplicate rejection, key ID match, private key mode 0600. release_verify.py RFC8032 canonical S, strict JSON, manifest/index, private staging/safe parents/flat ZIP, codes 32–37, verify/inspect. trust-linux.py bootstrap/no overwrite/Guard rotation/add-local/verify-package. Guard trust dir separate, no decimals/exponents; guard/crosscheck_test.go; release-verify.test.py RFC8032/OpenSSL/Go/staging/ZIP/index attacks. |
| 6c | executor.go/main.go/jobstate_test.go --maintenance-check [--lock-held] exits 0/3/4/5. |
| 6d | build.py release.json/sig, index/status/trust sheet, env signer, key outside source/self-check, embedded key/verifier. install-online-linux.py downloads/stages, 3.3.0+ local commands, verified legacy migration/uninstall, typed key ID and --verify-zip. maint-linux.py/patchplan-home-maint; setup.sh preflight-independent verify and trust bootstrap; install.sh, upgrade-linux.py maint installation/rollback cleanup; configure-guard-linux.py runtime_version/recovery_phase/maintenance-check (older rules for pre-3.2.0), verify maint if listed; uninstall-linux.py journal_gate, retained-&lt;timestamp&gt;-*.json, removes tool; preflight-linux.py required files. home-packages.mjs/server.mjs/public/app.js signed index, releaseTrust status/key/hash, GUI instructions. home-download/home-package/home-online/home-build tests; test-release-signer.mjs/test-release-key.mjs/release_fixture.py disposable keys. |
| 7a | agents/windows/go/job/{job.go,journal.go,state.go,shared_strict.go,job_test.go,client.go} strict journal/hold/diagnostic/quarantine/MaintenanceCheck, 12 tests; runner_windows.go/main_windows.go no execute timeout, report HTTP status, executorActive (executor.lock/MSI), exits 10/11/12, --maintenance-check; shared source checks, schedule.mjs uppercase KB exclusions. |
| 7b–7d | Runner.ps1 new journal/hold main flow; build.py no hardcoded Guard version, Windows extras/embedded verifier. New ReleaseVerify.ps1 and Maint-Windows.ps1; install-online-windows.ps1/Setup.ps1/Upgrade-Windows.ps1/Uninstall-Runner.ps1 verify/bootstrap/maint/offline evidence; public/app.js Windows commands/home-build launcher order and key. |
| 8 | network-boundary.mjs (new), server.mjs, home-https.mjs, Dockerfile, compose.yaml, compose.home-https.yaml, .env.example, README, network-boundary.test.mjs: H-02/N-09. |
| 9a–9g | home-login/server/login-limits: H-08; upgrade-linux/maint-linux/configure-guard-linux/install.sh/Go main and tests/Upgrade-Windows/Maint-Windows/chroot test: H-11; backup/schedule-claim: H-13; schedule/scheman/dst: N-10; compose.secrets/server/README: N-11; compose: N-15; build.py/reproducible-build: N-16. |
| 10a | Removed security.mjs, agent-download.mjs, agents/linux/patchplan-runner.py, patchplan_inventory.py, Get-PatchplanAgent.sh, agents/windows/Get-PatchplanAgent.ps1, linux-package-managers.test.py; modified schedule/home-login/Go main and tests/Transport.ps1/schedule-claim/server-lock/network-boundary/windows-journal. |
| 10b | Windows-Deployment.ps1 and home-windows-lifecycle.test.ps1 H-04. |
| 11 | Dockerfile/.dockerignore/.gitignore, new ci.yml/release-gate.py/release-gate.test.py/check-ps-structure.py (formerly psbrace.py), release-verify.test.py. |
| 12a–12d | public/app.js/server/home-access/home-https/worker/index.js/home-https.test.mjs/new frontend-safety; integration-export/integrations tests; reports.mjs; new security/compatibility docs and updated status. |
| 13a–13d | README/CHANGELOG; public JS/HTML cache tags/compose/frontend-safety; schedule/app/schedule-claim/compatibility/README/CHANGELOG old agent restriction; backup/schedule-claim/README/compatibility restore keep. |
| 14a–14c | upgrade-linux/chroot test rollback refusal; Maint-Windows/README/new migration and matrix; implementation report. |
| 15–17 | See cross-review records and Git commits for K-01–K-15. |

## Completed tests

Historical tests executed on 2026-12-19; see TEST-MATRIX.md for final original-review results.

| Stage / command | Result | Type |
|---|---|---|
| Source/handover sha256sum | Match | Verification |
| Stage 1 Node timezone Europe/Stockholm | 108/108 existing + 4/4 job-integrity | In-process mock DB |
| Guard vet Linux/Windows and go test -count=1 -v (1.24.7) | 14/14, 3 existing/11 new; Windows binary compiles | Linux unit, Windows cross-compile only |
| Linux GOTOOLCHAIN=local go test -count=1 -modfile=alt.mod ./... | PASS 18 old+18 new: flock/POSIX /proc/locks, WaitDelay detached child, signal unknown | Fake TLS server/stub executor, no apt/dnf/systemd |
| Stage 5 Node | 113/113 | In-process |
| Stage 5 Python | home-build, enrollment, online, linux-package-managers, policy PASS; chroot missing libz BLOCKED | Mock |
| 6a chroot unshare -Ur | PASS 3 sections, prior block fixed | Fixture enrollment/agent/Guard |
| release-verify.test.py | RFC8032 tests 1–3, SHA(abc), OpenSSL 3.0.13/Go, 20+ attack cases PASS | Unit/cross-implementation |
| release-sign and Guard go test | 2 and 15 incl Python→Guard parity PASS | Unit |
| 6d full regression | Guard vet/test, signer, Linux alt.mod vet/test, Windows Go, Node 113/113, Python home-build/online(10)/enrollment/policy/legacy package managers/release-verify PASS | Unit/integration |
| 6d chroot with/without 3.2.3 | PASS 7/5 sections incl migration 3.1.11→3.2.0 rollback, offline repair/uninstall, signed 3.2.0→3.2.1 | Fixture chroot, no real managers/systemd |
| Windows Go test, GOOS=windows vet/build | 12 job tests PASS; binary built | Platform-independent unit, adapter cross-compiled |
| psbrace.py (workspace/work) | All .ps1 incl baseline okay | Structure heuristic only; PowerShell BLOCKED |
| Stage 7 regression | Node 113/113, home-build/online/enrollment/policy, shared and Git checks PASS | Unit/integration |
| Stage 9 Node | 125/125 (network 6, login 4, DST 1, restore revoke 1 new) | Unit/integration |
| Chroot with/without baseline | PASS 8/6 sections, rollback and upgrade crash | Chroot |
| reproducible-build.test.py | 16 identical files Go1.24.7 alt.mod | Two clean builds |
| Compose base/HTTPS/secrets config | Correct render | Config only; no daemon |
| Stage 10–11 | Node 120/120 (4 legacy/Enterprise removed, one Home added), Linux Go, gate, chroot, filtered-context Node/Python PASS | Simulation; Docker/CI BLOCKED |
| Stage 12 Node | 124/124 (frontend 4, integrations +1) | In-process |
| npm audit --omit=dev --json | 0 vulnerabilities, 7 prod deps | npm registry |
| go install golang.org/x/vuln/cmd/govulncheck | BLOCKED proxy.golang.org | – |
| Stage 13 full regression | Node 126/126; Guard/signer/Windows job and cross-build/Linux alt.mod vet/test; Python release-verify/gate/home-build/online/enrollment/policy/reproducibility; shared, PS structure (21), Git, chroot 6/8 and three Compose configs PASS | Native/Docker/CI BLOCKED |
| 14a chroot with/without baseline | 8/6 PASS, refusal of pre-3.3.0 rollback | Chroot |
| 14b check-ps-structure.py | PASS 21 files | Structure only; Windows rollback BLOCKED |

## Technical decisions

T38–T52 are recorded in the cross-review sections above. Earlier decisions (historical, including superseded decisions):

| # | Decision and rationale |
|---|---|
| T1 | Late result for unknown stored in late_report; reply {ok:true,late:true}; status unchanged. Agent can acknowledge journal while server retains hold. Additive API1. |
| T2 | Release requires attestation noActiveMutation:true, packageStateChecked:true, note 10–500 chars and inventory received after max(started,finished). Token inventory not independent proof; document local inspection, HTTP audit in home-access and host_agent_event. |
| T3 | Poll localHold is advisory. Server stops mutating jobs but cannot release host; stolen token can report null but actual local hold persists. |
| T4 | Canonical integer JSON release.json lists file names/sizes/SHA256, product/edition/platform/arch/version; sorted keys, compact separators ASCII. Ed25519 exact bytes; signed index covers ZIPs/launchers; manifest.json v1 retained as installation pin to minimize changes. |
| T5 | tools/release-sign PKCS#8 PEM, keygen or openssl genpkey -algorithm ed25519. build.py signs only with PATCHPLAN_RELEASE_KEY outside tree, PATCHPLAN_RELEASE_PUBKEY and PATCHPLAN_RELEASE_SIGN_TOOL set; Python self-verifies each signature. Otherwise UNSIGNED-DEVELOPMENT. Docker uses signed prebuilts, never private key. |
| T6 | Guard release-verify/rotation-verify/trust-show/version. Separate trust store /etc/patchplan-home-release-trust/release-keys.json, Windows C:\Program Files\Patchplan Home Release Trust because inventory hosts lack policy. Launcher carries key and verifier; compare independent RELEASE-TRUST.txt then type key ID. Server distributes, never establishes trust; Python and PS5.1 lack standard-library Ed25519. |
| T7 | systemd-run --unit=patchplan-home-exec-&lt;job-id&gt; --wait without ProtectKernel*, root-owned local journal revalidated with Guard, not arbitrary argv; identify process via unit cgroup including detached children, not PID. OpenRC inherited flock FD and manager locks. |
| T8 | No kill after start; timeout yields unknown and hold; deadline only before start. Historical systemd settings TimeoutStartSec=infinity and KillMode=process for agent unit. |
| T9 | Byte-identical strict JSON/grammar shared file in Guard and Linux Go (later Windows too), CI checks; independent modules without dependencies. |
| T10 | Replay u-&lt;deadline&gt;-&lt;id&gt; under flock; floor.json advances monotonically to highest removed deadline (older than now−48h). Deadline <= floor denied; actual admitted deadlines only prevent permanent lockout from temporary clock advance. |
| T11 | Planned explicit restore tokens revoke/keep; memory sessions disappear on required restart; protect revoked tokens. |
| T12 | Always reserveJob:true but no claim with hold, active executor or undelivered result. false would cause 3.2.3 immediate start. 3.3.0 offers none with hold; old server reoffers till window closes. |
| T13 | Activity = executor.lock in /proc/locks OR active unit OR package lock/process OR executor started under 90s ago; probe acquires nothing. Avoid PID reuse and interference with manager. |
| T14 | Failed reboot failed; unobserved within 10 min unknown without local hold because package state unchanged; server unknown blocks until verification. |
| T15 | Root-only patchplan-agent --release-hold &lt;CODE&gt; [--package-state-repaired] refuses active executor/unit/manager, requires clean dpkg --audit/rpm -qa/apk info or explicit repaired confirmation; local root outside boundary. |
| T16 | setup.sh verifies own package using local trust or PATCHPLAN_HOME_TRUST_KEY before preflight. Does not protect manipulated setup.sh itself: external launcher/maint verifies first. |
| T17 | Bootstrap never overwrites store; new key only signed rotation or typed add-local, no blind TOFU or silent key change. |
| T18 | 3.3.0+ maint downloads index/ZIP as data, index verified by local keys, package by installed Guard, then verified setup.sh --upgrade; Guard final authority. |
| T19 | Repair/uninstall blocked only by possible active mutation (--maintenance-check). Inactive journal renamed retained-&lt;timestamp&gt;-pending.json at uninstall, hold remains including future reinstall (Linux). Never send unknown flags to pre-3.2.0 runtime (may start normal cycle). |
| T20 | --confirm WORD substitutes typed confirmation for noninteractive root; explicit local consent, automation/testing. |
| T21 | Throwaway signing keys via Node test-release-signer.mjs or Python release_fixture.py (RFC8032 TEST1); Go/OpenSSL cross-check, no repo keys, Node tests need no Go. |
| T22 | Windows PowerShell execute worker exclusively holds executor.lock; Go and maint use no-share open, sharing error active; Global\_MSIExecute activity, 90s startup grace; no PID handling or kill. |
| T23 | Windows --run-job exit 10 hold, 11 active, 12 undelivered; Runner continues inventory, ignores offers, unlike older blocked inventory. |
| T24 | Windows boot PrefetchParameters\BootId + monotonic TickCount64; LocalDateTime − LastBootUpTime fallback; avoid string comparison false verified. |
| T25 | Windows uninstall moves journals, hold, rejected results to Patchplan Home Guard\retained-&lt;channel&gt;-&lt;timestamp&gt; before agent directory removal. Guard retained. Historical design: hold does not apply to a new Windows install; server unknown requires admin fresh inventory release. |
| T26 | PS verifier does not re-encode JSON; signature covers exact bytes, signer rejects noncanonical JSON; PS5.1 lacks canonical encoder but strict fields. |
| T27 | Explicit PATCHPLAN_BACKEND_TRANSPORT; Compose loopback-proxy trusts gateway from /proc/net/route; no choice/no TLS fails startup. Existing backend must choose at upgrade. |
| T28 | HTTP modes only configured proxies (others 403); internal loopback health allowed. Unauthorized LAN direct access denied even if accidentally published. |
| T29 | Persistent upgrade marker in agent state is dynamic hold; single previous backup. Prevent mixed-files job execution after power loss; only verified old release restored. |
| T30 | Uncompressed ZIP entries independent of zlib; about 2x agent package size. |
| T31 (historical) | Gate signing scope for signed prebuilt Docker, full acceptance requires pinned bases/native evidence. Earlier windows-native.json/linux-native.json format replaced by K-01 and K-13; staging builds not approvals. |
| T32 | schedule.mjs Enterprise branches replaced by hard error for enterprise:true. |
| T33 | Ignore integration signing key rather than reject. Table never existed in Home, export failed in 3.2.3; retain policies without adding functionality. |
| T34 (superseded by T42/K-04) | Earlier retained Windows 12h execution limit pending native verification; termination produced OUTCOME_UNKNOWN and hold (R-W1). Replaced by PT0S. |
| T35 | Minimum mutating agent 3.2.0. Older 2.2.0–3.1.x poll/inventory/Trivy but no offer/claim to prevent security bypass; planned jobs wait until local upgrade; API1. |
| T36 | Restore keep reconciles each snapshot token with current DB, fails without DB; revoke required without history. |
| T37 | Both OS reject rollback to saved release without local maint (pre-3.3.0 unsigned). Reinstall instead; only locally verified previous versions allowed. |

## Work in progress

No unfinished work in the original delivery.

## Next steps (sequence)

1. Historical delivery patchplan-home-3.3.0-dev-crossreview-final-EJ-RELEASEGODKAND.zip (Git-ready with history, no node_modules, alt.mod, keys/databases), SHA256SUMS, not release-approved.
2. Owner steps (BLOCKED in original review): real docker build with all test stages, Linux/Windows CI, native matrix, pin digests, Go 1.27.5, owner signing, release build with buildx metadata/provenance, manifest-digest Trivy scan, release-gate.py v2 evidence. Use the current acceptance plan for exact build command (mode=max).
3. No publication or new baseline without owner approval.

## Remaining risks and blockers

| Blocker | Impact | Handling |
|---|---|---|
| No Windows, PowerShell 7 installation blocked by session security | Runner/installers not executed | BLOCKED, native Windows CI |
| No systemd PID1/real distributions | N-01/kernel/executor not native; hardened service systemd-run D-Bus path unverified | Stub executor/fake server; native required |
| Design risk | Daemon started directly by postinst may remain in executor cgroup; KillMode=process does not kill it | Hold logic uses locks and manager processes, not cgroup contents |
| Go 1.27 unavailable proxy.golang.org | Go1.24 alt.mod local | Deviation; source compatible with 1.24 |
| No Docker daemon/registry | Build/scan/pinning impossible | BLOCKED; release builder supplies digests |
| No production key (intentional) | No artifact release-approved | Fixture keys only |
| Launcher trust depends on administrator actually comparing hash to independent sheet | Unchecked server command trusts server | GUI/launcher explicit, typed key ID; 3.3.0+ local tool; documented residual risk |
| Windows Runner/ReleaseVerify/Maint/Setup/Upgrade/Uninstall/launcher static only | PS syntax/semantic defects possible | BLOCKED; original recommendation CI PSScriptAnalyzer/Pester and end-to-end Windows 10/11 and Server 2019/2022; current acceptance requirements govern supported matrix |
| Chroot uses fixture Guard/runtime | release-verify/maintenance-check emulated there | Real Go tests incl Python↔Guard parity; native E2E BLOCKED |
| R-W1 resolved by K-04 | PT0S/IgnoreNew and normalization replace 12h | Native Windows A25 still BLOCKED |
| Build chain simulation only | Real Docker may differ (apt-get, Go, final RUN, external images) | Never count simulation as build; release builder/CI run real build |
| K-13 real buildx field placement unverified | Correct build may be rejected | Fail closed; reviewed adjustment, never remove control |
| govulncheck unavailable | Go1.27.5 standard-library vulnerabilities not scanned | No external Go dependencies, release builder runs govulncheck in CI |
