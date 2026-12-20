# Patchplan Home 3.3.0 – cross-review response K-01–K-09

**Status: DEVELOPMENT CANDIDATE – NOT RELEASE-APPROVED.** Patchplan Home 3.2.3 remains the official baseline.

Source: `patchplan-home-3.3.0-dev-EJ-RELEASEGODKAND.zip`, SHA256 `f2d50f815546ad79a7d8a2f5f36d5b9395a3b5bb4ce1095d0ef48b337f29b979`, commit 6fdfe66; ChatGPT's post-review remediation assignment.

Scope: Home only, no Enterprise code; server 3.3.0, agent/package/Guard 3.2.0, API 1; no new product features, publication, production signing or new baseline. Every finding verified against source before changes. Line numbers and results refer to the original review delivery/environment (see TEST-MATRIX.md); chroot, mocks, static analysis and cross-compilation never count as native. Some historical details, including evidence schema v1, are superseded by subsequent K-10–K-13 fixes.

## K-01 – release gate test evidence verification (P0)

**Confirmed and root cause:** release-gate.py in 6fdfe66 lines 98–106 accepted windows-native.json and linux-native.json when result == "PASS" and version matched, without binding commit, platform, tests, artifacts or trust. Evidence was a placeholder without schema or trust model.

**Fix:** versioned acceptance-requirements.json lists 12 platforms (Debian 12/13, Ubuntu 24.04 amd64/arm64, Rocky, Fedora, Alpine, openSUSE Leap, Windows 11/Server 2022/2025, server-image), mandatory tests and allowed environments; Linux/Windows only vm and physical. Evidence v1 includes server/agent/Guard/API versions, commit, index SHA-256, CI/manual source, builder/tool versions, OS/version pattern/arch/environment, timestamps, tested artifact hashes and individual test IDs/results/logs/hashes; server-image includes image and resolved base-image digests. Trust model: every document signed by separate Ed25519 acceptance key pinned with --evidence-pubkey, not release key. Owner verifies GitHub artifact attestation via gh attestation verify before signing CI evidence and reviews manual native evidence before signing. Logs bind commit, test ID, RESULT PASS and hash. Gate requires clean checkout of exact --git-commit. Synthetic fixtures marked synthetic: true, rejected, only generated in temporary directories using disposable keys. acceptance-evidence.py records and assembles, never signs or invents results.

**Files:** release-gate.py:262 verify_evidence, :384 clean_checkout and main; release/acceptance-requirements.json; acceptance_fixture.py; acceptance-evidence.py; docs/RELEASE-ACCEPTANCE.md.

**Regression tests:** evidence_tests rejects minimal PASS/version JSON, incorrect commit or component/API version, wrong index, missing platform including arm64, missing mandatory test, duplicate/unknown test ID, BLOCKED/SKIPPED/FAIL/NOT_APPLICABLE, incorrect artifact hash/untested artifact, wrong arch/OS version, container claiming native, CI without/with altered attestation, wrong base-image digests, future/out-of-period timestamps, missing tool versions, tampered document/log/unbound log, foreign key, release key reused as acceptance key, unknown platform, synthetic evidence. Recorder output accepted, failed command stays FAIL, CLI succeeds only when all conditions fulfilled.

**Actual:** PASS. Clean checkout after 5f0143a passed synthetic CLI path. Local changes correctly rejected for uncommitted changes. In Docker build without .git, commit cannot be checked and gate rejects full scope.

**Risks/deviations:** Sigstore cannot be verified offline; relies on owner signature after gh attestation verify. Trust depends on correct acceptance key handling. Added ubuntu-24.04-arm64 because linux-arm64 distributed (spec K-06). Replaced --native-evidence with --evidence and --evidence-pubkey. **Commits:** 5f0143a, 6d3da93 (recorder/test).

## K-02 – CI ignored failed migration (P0)

**Confirmed and root cause:** ci.yml in 6fdfe66 lines 35–38 used curl … && sha256sum -c … && … test.py || echo "::warning::…" so failed tests became warnings; digest from CI variable. Missing input and failed tests shared || branch.

**Fix:** new ci-migration-test.py runner exit codes 0 PASS, 1 FAIL (test fails, signal or timeout), 2 BLOCKED (missing/unavailable baseline), 3 FAIL (mismatching baseline SHA-256). Always writes result; PASS requires migration variant actually ran. Pin SHA-256 in release/baseline-3.2.3.json, require Home 3.2.3 source archive. Dedicated, unmasked migration-323 job; release-readiness needs linux/migration-323/windows and verifies migration PASS for same commit before attesting. Reviewed error masking in workflow, Dockerfile and scripts; CI Python loop uses set -e. Remaining || outside tests in agents/linux/install.sh:47 (systemctl is-enabled … 2>/dev/null ||) is legitimate old unit existence check, not masking test. Docker markers only after successful suites (|| { cat log; exit 1; }). Removed cp … 2>/dev/null from migration docs (K-09).

**Files:** ci-migration-test.py:49, baseline-3.2.3.json, ci.yml:40/:84, Dockerfile test loop.

**Tests:** correct baseline/test PASS; absent argument/file or HTTP URL BLOCKED; tampering FAIL (3); failed test, SIGKILL or timeout FAIL; exit 0 without migration variant FAIL. Static checks absence of masking and dependency. **Actual:** PASS, actual pinned 3.2.3 migration in user-namespace chroot MIGRATION 3.2.3: PASS, not native. CI BLOCKED (no runner). **Risk:** CI intentionally red until PATCHPLAN_HOME_323_ZIP_URL set. **Deviations:** none. **Commit:** dd1103a.

## K-03 – Docker image digest checks (P1)

**Confirmed and root cause:** release-gate.py in 6fdfe66 lines 92–96 skipped references beginning build, test-, go-agent, trivy, packages- or containing ${. This accepted buildpack-deps:latest, trivy-evil/image and packages-${X}; digest length unchecked; COPY --from and RUN --mount unchecked. Text matching instead of parsing stages.

**Fix:** check_dockerfile parses continuations, global ARG, FROM --platform=, named/numbered prior stages and scratch. External FROM, COPY/ADD --from, RUN --mount=…from= and # syntax= require @sha256: with exactly 64 lowercase hex characters. Rejects unresolved variables, image build args without allowlist (# release-gate: arg NAME=a|b, each value tested), URL ADD, ONBUILD, flags other than --platform. Dockerfile allows PATCHPLAN_PACKAGES=build|prebuilt and adds build-args stage rejecting other values, marker required by final image. Server-image evidence includes resolved base digests compared with pinned references. Update procedure documented.

**Files:** release-gate.py:172, Dockerfile:25/:28, docs/RELEASE-ACCEPTANCE.md section 3, .dockerignore.

**Tests:** valid digest; short/long/uppercase/invalid chars/wrong algorithm; unpinned external image; false/internal future stages; ARG resolving unpinned; build arg override build|evil; unresolved ARG; valid/numbered stage, scratch, --platform; external COPY --from with/without digest; RUN mount from; syntax directive, URL ADD, ONBUILD, invalid flag. **Actual:** PASS; four unpinned base images correctly rejected. **Risks/deviation:** registry-1.docker.io and ghcr.io denied by proxy; no real digests, none invented, pinning BLOCKED. External --build-context CLI arguments not visible to gate; prohibited and recorded in evidence (later addressed by K-13). **Commit:** 5f0143a.

## K-04 – Windows interrupted running package mutation (P0)

**Confirmed and cause:** Install-Runner.ps1:259 and Windows-Deployment.ps1:59 in 6fdfe66 set -ExecutionTimeLimit (New-TimeSpan -Hours 12), previously identified R-W1/R-05. Go execute worker has no timeout (runner_windows.go operation != "execute"), WinGet upgrades timeout -1; only read helpers can be killed (Guard 15 s, export/inventory and curl 35 s). No Stop-ScheduledTask/taskkill/Stop-Process; upgrade/repair/rollback/uninstall refuse executor.lock or MSI activity. Default Task Scheduler template limit retained; upgrades only changed task action.

**Fix:** New-HomeTaskSettings uses [TimeSpan]::Zero (PT0S), MultipleInstances IgnoreNew, DontStopIfGoingOnBatteries, DontStopOnIdleEnd. Set-HomeTaskSettings normalizes existing tasks, retains Enabled, rejects running task PPH_TASK_BUSY and verifies application PPH_TASK_SETTINGS. Called by Install-Runner update, Setup resume, Maint-Windows repair and Upgrade-Windows after file replacement while disabled. Maint-Windows Status warns about remaining limit. Journal, executor lock, MSI check, OUTCOME_UNKNOWN and local hold unchanged; deadline only blocks start.

**Files:** Windows-Deployment.ps1:57/:66, Install-Runner.ps1:257, Setup.ps1:155, Maint-Windows.ps1:162, Upgrade-Windows.ps1:250, docs/SECURITY-MODEL.md.

**Tests:** windows-task-policy.test.py checks no finite limit, centralized settings, normalization paths, no stop/kill, no execute/WinGet upgrade timeout, mutation refusal. PowerShell stub tests cover new install, enabled/disabled old tasks, no rewrite of correct task, running task unchanged, failed settings application. Go TestLongRunningInstallIsNeverCancelledByDeadline exceeds start window and 12 h; existing TestInterruptedInstallIsUnknownWithHoldAndNeverRepeated, TestClaimAndResultCanBeRetriedWithoutInstallingTwice (CLAIM_ABANDONED), TestExecuteFailureIsUnknownWithHold, TestActiveExecutorIsObservedNotFinalised, TestRestartUsesBootCounterAndMonotonicUptime. Native scenarios in acceptance plan cover long installations, concurrent starts, upgrade/uninstall during mutation, interruption and reboot.

**Actual:** static/Go PASS, cross-compile and GOOS=windows go vet PASS (not native), PowerShell and Windows native BLOCKED, CI Windows job not run. **Risks:** genuinely hung process blocks channel until administrator intervenes (intentional, shows missing contact/hold, never success); verify Set-ScheduledTask -Settings preserves triggers/principal on all versions. **Deviations:** none. **Commit:** f0768b2.

## K-05 – release gate documentation (P1)

**Confirmed and cause:** migration 2.3 and README had incomplete gate commands without --dockerfile and obsolete evidence; shell placeholders invalid syntax; PowerShell in bash block; backup suppressed errors. Docs predated final CLI.

**Fix:** commands aligned with signing-only/full gate including --dockerfile, --evidence, --evidence-pubkey, --git-commit. Describe distinction, native evidence production/verification, digest pinning, artifact checks, separate keys. Rotation example verified; all migration bash blocks checked with bash -n. Consistent NOT RELEASE-APPROVED and 3.2.3 baseline.

**Files:** README (Signed agent packages, Verification), MIGRATION-ROLLBACK 2.1–2.6, 3, 6.2; new docs/RELEASE-ACCEPTANCE and ACCEPTANCE-TEST-PLAN, docs/COMPATIBILITY and SECURITY-MODEL, TEST-MATRIX, IMPLEMENTATION-REPORT reference.

**Tests/actual:** bash -n PASS; release-sign rotation example signed/verified; gate commands match release-gate.test.py. Docker/registry/Windows commands BLOCKED. **Deviations:** none. **Commits:** fe224cf, 6d3da93 (acceptance plan), delivery documentation commit.

## K-06 – complete release artifacts (P1)

**Confirmed and cause:** verify_index in 6fdfe66 lines 272–283 accepted correctly signed incomplete indexes; duplicate entries silently overwrote dictionary values, unknown fields/order/version unchecked. All Python/Go/PowerShell verifiers accepted correctly signed packages missing maint-linux.py, Guard or verifier. Gate ignored metadata/unexpected files. No shared completeness definition; signature substituted for semantic verification.

**Fix:** packaging/release-contents.json (patchplan-home-release-contents-v1) defines targets, package names, launchers, metadata and exact file lists. Identical copies in Guard via go:embed, Python and PowerShell; server reads original, check-shared-sources verifies copies. Installed verifiers reject signed packages lacking mandatory file. Index checks exact fields, valid version, strictly sorted unique entries (including case-insensitive), reasonable sizes/hashes, complete artifact set; server also canonical JSON excluding duplicate keys. Gate additionally requires exact file set, no unexpected or case-colliding files, metadata/SHA256SUMS/INSTALL-SHA256SUMS/RELEASE-TRUST.txt matching index, internal manifest index version/package.json component versions/correct filename target/exact contents.

**Files:** packaging/release-contents.json, guard/release-contents.json, release_verify.py:250/:282/:298, guard/release.go:80/:354, ReleaseVerify.ps1:25/:240, Maint-Windows.ps1:261, home-packages.mjs:10/:44, release-gate.py:58/:102, check-shared-sources.py, Dockerfile definition COPY.

**Tests:** Python incomplete Linux/Windows packages, wrong arch, incomplete index/missing launcher, duplicate/case collision, ordering/unknown field, wrong edition, forbidden path, zero/oversized size, other release, extra file (installed tools accept, gate rejects), duplicate JSON key. Go hardening_test incomplete Linux/Windows and complete Windows. Launcher home-online rejects signed incomplete. Server home-package rejects duplicate entries/keys, unknown keys, noncanonical JSON, incomplete index. Gate signed negative sets: incomplete index, missing launcher, unexpected file/collision, missing metadata, mismatched sums/trust sheet, tampered package, index/manifest mismatch (arm64 entry actually amd64), extra/missing package files, other release, duplicate entry/key, wrong edition.

**Actual:** Python/Go/Node/gate PASS; PowerShell static structure checked, execution BLOCKED. **Risk/intentional deviation:** installed tools require minimum set to permit future additions; gate exact set. **Commits:** d26da1c verifiers, 5f0143a gate.

## K-07 – Trivy disk usage (P2)

**Confirmed and cause:** report size checked only after full write; indirect limits 20,000 packages, 8 MiB evidence, four minutes. stdout directly to file.

**Fix:** count piped stdout; stop scanner at 128 MiB or write failure including ENOSPC. No excess byte written. Diagnostics identify interruption during write and disk-full separately. Temporary directories always removed. Failure returns status: failed rather than throwing, isolating inventory/server; read-only scanner stop never interrupts package operation.

**Files:** trivy-central.mjs:37 runScanner, scanFailure.

**Tests:** trivy-limits.test.mjs verifies early stop (64 MiB report vs 1 MiB limit), complete normal report, disk-full diagnostic, failed result not exception and cleanup. **Actual:** PASS 3/3. **Risk:** own Trivy DB cache grows separately, limited by volume; load test BLOCKED. **Deviations:** none. **Commit:** a5496be.

## K-08 – sensitive data in login logs (P2)

**Confirmed and cause:** home-login.mjs:163–180 logged user input up to 64 chars in container log; server.mjs:60 used it as security_audit actor. Username treated as harmless.

**Fix:** log account only when matching configured account. Other values userHash = HMAC-SHA256 using per-start random unsaved key, truncated to 16 hex chars; correlate within run without exposing input. Audit actor unknown-user:&lt;hash&gt;. Per-source/account limiting unchanged.

**Files:** home-login.mjs:129 userLabel, server.mjs:60.

**Tests:** login-limits.test.mjs: password typed in username absent from events; repeated attempts same hash; configured account logged; source blocking retained. **Actual:** PASS 5/5. **Risks:** none known. **Deviations:** none. **Commit:** 687adef.

## K-09 – safe server volume restore (P2)

**Confirmed and cause:** migration 6.2 simplistic example rm -rf ./* in active volume left hidden files, deleted without verification, could target wrong volume; backup suppressed errors and used unpinned busybox.

**Fix:** backup identifies volume via Compose project and verifies labels; existing 3.2.3 image offline; SHA-256 file and database in archive verified; no suppressed failures. Rollback verifies hash/content before restoring to checked empty **new volume**, validates SQLite integrity, stops 3.3.0 without -v, starts 3.2.3 against new volume via local override. Old volume retained until verified and explicitly approved for removal. Document token consequences (including revocations after backup), local holds and migrated agents.

**Files:** MIGRATION-ROLLBACK.md:115 and :218. **Tests/actual:** bash -n all blocks PASS, Docker execution BLOCKED (no daemon). **Risk:** no real Docker-host run; included in acceptance backup-restore-during-job. **Deviations:** none. **Commit:** f915374.

## Regression protection

Original post-fix execution: Node 130/130; Go guard, release-sign, Windows engine (including Windows vet/cross-build) and Linux (alt.mod Go 1.24.7 deviation); Python release-verify, release-gate, home-build, home-online, home-enrollment, local-guard-policy, reproducible-build, ci-migration, windows-task-policy; check-shared-sources, check-ps-structure (22 files), check-git-files; chroot install (6 sections), real baseline migration in chroot, three Compose config variants and npm audit (0 vulnerabilities). All PASS (TEST-MATRIX).

Protected behaviour covered by existing/new tests: Ed25519, trust store, rotation, offline repair/uninstall, transactional upgrade, rollback, Guard policy/token/journal/replay/holds, CLAIM_ABANDONED, OUTCOME_UNKNOWN, lateReport, inventory during hold and inventory-only old agents, restore, allowlist, TLS/proxy, DST, reporting/SMTP and Enterprise separation.

## Final status

**DEVELOPMENT CANDIDATE – NOT RELEASE-APPROVED.** Production gate rejects due to unpinned bases, missing signed native/build evidence and owner-key signing. No security control weakened and no evidence fabricated. Patchplan Home 3.2.3 remains official baseline.
