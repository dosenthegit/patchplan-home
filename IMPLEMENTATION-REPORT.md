# Patchplan Home 3.3.0 – Security & Reliability: implementation report

> **Supplemented after cross-review:** CROSSREVIEW-RESPONSE.md covers K-01–K-09. R-05 (Windows 12-hour limit) was fixed in K-04, R-06 (Trivy report size) in K-07 and R-08 (usernames in login logs) in K-08. Gate commands and evidence requirements are in docs/RELEASE-ACCEPTANCE.md. All other material below describes the pre-cross-review delivery, including historical risks subsequently resolved.

**Status: DEVELOPMENT CANDIDATE – NOT RELEASE-APPROVED.** All P0/P1/P2 requirements were implemented and regression tested where the original environment permitted. Release blockers: native matrix (Debian, Ubuntu, Rocky, Fedora, Alpine, openSUSE, Windows 11/Server 2022/2025), PowerShell execution, Docker build and image scan, CI, digest-pinned base images and Go 1.27.5, owner-key signing. The release gate (scripts/release-gate.py --scope release) intentionally rejects the delivery.

Home Edition only. No Enterprise code or infrastructure introduced. Enterprise remnants removed after reachability review.

## 1. Source and traceability

| Item | Value |
|---|---|
| Source | source/patchplan-home-3.2.3.zip, SHA256 `5e1ea256ae025b4fd272b9ea52a722ad503bda9cf4bc6e49b8314e63ee38b715`, verified before work; every handover SHA256SUMS entry matched |
| Governing specification | IMPLEMENTATION.md. Claude-review.docx and ChatGPT-review.docx are evidence; specification takes precedence (e.g. H-06 P1) |
| Baseline | c1f6f6a = unchanged 3.2.3 |
| Work | Logical commits on main, git log --oneline c1f6f6a..HEAD; 127 affected files (46 new, 74 modified, 7 removed); full diff git diff c1f6f6a HEAD |
| Versions | Server 3.3.0, package release/Linux/Windows/Guard 3.2.0, API 1 |
| Progress | IMPLEMENTATION_STATUS.md (stages, files, test log, decisions T1–T36, risks) |
| Test evidence | TEST-MATRIX.md |
| Operations | MIGRATION-ROLLBACK.md, docs/SECURITY-MODEL.md, docs/COMPATIBILITY.md, README.md, CHANGELOG.md |

## 2. Status by finding (31 IDs)

**DONE:** implemented and regression-tested in original environment. **DONE (native BLOCKED):** code ready, unit/integration/chroot tested, native acceptance outstanding. **PARTIAL:** environment prevents fulfilling part of requirement. Line numbers refer to original delivery HEAD.

### P0-A Trust chain and local maintenance

**H-01 – Hash from same server does not prove origin. DONE Linux; Windows implemented but not executed, native BLOCKED.**

- Ed25519 signing over canonical release.json (patchplan-home-release-v2), product/edition/platform/arch/version and per-file name/size/SHA-256. Signed release index and independently published trust sheet. Launcher contains public key/verifier, so launcher SHA-256 is sole trust decision. setup.sh and Setup.ps1 independently reverify. Local trust store bootstrap never replaces existing store; Guard-verified rotation and add-local; UNSIGNED-DEVELOPMENT cannot install, no unsigned fallback.
- Files: tools/release-sign/main.go, packaging/build.py:15 signer, release_verify.py:240 verify_release_dir/:290 extract_zip, trust-linux.py, install-online-linux.py, install-online-windows.ps1:150, ReleaseVerify.ps1:179, setup.sh, Setup.ps1, guard/release.go/release_cli.go, home-packages.mjs.
- Tests A2/A7/A9/A10/A17, including server-controlled key and correct hashes rejected before execution. Outstanding Windows verifier; production key intentionally absent.

**H-05 – Local maintenance must work without server. DONE Linux; Windows implemented not run, native BLOCKED.**

- patchplan-home-maint and Maint-Windows.ps1 provide status, repair, upgrade, rollback, verify, uninstall, hold-status, release-hold and trust. Repair/uninstall/holds work offline without token or code download. Uninstall refuses possible mutation, retains evidence. GUI shows local commands and launcher directs 3.3.0 hosts to local tool.
- Files: maint-linux.py:185 cmd_repair/:230 cmd_uninstall, patchplan-home-maint, uninstall-linux.py:69, Maint-Windows.ps1, Uninstall-Runner.ps1, public/app.js:1107.
- A17 offline repair, tampered maint files, offline mutation refusal. Windows native outstanding.

**N-02 – Server-delivered maintenance breaks trust boundary. DONE Linux; Windows implemented, native BLOCKED.**

- No server code executes without verification against administrator-established key. agent-update/agent-check/go-stage/runner-download return 410. 3.2.3 migration via new verifying launcher, never old launcher.
- Files schedule.mjs (410), server.mjs, packaging/install-online-*. Tests A17/A18/schedule-claim; Windows native outstanding.

### P0-B Package execution and systemd

**N-01 – systemd sandbox can block kernel updates. PARTIAL; static verified, native BLOCKED.**
- Agent unit remains hardened; package operations run via separate transient systemd-run executor without ProtectKernelModules, ProtectKernelTunables or ProtectControlGroups; only structured locally validated jobs; Inventory not elevated.
- agents/go/executor.go:94 executorRunArgs/:103, agents/linux/install.sh; A6. Real kernel update/reboot on Debian/Ubuntu/Rocky with clean dpkg --audit outstanding.

**H-10 – Timeout can leave unsafe package state. DONE (native BLOCKED).**
- Deadline only before start; thereafter observation, no kill. Durable journal before mutation, exclusive executor lock, respect manager locks/processes, bounded output, no automatic dpkg repair. Windows execute worker no timeout, executor.lock held throughout (sharing mode 0), Global\_MSIExecute treated as activity.
- executor.go:199 runBounded/:208, jobstate.go:312/:356, agents/windows/go/runner_windows.go:90, Runner.ps1:469. A4/A6; native WUA/WinGet outstanding.

**N-03 – Timeout/signals must yield unknown. DONE (native BLOCKED).**
- Same semantics across Go/Linux, Go/Windows, Runner.ps1: pre-mutation validation failure failed/action; uncertainty after possible mutation unknown plus hold; installed/verified require verification.
- executor.go:208 failureState, agents/windows/go/job/*.go, Runner.ps1. A4/A6; native outstanding.

**N-13 – Windows installation exception must yield unknown. DONE (PowerShell BLOCKED).**
- Runner.ps1 persists mutationStarted before mutation; later exception unknown plus hold, earlier failed/action with code. Go worker error unknown plus hold.
- Runner.ps1, job/job.go; A4 Go path, windows-journal.test.ps1 not run. PS5.1/7 and native outstanding.

### P0-C Job integrity and recovery

**H-04 – Abandon claiming offline without rerun. DONE (native BLOCKED).**
- Definitely unstarted claiming becomes CLAIM_ABANDONED, otherwise unknown; no automatic rerun. Repair/upgrade only when active mutation excluded (--maintenance-check exits 0/3/4/5); Windows-Deployment refuses while executor.lock held.
- executor.go:309, job/state.go, Windows-Deployment.ps1 Get-HomeRecoveryPlan, configure-guard-linux.py; A4/A6/A17. Windows native outstanding.

**H-07 – Quarantine must create persistent local mutation hold. DONE (native BLOCKED).**
- Corrupt/missing/ambiguous journal after started job quarantined with original retained, local hold OUTCOME_UNKNOWN/JOURNAL_QUARANTINED/HOLD_UNREADABLE/UPGRADE_INCOMPLETE. Release only locally after checking processes/package state (release-hold/ReleaseHold). Server displays advisory localHold; inventory continues.
- jobstate.go:135/:149, executor.go:254, job/journal.go, Runner.ps1, Maint-Windows.ps1, schedule.mjs. A4/A6/schedule-claim; native outstanding.

**N-05 – Late result must not release host. DONE.**
- Late unknown results stored separately as late_report without status/hold change; idempotency and host/channel/job binding preserved. Manual release of running/unknown requires fresh inventory and explicit administrator attestation (noActiveMutation, packageStateChecked, note); audit both sides.
- schedule.mjs:185/:1344; job-integrity.test.mjs and schedule-claim.

**N-08 – Permanent 4xx must neither retry forever nor silently lose result. DONE; Runner.ps1 not run.**
- 400/404/other 4xx archived with reason/visible deliveryDiagnostic; uncertain result creates hold. 401/403 retain result. 408/429/5xx/network errors bounded backoff. Inventory not blocked.
- agents/go/main.go, agents/windows/go/job/*.go, Runner.ps1:495, schedule.mjs:1105. A4/A6/schedule-claim; native Runner outstanding.

### P0-D Network boundary

**H-02 – HTTPS origin is not TLS proof. DONE (Docker networking/proxy BLOCKED).**
- Explicit tls/loopback-proxy/isolated-http/test-http mode. Forwarded headers only trusted CIDRs with normalization and ambiguity rejection. HTTPS without TLS yields 403 transport_not_secure. No silent plaintext fallback, Compose loopback default. Host/Origin/CSRF checks and Secure cookies retained.
- network-boundary.mjs:30, server.mjs, home-https.mjs, compose.yaml, compose.home-https.yaml, .env.example, Dockerfile. network-boundary.test.mjs (6), home-https.test.mjs. Docker bridge/Synology reference deployment outstanding.

**N-09 – Docker publishing requires verified network boundary. DONE (host rule BLOCKED).**
- README Docker and firewalls covers DOCKER-USER --ctorigdstport, nftables/network firewall and UFW insufficiency. Compose loopback default. README and compose.yaml; A19; real host verification outstanding.

### P0-E Release chain

**H-03 – Dockerfile did not test separate modules. DONE (Docker build/CI BLOCKED).**
- Copy full modules; vet/test each Go module (agents/go, agents/windows/go, guard, tools/release-sign), Windows cross-vet. Node/Python stages, final image requires each marker. Prebuilt mode uses signed gate-verified packages. CI Linux and Windows PS5.1/7 jobs. .dockerignore allowlist.
- Dockerfile:65, .dockerignore, ci.yml:22, release-gate.py:31. A1–A16, A8 gate. Native Docker build/CI outstanding.

**N-04 – Test delivered code and Home permissions. DONE (CI BLOCKED).**
- Removed legacy Python package-manager tests with code; equivalent Go allowlist tests. Enterprise permissions replaced by Home tests (home-access.mjs); all modules tested in image build. scripts/*, Dockerfile; A1–A16.

### P1

**H-11 – Transactional upgrade/rollback. DONE Linux (chroot); Windows implemented not run.**
- Flushed backup, phase marker, replacement, verification, healthcheck. Interrupted upgrade becomes UPGRADE_INCOMPLETE until repair/RecoverUpgrade. One-step rollback to locally verified preceding release; all files match previous approved manifest, policy may differ only by pin; no pre-3.3.0 rollback. Preserve policy/token/journal/replay/hold; no jobs reactivated. Windows Rollback/RecoverUpgrade.
- upgrade-linux.py:188 recover_interrupted/:251 rollback, maint-linux.py, Upgrade-Windows.ps1, Maint-Windows.ps1 Invoke-Rollback, jobstate.go. A17 (crash, tampered backup, one step), A18 (pre-3.3.0 refusal); Windows native/full disk outstanding.

**H-08 – Global login lock permits lockout. DONE.**
- Per-source/account limits with bounded memory/backoff; container log/security_audit; source from trusted proxy per network boundary. Legitimate admin from other source not locked out. No TOTP. home-login.mjs:62, server.mjs; login-limits (4).

**H-06 – Growing replay directories. DONE Guard (native full disk BLOCKED).**
- u-&lt;deadline&gt;-&lt;id&gt; markers under exclusive lock, cleanup only after persistent monotonic boundary saved. Deadline at/below boundary denied even after clock change/restart/restore. Corrupt boundary/full disk fails closed; legacy used-&lt;id&gt; incorporated.
- guard/replay.go:143; A2; real full filesystem test outstanding.

**N-06 – Consistent package grammar and strict JSON. DONE (Runner.ps1 not run).**
- Identical shared_strict.go in three modules, checked by script; rejects duplicates, case variants, unknown fields, ambiguous names. Runner Test-PackageName follows same rules; server sends uppercase KB exclusions.
- guard/shared_strict.go:27, agents/go/shared_strict.go, agents/windows/go/job/shared_strict.go, check-shared-sources.py, Runner.ps1, schedule.mjs; A2/A6/A14.

**H-13 – Restore may preserve stale tokens/sessions and inconsistent jobs. DONE.**
- Restore new file, explicit --tokens=revoke|keep. revoke replaces all tokens; keep only current same-host/channel tokens, refused without current database, no revoked token reactivation. Pause plans/report delivery, cancel queued jobs, active jobs unknown; sessions end on restart; audit.
- backup.mjs:43, README, MIGRATION-ROLLBACK; schedule-claim tests revoke, keep reconciliation, missing DB. Container operation outstanding.

**N-14 – Windows boot identity. DONE (native BLOCKED).**
- bootid=&lt;counter&gt;;tick=&lt;ms&gt; from PrefetchParameters\BootId and TickCount64. New boot only changed counter or decreased uptime; legacy times compared with two-minute margin, not strings. No false verified.
- job/state.go, Runner.ps1:377; A4. Windows 11/Server 2022/2025 incl Fast Startup outstanding.

**H-09 – Guard version must reflect actual component. DONE.**
- patchplan-guard version, agent reports installed version or GUARD_VERSION_UNKNOWN, build.py binds version. Pre-3.2.0 agents inventory-only, maintenance offer/claim denied (403); inventory/Trivy continue; Update required · Inventory only. API1 retained. Compatibility matrix minimum security version and upgrade sequence.
- guard/main.go, schedule.mjs:107, public/app.js, docs/COMPATIBILITY.md. schedule-claim (inventory-only, claim refusal, upgraded agent offered job), A2.

**H-12 – Privileged installation scripts and manager arguments. DONE (native BLOCKED).**
- SECURITY-MODEL documents exact apt/dnf/dnf5/zypper/apk/WUA/WinGet args, exclusions, prechecks, allowlist, names cannot be flags; legitimate packages execute privileged scripts, server exclusions not local boundary; Managed/Full/Inventory/Restricted checked against guard/main.go.
- docs/SECURITY-MODEL.md, agents/go/main.go:970; A6 allowlist; per-manager native outstanding.

**N-07 – Document Guard guarantees. DONE (documentation).**
- Integrity, UTC windows, flags, job shape, Restricted signatures, replay/rate (one job/minute, one reboot/day), limits regarding package contents, local root and inventory as independent proof. docs/SECURITY-MODEL.md reviewed against code.

### P2

**H-14 – Remove legacy only after reachability review. DONE.**
- Reviewed imports, Dockerfile, build.py, .dockerignore, routes/tests. Removed security.mjs, agent-download.mjs, Python agent/inventory, Get-PatchplanAgent.sh/.ps1 in 53e16c6; licenses and used components retained. A1/server-lock.

**N-12 – Remove unused Enterprise/legacy code. DONE.**
- Removed schedule.mjs Enterprise branches; scheduler({enterprise:true}) throws. Removed dead TUF/releaseProof/versionIsNewer/bootstrapTicket, Enterprise enrollment UI (certificate identity, agent-check) and server/TLS params; nonexistent signing_agent integration query removed; Home SMTP wording.
- schedule.mjs, public/app.js, server.mjs, home-access.mjs, home-https.mjs, integration-export.mjs, reports.mjs, agents/go/main.go, Transport.ps1. A1/frontend-safety/integrations. Older agent signingMode/TUF report fields retained but inert.

**H-15 – Frontend, dependencies/base images. DONE; pinning/govulncheck BLOCKED.**
- Reviewed innerHTML sinks for escaping, URL encoding, CSV formula protection; CSP object-src none/base-uri none/form-action self, COOP, no inline scripts. npm audit zero vulnerabilities; Go no external dependencies. Cache/Compose tags match server version.
- worker/index.js:5, public/*, compose.yaml; frontend-safety (5), A20; pinning no registry, govulncheck no proxy.golang.org.

**N-16 – Digest-pinned build environments and byte comparison. PARTIAL.**
- ZIP entries uncompressed, fixed ordering/timestamps; two clean builds compared byte-for-byte. Ed25519 deterministic with same key.
- build.py, reproducible-build.test.py; A13 16 identical files Go 1.24.7. Go 1.27.5/pinned images BLOCKED.

**N-11 – File-based secrets by default. DONE.**
- compose.secrets.yaml _FILE; startup warns for environment passwords, still supported; file takes priority; no secrets in logs/fixtures/ZIP. compose.secrets.yaml, server.mjs, README; A19/smtp.

**N-15 – Resource limits. PARTIAL.**
- Configurable Compose memory/swap/CPU; Trivy timeout, leased queue/report size limit; PDF row limits. compose.yaml; A19; load tests BLOCKED.

**N-10 – DST gap. DONE.**
- Missing local time shifted forward by gap with UI/log warning; duplicated time runs once. schedule.mjs:60, public/scheman.js; dst.test.mjs Europe/Stockholm spring/autumn/deduplication.

## 3. Supplementary review (previously unreviewed files)

Reviewed Windows Install-Runner, Setup, Configure-Guard, Uninstall-Runner and Inventory; report-pdf/reports; integration export/service/SBOM; inventory/trivy-central/vulnerabilities; frontend and all SQL migrations. Checked ACL, reparse points, traversal, injection, SSRF, XSS, export permissions, leaks, resource limits and logging.

| ID | Evidence and consequence | Priority / original action | Test |
|---|---|---|---|
| R-01 | integration-export.mjs former lines 12–15 queried nonexistent signing_agent; signing:true policy caused Export failed | P2 fixed 0067531 | integrations.test.mjs |
| R-02 | reports.mjs:31 Home error said Enterprise mode requires starttls or tls; misleading edition | P3 fixed 166c139 | – |
| R-03 | public HTML/JS and compose.yaml used 3.2.3 cache tags, one 2.0.98, image patchplan-home:3.2.3; confusing versions/rollback, no old JS cached due to no-store | P3 fixed fd47c3b | frontend-safety version consistency |
| R-04 | public/app.js unused Enterprise enrollment (agentTokenForm, certificatePreparation, agent-check) | P2 fixed 00602e1 | frontend-safety |
| R-05 | Install-Runner.ps1:259, Windows-Deployment.ps1:59 had 12h execution limit; Windows terminates task, journal v2/executor.lock gives unknown/hold not silent release | P2 originally unchanged R-W1, subsequently fixed K-04 | BLOCKED native; T34 |
| R-06 | trivy-central.mjs:216–220 checked size after write; indirect limits 20,000 packages/8 MiB evidence/4 minutes | P3 originally unchanged, subsequently fixed K-07 | – |
| R-07 | integrations/service.mjs destination allows RFC1918 intentionally for internal SIEM; admin-mounted read-only policy, HTTPS, fixed IP, matching DNS and certificate verification | Info, unchanged | – |
| R-08 | home-login.mjs:163–180 logged failed username up to 64 chars; misplaced password could enter log; JSON encoding prevents log injection | Info originally unchanged, subsequently fixed K-08 | – |

Other checks without findings: Configure-Guard refresh never elevates permissions and checks reparse points/ACL; Install-Runner sets private ACL and owner; PDFs sanitize WinAnsi; SMTP addresses validated and nodemailer file/URL access disabled; SBOM export requires server-side admin; SQL migrations additive.

## 4. Deviations and limitations

| Deviation | Reason and handling |
|---|---|
| Linux agent locally tested with Go 1.24.7 via agents/go/alt.mod (excluded from Git/context) | Go 1.27 unavailable; new Go code compatible with 1.24, image/CI use 1.27.5 |
| PowerShell structure check only | No PowerShell/Windows, installation blocked; CI Windows tests prepared not run |
| Local Node 22/image 26, Python 3.13/package stage 3.12 | No version-specific APIs; image build confirmation BLOCKED |
| Chroot fixture Guard/runtime | Real implementations tested by Go A2/A6 |
| Base images not pinned | No registry; gate requires pinning |
| No production key | Intentional; fixture keys only |

## 5. Changes beyond 31 findings

Within specification but reported separately: older-than-3.2.0 agents inventory-only (b6b8e1b; H-09 prohibits bypassing new requirements; behavior change until local upgrade, API1 unchanged); runnable chroot infrastructure (a59ecca); cache/Compose version consistency (fd47c3b R-03); README rewritten for 3.3.0 with historical notes and CHANGELOG entry. No new product features or TOTP, only two additive DB columns schedule_result.late_report and schedule_runner.local_hold.

## 6. Remaining risks and blockers

See IMPLEMENTATION_STATUS.md. Key items in original review: native matrix and PowerShell not executed, Windows runtime-only bugs possible; Docker/CI not run, final image not built/scanned; trust depends on administrator comparing launcher hash against independent trust sheet; daemon started directly by postinst without systemctl may remain in executor cgroup but does not affect hold logic; historical R-W1 Windows 12-hour limit (subsequently fixed K-04).

## 7. Approval

No publication, baseline change or production installation. Development candidate awaiting owner's decision. Release requires all blockers in section 6 and TEST-MATRIX resolved, native evidence produced, and owner-key signing.
