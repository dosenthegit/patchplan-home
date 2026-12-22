# 3.3.0 – Security & Reliability (development candidate, not release-approved)

Server 3.3.0, package release 3.2.3, Linux and Windows agents 3.2.0, Guard 3.2.0, agent API 1.

- K38 verification fixes (no version, permission, Guard or protocol change; package bytes change, so record acceptance after this commit):
  - Release gate: a CRITICAL scan exception must name CVE, package, installed version, reason, approver, approval time and expiry (at most 30 days). Expired or general exceptions are refused, and an exception no longer hides the same CVE in another package. `acceptance-evidence.py assemble` takes `--scan-exceptions <file>.json` instead of `--scan-exception ID=reason`.
  - One CVE decision rule (`scan_decision`) for the candidate workflow, the release gate and the publication preflight. Before, the candidate and publication steps had their own rule: a signed exception for any CVE except one zlib finding was accepted by the gate but refused at publication, and the zlib finding passed the publication step without looking at its exception. The special MiniZip review and the Debian-only diagnostics are removed.
  - Server base image: `node:26.15.1-alpine3.25` replaces Debian 12 (`26-bookworm-slim`); the affected CVE-2023-45853 package is no longer part of the image. The build refuses Node.js 26 below 26.15.1 (CVE-2026-143945). The Node test suite now runs on the same Alpine image as production.
  - Agent upgrade: the transaction marker is removed before the verified backup becomes the kept previous release. Power loss between the two steps left a marker without a backup, and repair, rollback and uninstall then all refused (reproduced on Ubuntu 24.04; same order corrected on Windows).
  - Agents: at most 50 rejected results are archived (unknown outcomes are always kept). A compromised server could make even an Inventory only host store about 217 kB per contact without limit (reproduced on Ubuntu 24.04).
- K37.7.1 clears the shell command cache before checking removal of npm and npx. Regression tests exercise clean removal and both residual commands.
- K37.7 removes global npm and npx after dependency installation, checks runtime imports, extends archive diagnostics, compares candidate scan counts with K37.6 and adds a separate read-only Trivy review workflow.
- K37.6: constrain the paired named-context capability and shared node-key metadata, probe real runner provenance before production signing, deepen digest-bound MiniZip review with bounded static filesystem/ZIP indicators, and update artifact Actions to verified full SHA pins. No automatic CVE exemptions, runtime changes or acceptance reductions.
- K37.5: automatically record and log a bounded names-only projection of rejected frontend parameters from the exact Buildx metadata evaluated by the release gate; refresh the diagnostic immediately before gate evaluation and retain its outcome on failure. No new registry credential, build-policy allowance, runtime or acceptance changes.
- K37.4: keep signed release input outside the pristine source checkout; use exactly one dedicated, index-hash-bound local input context, with strict dirty-revision rejection and no arbitrary contexts. Pin public trust roots and all active Actions to full commit SHAs; pin PSScriptAnalyzer; retire all lab publication workflows; extend safe failed-candidate diagnostics with provenance state and CVE-2023-45853 package inventory. No runtime, Guard, GUI or mandatory acceptance test changes. Critical findings remain blockers at release.
- K37.3: correct the missing Buildx config digest case for the verified single-platform provenance-bearing OCI index; validate raw registry config bytes, exact local pull identity, receipt and scan; repeat checks before promotion. Reject invalid or conflicting fields. Retain all scan findings and omit raw image config from public evidence. RC5 runtime and acceptance requirements remain unchanged.
- K37.2 diagnostic: retain a fixed-schema, non-secret digest/descriptor report before the strict candidate digest gate; make the report available even on candidate failure. No acceptance or publication checks changed.
- K37.1: initialize runner-local Docker configuration in a step, not job-level expressions; validate every workflow with pinned actionlint in mandatory CI. No runtime or signing-policy changes.
- K37: pin all external Dockerfile images to the digests resolved in the green RC5 Lab run. Add separate private production-candidate and gate-controlled production-publish workflows, independent key roles, verified exact-commit CI/candidate attestations, digest-bound Trivy scan, protected evidence retrieval and no-overwrite publication. No agent, Guard, server or acceptance-rule change.

- RC5 (K36): preserve the exact locally approved manifest in protected temporary maintenance copies; serialize local removal, repair and rollback with setup; refuse interrupted upgrades and conflicting retirement paths; check Windows last-channel retirement and preserve shared Guard state; clarify the ISE limitation.
- RC4 (K33): resolve exact root scheduled tasks and normalize settings before replacing signed Windows files; distinguish absence from scheduler failure.
- RC4 (K34): separate enrollment, credential revocation, per-channel management, local maintenance and downloads in the GUI.
- RC4 (K35): add interactive local maintenance menus for Linux and Windows; retain existing local confirmation and verification rules.
- RC3 (K32): derive strictly newer signed maintenance-test package versions from the installed fixture, use matching crash-recovery metadata, and verify that same-version upgrades and signed downgrades remain rejected. No production code, package version or release gate changes.
- RC3 (K28): accept JSON API revision 1 as Int32 or Int64 in the Windows release verifier; retain strict rejection of incompatible/non-integer types, signature and file checks.
- RC3 (K29): report completed local uninstallation over HTTPS using the retiring channel credential; revoke that credential, preserve host and job history, cancel queued work and keep unresolved jobs unknown. Offline removal remains supported.
- RC3 (K30): isolated Linux, Windows and Guard policy matrices exercise local permission boundaries, malformed offers and replay without running package commands.
- RC3 (K31): adaptive background refresh, with single-flight requests, hidden-tab pause, bounded exponential backoff and protected editing state.

- CI follow-up K-26: share BOM-free strict UTF-8 subprocess input between the installed Windows Go job and curl transport and the native Go bridge fixture. Check exact raw stdin bytes and EOF in both PowerShell editions. Preserve existing Guard encoding, protocol validation and job lifecycles.

- CI follow-up K-25: fix missing runner functions in Windows test fixtures, fully render the launcher parser fixture, fix obsolete file and PowerShell executable references, and wire the native Go bridge integration test into both PowerShell editions. CI collects all test failures before failing the Windows job. Production code and mandatory checks remain unchanged.

- CI follow-up K-24: generate the synthetic Windows acceptance enrollment code directly as a read-only SecureString, with a non-destructive regression test under both PowerShell versions. No analyzer rule is suppressed.

- CI follow-up K-22–K-23: provide Python and the bootstrap verifier in the Go build stage, and analyze each PowerShell directory separately with fail-closed error handling. Add regression checks for the Go stage layout and the analyzer invocation. Full GitHub CI remains pending.

- CI follow-up K-19–K-21: add HTTPS launcher test dependencies and executable preflight, configure the Windows ACL fixture through native Win32 APIs, and update CI action major versions. Native CI verification remains pending.

- CI follow-up K-16–K-18: install OpenSSL in the Node test stage, use an exact protected Windows ACL test fixture without changing production Guard policy, and disable Go dependency caching for modules without go.sum. Native verification remains pending.

- Signed releases (P0-A): Ed25519-signed `release.json` in every package, a signed release index and a trust sheet published outside the server. Launchers embed the public key and verifier; the package re-verifies itself. Local trust store, key rotation verified by Guard, no unsigned fallback. Unsigned development builds cannot be installed.
- Local maintenance (P0-A): `patchplan-home-maint` (Linux) and `Maint-Windows.ps1` for status, repair, transactional upgrade, rollback, verify, uninstall, holds and trust work offline. The server can no longer trigger agent changes.
- Job integrity (P0-B/C): package operations are never killed by a deadline; journal schema 2 records whether a mutation may have started. Unknown outcomes, unreadable journals and interrupted upgrades place a local hold that only a local administrator can release. Late reports are kept as evidence only. Delivery errors are classified (4xx archived with diagnostics, 401/403 kept, 408/429/5xx retried). New boot identity on Windows.
- Network boundary (P0-D): explicit backend transport (`tls`, `loopback-proxy`, `isolated-http`), forwarded headers only from trusted proxies, HTTPS origins reached without TLS are refused, DOCKER-USER guidance.
- Release chain (P0-E): every Node, Python and Go suite runs in the image build and in CI (Linux and Windows); release gate; images from prebuilt signed packages.
- Agents older than 3.2.0 keep reporting inventory but receive no maintenance jobs until upgraded locally (H-09); Agent status shows "Update required · Inventory only".
- Cross-review fixes K-01..K-09 (still a development candidate, not release-approved):
  - Release gate requires signed acceptance evidence per mandatory platform (separate acceptance key, commit- and index-bound, logs hashed, synthetic evidence always refused) and a clean checkout of the release commit (K-01).
  - CI migration test can no longer turn a failure into a warning. The 3.2.3 baseline digest is pinned in the repository, and the release-readiness job depends on the migration, Linux and Windows jobs (K-02).
  - Dockerfile digest check parses stages, ARG, --platform, scratch, COPY --from, RUN --mount and # syntax, with a build-argument allowlist (K-03).
  - Windows Home tasks have no execution time limit (PT0S, IgnoreNew), and existing tasks are normalized (K-04).
  - Documentation is aligned with the gate CLI; new ACCEPTANCE-TEST-PLAN.md and docs/RELEASE-ACCEPTANCE.md (K-05).
  - A shared release contents definition rejects incomplete or semantically wrong releases even when correctly signed (K-06).
  - The Trivy report is limited while written (K-07).
  - Sign-in logs no longer contain raw user names (K-08).
  - Server rollback restores into a new volume after verification (K-09).
- Cross-review fixes K-10..K-13 and build-chain review (still a development candidate, not release-approved):
  - The `packages-prebuilt` image stage now copies `package.json`, so the signing-scope gate verifies component versions of prebuilt packages instead of failing (K-10).
  - The functional CI-migration suite and the static workflow check are separate; only `.github/workflows/ci.yml` enters the build context, and both suites are mandatory in the image build and CI (K-11).
  - The release gate parses Dockerfiles like BuildKit (whitespace, case, continuations with comments, JSON forms, flags, directives, local ARG) and refuses syntax it cannot read (K-12).
  - The release gate binds the server image to commit, committed Dockerfile, build configuration, BuildKit provenance, OCI index/manifest, image ID and Trivy scan; logs must name the image; evidence schema v2 (v1 refused by name); only the printed manifest digest is approved (K-13).
  - Build chain: the `test-node` stage lacked `compose.yaml` for the frontend version check (found by a stage simulation, `scripts/docker-build-sim.py`, which is a simulation and not a Docker build). CI keeps the development image's build metadata.
- P1: login limits per source and account; transactional agent upgrade with crash recovery; restore requires `--tokens=revoke|keep`; shared strict package grammar; Guard reports its version; compatibility matrix and security model documentation (`docs/`).
- P2: daylight-saving policy for schedules; password files by default (`compose.secrets.yaml`); container memory and CPU limits; reproducible packages (stored ZIP entries); unreachable legacy and Enterprise code removed (Python runner, download stubs, TUF remnants, Enterprise enrollment UI, `signing_agent` export query); stricter CSP.
- Not verified in the build environment: native Windows and Linux distributions, Docker build, CI, production signing. See TEST-MATRIX.

# 3.2.3

- Linux 3.1.9 supports validated journal recovery across idle upgrades and Resume. Keep pending results until confirmed and atomically retain the last acknowledged result. Windows 3.1.10, Guard 3.1.7 and API 1 unchanged.

# 3.2.2

- Windows 3.1.10 preserves recoverable journals during idle upgrades. Retry saved reports without execution, archive acknowledged results and isolate diagnostic file errors. Windows end-to-end testing pending.

# 3.2.1

- Windows agent 3.1.9 explicitly selects BOM-free input for Guard subprocesses. No relaxation of Guard parsing. Windows host validation pending. Linux agent remains 3.1.8.

# 3.2.0

- Separate server, package, Linux, Windows, Guard and agent API versions. Preserve API 1 for legacy agents and compare versions numerically in Agent status. Agent upgrades remain local.

# 3.1.7

- Fix CLEAN reinstall of retained Managed/Full Guard policy; preserve local policy identity and replay state, and restore the old policy if registration fails before credentials are saved.
- Prepare private Guard, runtime, task and credential staging before redeeming enrollment. Leave the task disabled until local checks succeed. Repair can reconstruct a missing task and recover a protected enrollment response.
- Serialize local installation, Guard provisioning, upgrade and removal; validate task command and SYSTEM identity; restore task enablement on pre-removal failures.
- Preserve dormant Guard history during shared upgrades, and install a locally pinned offline uninstaller. Add an explicit local TLS repair option.
- Enforce private Windows ACLs in the runner and native Guard, including runtime/manifest integrity checks. No change to server-controlled permissions or certificate validation.
- Add Windows parser, policy and disposable-VM acceptance tests; Windows execution and complete Docker build remain pending. See WINDOWS-VALIDATION.md.

# 3.1.6

- Pass the TLS setting from the verified Windows package download into enrollment, then store the successful setting for .NET polling and reporting on new registrations.
- Disable HTTP connection reuse on .NET API requests and report uncertain enrollment without retrying a receive failure.
- Preserve existing TLS choices during upgrade. Windows runtime verification pending.

# 3.1.5

- Recover retained Home Guard after channel removal, or explicitly select new permissions with CLEAN. Preserve replay state.
- Check both Windows channels before shared upgrades and retire active pins only after confirmed final removal. Reject unsafe paths, conflicting pins and pending jobs.
- Exercise Linux removal and re-enrollment with simulated binaries and services. Windows execution pending.

# 3.1.4

- Retry Windows PowerShell installer GET requests on receive/connection closure errors without an HTTP response. Disable connection reuse for these two downloads. Preserve certificate checks, hash checks and POST retry restrictions.
- Windows host verification pending.

# 3.1.3

- Send typed Windows Update and WinGet jobs directly to Guard as UTF-8 bytes without a BOM. Preserve explicit arrays and local profile.
- Add protected Guard decision logs and fixed diagnostic codes for invalid JSON, job fields, package identifiers and input failures.
- Add server redaction tests, Windows serialization checks and Go admission tests. Windows and Go execution pending.
- Retain 3.1.2 TLS handling.

# 3.1.2

- Use the same TLS negotiation helper for both Windows HTTPS downloads, enrollment and agent API calls.
- Start with SystemDefault and handle recognized handshake failures with supported TLS 1.3 and TLS 1.2 modes. Respect explicit local protocol settings.
- Restore Windows PowerShell process settings, preserve certificate checks and record the successful policy without credentials.
- Add Windows simulation tests and check the generated commands and packaged helper. Windows runtime verification is pending.

# 3.1.1

- Add Copy command with manual selection fallback in Home installation dialogs.
- Verify installed Windows Guard configuration script and metadata against the package before use. Verify the upgraded Guard before invoking it.
- Fail the package build when the Linux launcher source is missing.
- Exercise the generated Linux download and checksum steps over local HTTPS, plus upgrade, rollback and removal in an isolated Linux test.

# 3.1.0

- Version-bound HTTPS one-command install for Linux and Windows; build-pinned launchers verify the exact package before extraction.
- Local permissions, enrollment prompts, architecture selection and private staging.
- Channel-scoped authenticated package downloads and immutable image snapshot.
- Local Repair, Upgrade and Uninstall; upgrades preserve credentials, local permissions, identity and replay state, and attempt rollback on verification failure.
- Suppress remote release checks and show mismatched installed releases in Agent status.
- Extend regression tests and operator documentation. Windows and live deployment remain unverified.

# 3.0.2

- Verify Linux package ownership, paths and SHA-256 before registration.
- Provision Guard from the installed protected Home manifest.
- Defer service activation until installed agent, Guard and service files pass verification.
- Resume a registered 3.0.1 or 3.0.2 installation without re-enrollment or permission expansion.
- Preserve existing Guard replay state, roll back initial Guard provisioning on handled failure.
- Reject legacy in-place binary update which would invalidate the local release pin.

# 3.0.1

- Defer Linux and Windows deployment state until enrollment succeeds.
- Explain Linux HTTP 401 without exposing credentials or arbitrary proxy response bodies.
- Preserve HTTPS, one-time codes, local permissions and package integrity checks.

# Patchplan Home Edition 3.0.0

Independent development baseline with local Docker build, offline package checksums, authenticated ZIP downloads, Home-specific data paths and local agent permissions. Runtime testing pending.
