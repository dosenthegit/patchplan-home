# Patchplan Home 3.3.0 RC3 — K28–K31

**DEVELOPMENT CANDIDATE — NOT RELEASE APPROVED.** The 3.2.3 baseline remains official. This is a complete Git source tree, not a released image or a signed production package.

## Versions

| Component | RC3 |
|---|---|
| Server | 3.3.0 |
| Signed package release | 3.2.1 |
| Linux runtime, Windows runtime and Guard | 3.2.0 |
| Agent API | 1 |

The package version is intentionally new because signed installer and uninstaller files have changed. Reusing the 3.2.0 release identifier would conflate different package bytes and create an ambiguous installed release pin. Upgrade installed RC2 agents locally from the newly verified package; never overwrite an installed pin or disable signature verification. Existing 3.2.0 runtimes remain compatible, but their old uninstaller cannot send the new receipt.

## Implementation and verification

| Finding | Implemented | Evidence / remaining verification |
|---|---|---|
| K28 | PS 5.1 and PS 7 manifest API revision accepts Int32 or Int64 only, exactly 1; signature and file checks unchanged. | Fresh in-memory Ed25519 Windows fixture exercises the actual verifier and negative cases; native execution pending. |
| K29 | Authenticated HTTPS local-uninstall receipt; per-channel token revocation, persistent uninstall status, preserved host/history and cancellation of waiting work. Running work becomes unknown, not successful. Replacement enrollment can supply fresh inventory for reconciliation; new mutation stays blocked. | Scheduler regression tests, Python receipt mock and Windows receipt mock. Real online/offline uninstall must be repeated on RC3. |
| K30 | Linux, Windows and Guard profile/offer matrices; Linux denied jobs exercise the actual result path against isolated TLS test server; Windows admission test spies on Guard, with actual Guard unit tests separate. | Go and PowerShell execution pending in CI; existing replay, claim and recovery tests remain mandatory. No actual package/restart commands in new policy tests. |
| K31 | Adaptive refresh: 3 seconds on schedule pages with waiting/running work; 5 seconds for other schedules, agents, hosts, rollout and history; 10 seconds for overview; 15 seconds for other background views. | Timer/visibility/backoff and unchanged-markup unit tests passed. Real browser and performance acceptance pending. |

Intervals are targets after the previous asynchronous refresh settles, not guarantees. Background polling is paused in hidden tabs and while an editable focused control, open dialog or open detail panel would be disturbed. Retry delay is capped at 60 seconds. Navigation and explicit refresh remain available. History refreshes the server-reported activity already shown there; it does not replace unsaved workspace edits. Agent polling cadence and contact threshold are not changed.

### Uninstall semantics

A successful receipt is a self-report authenticated by the currently registered channel token. It is not hardware/code attestation. It is sent only after the installed runtime and local credential are removed, with validated HTTPS and no redirects. Network, certificate, unsupported old server, or acknowledgement failures never block an otherwise successful offline removal. The local tool then prints an unconfirmed status, and the server may keep showing the previous contact until its configured threshold expires. The server cannot remotely trigger the local uninstaller. A stolen runtime credential could self-revoke its own channel; it cannot uninstall an OS agent or revoke another channel/host.

The server distinguishes a reported removal from missing or stale contact. The host and job records remain. An optional removed channel is shown independently from a still-reporting required channel. Outstanding uncertain results require local/admin review and fresh inventory; they are not fabricated as completed. Administrative host-removal workflows remain separate. The receipt contains only the channel; no hostname, machine details, or local secrets in the JSON body. There is no persisted receipt queue or retained token after local removal.

### Local tests (this implementation environment)

- PASS: 133/133 selected Node tests, excluding the SMTP suite whose dependencies could not be installed offline. Includes 84 scheduler cases, new timer checks, core security and frontend checks.
- PASS: separate Synology overlay test (strict boundary unchanged, narrow lab-only exception).
- PASS: Python release gate, home-build (unsigned and signed fixture artifacts), home-online, home-enrollment, uninstall-receipt, local-guard-policy, CI migration simulation, CI workflow, Windows task-policy simulation, Docker build simulation.
- PASS: PowerShell delimiter structure check (not native parsing/execution); JavaScript and shell syntax checks.
- BLOCKED: native Go 1.27 build/vet/test, cross-language Go signing cross-check, binary reproducibility, native Windows PowerShell 5.1/7, PSScriptAnalyzer, Docker builds and final-image smoke. The local `go` command is not the Go compiler. The SMTP dependency cache is missing; the full Node invocation could not load that suite. No release approval or native acceptance evidence is implied.

## GitHub and Synology

1. Apply this full source tree to a clean checkout of the existing repository. Keep the existing sanitized Git history, frozen release tags, local configuration and secrets separate. Review the diff, stage only source files and use the normal protected-branch process. Do not upload databases, deployment settings, keys or generated signing material. Run `python3 scripts/check-git-files.py` on staged tracked files.
2. Push and wait for every mandatory `CI` job to pass for that exact commit. The RC1 and RC2 manual workflows are intentionally retired on main to prevent publishing changed sources under historical labels.
3. Run **RC3 Synology Lab (NOT RELEASE APPROVED)** on main for the isolated NAS functional tests, using the existing lab-only signing secret. The workflow builds/smoke-tests the strict base first, tests the separate reduced-isolation image, compares signed package bytes, and then exports the lab artifact. Alternatively run **RC3 lab image (not release-approved)** for a modern strict kernel.
4. Check artifact checksums, source commit, image ID and existing lab public key. Back up the test database and current deployment configuration. Load the new image and change only the image reference in the existing hardened Synology Lab Compose configuration (see `synology-lab/README.md`). Do not change trust or expose the lab publicly.
5. On isolated test clients verify fresh Windows Update installation under PowerShell 7 and Windows PowerShell 5.1; exercise WinGet where supported. Upgrade Linux test agents to package 3.2.1 through the signed local workflow. Confirm verified online uninstall, independent channel and token handling, offline uninstall, recovery/re-enrollment, local policies, and new GUI cadence. The five successful RC2 Linux distribution trials are prior evidence, not RC3 evidence.
6. Continue the expanded acceptance matrix. Online uninstall and adaptive refresh are mandatory test IDs. Strict production image acceptance still requires seccomp and other kernel controls, actual signed evidence, digest pinning, verified provenance and scan. The Synology Lab image **cannot** satisfy strict server security acceptance and must not be used as a production Legacy release.

## Publication hygiene

This source deliverable excludes repository metadata, generated packages, databases, local Compose overrides, enrollment credentials and signing secrets. Source and the locally available sanitized history are scanned before packaging, including secret patterns, private hostnames, IP addresses, email and personal identifiers. Synthetic fixtures, reserved sample addresses and intentional public copyright/author information are not real deployment data. The live remote Git history after the most recent user push is not independently fetched in this execution environment; review the newly staged commit and keep the prior history sanitation in place.
