# K37.5 — automatic safe production candidate provenance diagnostics

**Development candidate — NOT RELEASE-APPROVED.** Date: 2026-12-21. Patchplan Home 3.2.3 remains the official baseline. This change starts from the complete K37.4 source tree (303 tracked files; source ZIP SHA-256 `06a2923d2f10e474bcdad807c1f1e0e8c48faddecfe6a351a858afc6628d2f10`).

## Background

The supplied K37.4 candidate job reached a verified clean source revision and signed-input context, exact OCI index/manifest/raw-config and local pull, the strict runtime smoke, and an identity-matched Trivy scan. It stopped with “provenance has unrecognised build parameters”. The old public error-message projection intentionally removed arbitrary field content and therefore also discarded the parameter name. The exact rejected option is not yet known. The candidate was neither attested nor release-approved. CVE-2023-45853 remains a separate release-review item.

The candidate registry is private by design. Rather than requiring the operator to create a personal access token or install a JSON parser, the existing GitHub candidate job will report the information directly from the exact local Buildx metadata used by the gate. This is more directly relevant to the failure than attempting to infer the rejected name from a separately serialized registry attestation.

## Scope and implementation

- Share the exact existing frontend-parameter classification between candidate diagnostics and the full release gate. All formerly unrecognised parameters still fail, including those withheld from the public diagnostic.
- Add a fixed public technical-option vocabulary used exclusively for diagnostic disclosure; it is not the release policy. Return at most 32 names, the exact rejected count and the withheld count. Arbitrary names, values, malformed argument objects, paths, tokens, hostnames and other private identifiers are not dumped. Both supported SLSA versions are projected.
- Save and log the projection at the metadata-read checkpoint before registry checks, and refresh immediately before the gate checks the hashed metadata. Save the gate outcome and count even when the candidate fails. The existing always-on failure-artifact upload (after the candidate step) exposes the sanitized JSON only. No new workflow inputs, permissions, credentials, registry visibility changes or separate manual diagnostic job.
- The artifact remains `k37-candidate-digest-diagnostics-NOT-RELEASE-APPROVED`. Read `provenance.frontendParameters` and `candidateGate`. Missing argument data is represented by null counts, not a false pass. If a name is withheld, review upstream option names or conduct a separate authorized private examination; never dump raw metadata into a public log. The diagnostic vocabulary does not guarantee identification of arbitrary or previously unknown names.
- Nothing is added to `allowedFrontendParameters` in the release policy until the actual option and its semantics are established. The signed input, source revision, OCI identities, image smoke, all scan findings and signed acceptance requirements remain mandatory.
- No changes to the frozen RC5 runtime, agent/Guard code, GUI, Dockerfile, committed trust roots, active workflow action pins, package version, security mode, or 12-platform/274-test native release gate. The Node action deprecation warning remains a separately scoped maintenance item; this change does not resolve or auto-except the CRITICAL scan finding.

## Local validation

All twelve executable Python regression suites passed: production-pipeline, release-gate, ci-workflow, windows-task-policy, local-guard-policy, home-enrollment, agent-menu, uninstall-receipt, home-online, home-build, ci-migration and docker-build-sim. The latter is a simulation, not an actual Docker build. Bash syntax checks and diff whitespace checks passed.

New tests cover both SLSA forms, exact gate classification, positive public-name disclosure, suppression of arbitrary keys and values, missing/malformed arguments, bounded output, the first diagnostic checkpoint even when registry verification fails, and a real candidate-inspector fixture that rejects unknown names and retains safe diagnostics. Full-gate regression confirms the same unknown keys cannot pass acceptance. Existing checks passed for exact OCI identity, stale and critical scan handling, independent keys and publication ordering.

Native Windows/PowerShell 5.1 and 7, actual Docker/BuildKit and registry access, CI attestations, native acceptance, vulnerability review and promotion remain unverified for K37.5. Local regression fixtures are not production evidence.

## Source hygiene and next steps

The delivery uses a complete Git archive of the new source commit with tracked dotfiles and executable modes preserved. No Git history, local credentials, private deployment configuration, logs, native test evidence, generated packages or diagnostic artifacts are included. The source tree and local Git objects were scanned and compared with K37.4: no new sensitive findings; the only new matched identifier is a reserved example-domain test email address. Review the current remote Git history separately; a source archive cannot establish what is present in remote refs, logs, caches or forks.

1. Overlay the complete source package onto the current main checkout; commit and push.
2. Wait for fresh ordinary CI for the exact new main commit.
3. Run **K37 production candidate (private, not release-approved)** with the numeric successful CI run ID. Approve only the intended protected environment. Keep the candidate package private.
4. Send the sanitized diagnostic artifact and the candidate log for review. The diagnostics run without any new personal token. Do not send raw metadata or credentials.
5. Establish the exact rejected option and its semantics before any policy adjustment. Review CVE-2023-45853 against the exact image and report; retain all findings. Complete the independent native acceptance and signed evidence before the protected full production publication gate can approve release.
