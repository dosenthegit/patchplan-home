# K37 – production workflow verification (Home 3.3.0)

**NOT RELEASE-APPROVED.** Server 3.3.0, agent package 3.2.3, runtime and Guard components 3.2.0, API 1. RC5 is functionally frozen. No agent, Guard, server, installer/maintenance source, local permission, signing verifier or release gate acceptance requirement has changed.

## RC5 evidence reviewed before K37

Both ordinary CI and RC5 Lab were green at GitHub main commit 387ac71c64cf7f81f565e4b8a75296a3229fa2c2. The supplied logs reported 139/139 Node tests including SMTP, 16/16 Windows PowerShell 5.1 and 16/16 PowerShell 7 runs, native Windows Go and Linux Go, PSScriptAnalyzer Error-level checks, Python suites, isolated installation and pinned migration, reproducible agent builds, strict Docker smoke for unsigned and signed images, and creation of a CI result attestation. The operator reported 10/10 practical K36 tests. The lab image was signed with the lab key, not approved by the full production gate.

The K37 Dockerfile pins the four base image digests observed in the RC5 Lab build log, not fabricated digests or mutable tags. The repeated FROM references are pinned consistently. These pins must still be pulled and rebuilt in the new CI run. The public GitHub commit in the logs and the locally generated source archive commit are distinct Git identities; new GitHub CI must bind the actual committed K37 source.

## K37 implementation

- A manual, main-only, protected production-signing workflow verifies successful exact-commit CI and real GitHub CI attestation, requires independent production, acceptance and lab public keys, builds signed packages using real binaries and an independently pinned production key, then removes that private key. BuildKit max provenance and the Trivy scan cover the exact privately staged amd64 image. Only non-secret candidate metadata/scan input is exported publicly.
- A separate production-publish workflow requires exact-commit CI and candidate image attestations. It retrieves a specifically identified private evidence artifact from a separate private repository with a read-only token, verifies its archive shape and extracts only recognized evidence files. It extracts the production-signed package set from the exact selected registry candidate. It invokes the original full release gate; signing scope cannot approve releases. Wrong index/manifest/config, incorrect trust root, missing evidence, non-PASS tests and stale scans block approval.
- The publication path copies the approved index with all its manifests using preserved digests, reads back the destination tag and only then creates and publishes the GitHub release. Existing version tags/releases/drafts are refused. Registry and GitHub release publication are not atomic; partial approved publication requires review before retry. Native evidence and raw gate diagnostics remain private.
- The candidate build can retain CRITICAL findings for human review; the original full gate demands signed explained exceptions for every such finding. No severity filtering or suppression is permitted to get an approval. Seven-day maximum scan age at promotion is an additional conservative policy. No production key, lab key or acceptance private key is in this source archive.

## Verification

| Check | Result |
|---|---|
| K37 production pipeline test (isolated fixtures and shell stubs) | PASS: independent keys, trusted CI/run/pinned migration, attestation command binding, private package checks, exact digest bytes, unsafe/duplicate archive entry handling, full gate refusal, wrong digest, stale scan, copy failure/mismatch, publication ordering and workflow constraints |
| Original release gate suite | PASS: complete release-set verification, original negative pinning/provenance/evidence tests, full synthetic gate regression, pinned real Dockerfile and negative unpinning |
| Static CI workflow | PASS: no failure masking or production publication/secrets in ordinary CI |
| Existing Docker build layout simulation | PASS (simulation, not a Docker build) |
| Shared sources, Bash syntax, Python compilation, workflow YAML parsing | PASS |
| Frozen RC5 source comparison | PASS: agents, Guard, packaging, strict runtime checks and full release gate/requirements unchanged |
| Native Docker build, GitHub attestations, private GHCR staging, actual Trivy scan, Skopeo copy and GitHub release | NOT EXECUTED in implementation environment; require protected GitHub workflows and operator-controlled configuration |
| Full production acceptance | BLOCKED until every mandatory signed native result is available for the exact K37 commit and production candidate bytes |

Regression fixtures do not authorize a release. The protected candidate workflow may initially expose a different real BuildKit provenance/Trivy metadata shape than the gate's historical fixture. It must fail closed if the shape is not supported. Correct verification against real evidence; do not strip or relax a gate check to obtain a green job.

## Next steps

1. Commit K37 to the existing public source repository without replacing Git history. Run ordinary CI; verify all required jobs.
2. Configure protected environments, independent production/public acceptance and lab trust roots, private candidate GHCR package and publication destination per [docs/PRODUCTION-RELEASE.md](docs/PRODUCTION-RELEASE.md). Do not use the test/lab key for production.
3. Build the private signed candidate on that exact CI-green commit. Review real metadata, digest-bound scan and strict-container smoke.
4. Collect and sign actual native acceptance evidence for the 12 required platform profiles (274 required platform/test pairs); keep it private. Do not copy previous lab or synthetic records as evidence.
5. Execute the full publication gate only when all required evidence is signed and the candidate is unchanged. The production workflow cannot publish until the gate passes.
