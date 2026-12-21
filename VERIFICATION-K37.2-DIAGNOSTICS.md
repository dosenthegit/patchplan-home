# K37.2 – production candidate digest diagnostics

**Status: NOT RELEASE-APPROVED. Diagnostic change only.**

Input: source commit `a5263558be13865f1f0985dbe65b0d160a6b67cf` from the supplied source archive. The first production-signing run reached a private GHCR push and then failed the strict Buildx metadata versus OCI manifest config digest comparison. The root cause has not yet been established because the original runner metadata was not retained.

## Changes

- Retain a fixed-schema `candidate-digest-diagnostics.json` outside the normal candidate metadata directory. Write checkpoints before digest validation, after exact registry index verification and after exact selected manifest verification. Log the validated expected and observed digest values separately to stderr, preserving stdout for the digest-qualified reference.
- Upload only this diagnostic JSON as `k37-candidate-digest-diagnostics-NOT-RELEASE-APPROVED` after the candidate step succeeds or fails, before runner cleanup. Retain for seven days. It can be absent if the workflow failed before reading Buildx metadata.
- Include the Buildx version in the build log. Record known metadata field states, cryptographic digests and allowlisted OCI descriptor fields and provenance shape indicators, not untrusted raw strings. Raw metadata, OCI config, environment variables, credentials, native logs, package bytes and arbitrary annotations are not included in the diagnostic artifact.
- Preserve the original config digest equality requirement, registry digest validation, private visibility checks, CI verification, protected signing, original success-only candidate attestation and publication workflow. No modification to `release-gate.py`, agents, Guard, server, Dockerfile, or acceptance requirements. The diagnostic file is not release evidence.

## Verification

- PASS: `production-pipeline.test.py`, including exact digest-bound index/manifest, simulated Buildx provenance descriptors, successful matching config, missing/invalid/different config digest, tampered registry index, and exclusion of synthetic sensitive values. Rejected candidates never acquire `candidate.json` or normal image metadata.
- PASS: `ci-workflow.test.py`, `check-shared-sources.py`, shell syntax checks on candidate and publication scripts, and YAML parsing of all 12 workflows.
- PASS: comparison with the input Git tree verified that only the six named workflow/script/document files changed, all other file contents and executable bits were preserved, plus this verification document.
- PENDING: actionlint on GitHub (mandatory in ordinary CI); full ordinary CI on the new commit and actual production candidate repetition. Docker/GHCR and full native release acceptance were not run locally. The full release-gate suite was not rerun locally because its code and rules are unchanged; it remains mandatory in CI.

## Next steps

Commit the source changes, run ordinary CI and use its new exact-commit run ID in the existing protected K37 candidate workflow. If the candidate fails, download the run log and the diagnostic artifact. Do not retry publication, weaken the gate, or publicize the candidate. A successful diagnostic report is not an approval.

Source distribution intentionally excludes Git metadata and local deployment files. The audit covers the supplied objects, tracked tree and package, not GitHub-cached objects, external clones or private artifacts.
