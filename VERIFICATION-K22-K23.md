# CI follow-up K-22–K-23

Status: development candidate, NOT RELEASE-APPROVED. The approved baseline remains 3.2.3. Server 3.3.0, agents and Guard 3.2.0, API 1.

## Input and observed CI results

The K19–K21 archive (commit `929bbb7`) was verified against its supplied SHA-256 checksum (`cb093c694a3086eb73e77da71b0a4d415340e2e281ccef01d26f124114cafbf2`). The subsequent GitHub log `logs_136744204497.zip` confirmed passing Linux and native Windows Go suites, the host Node suite (130/130), the Docker Node test stage, host Python suites, isolated installation flows and migration from the pinned 3.2.3 archive using chroot fixtures. The Go Docker stage failed because `/src/packaging/release_verify.py` was absent. The Windows job failed at the analyzer invocation because its Path parameter accepts a single string rather than an array. The Windows PowerShell test step did not run, the Docker Python suite was interrupted, and no complete development image or release-readiness evidence was produced.

## Changes

- K-22: explicitly install Python 3 in the Go build stage, copy the existing standard-library-only bootstrap verifier to the exact path expected by the Guard cross-language test, and fail before the Go suite if Python or the verifier is unavailable. The verifier and Guard production code are unchanged.
- K-23: invoke PSScriptAnalyzer separately for each of the same three directories (`agents/windows`, `packaging`, `scripts`), retain recursive error-severity analysis, require each directory to exist, stop on analyzer errors and fail if any findings are returned. The existing PowerShell test step and release-readiness dependencies remain unchanged.
- Regression coverage: the static workflow suite asserts both fixes and the existing failure handling. The Docker stage simulation now checks the copied verifier's exact bytes and loads it from the Guard test directory using Python; the simulation still uses fixture Go binaries, not a real Docker or Go build.

No production feature, policy, version, base-image reference, signing key, baseline checksum or license change. The existing upload-artifact action's Node runtime deprecation warning was observed in the previous CI log; it is not one of the two failed steps and is not changed here.

## Local verification

- PASS: input archive SHA-256, static CI regression suite, negative checks for missing Go verifier, invalid analyzer array argument and masked analyzer findings.
- PASS: complete Docker layout simulation suite, including prebuilt-package negative cases and the new Go-stage verifier load check.
- PASS: complete release-gate regression suite, including rejection of unpinned Dockerfiles and synthetic acceptance evidence.
- PASS: migration runner regression, shared security definitions and PowerShell structure checks (22 files).
- PASS: Git tracked-file policy, whitespace check and object integrity.
- NOT RUN: actual Docker build, native PowerShell analyzer or Windows tests, Go 1.27.5 test suite, GitHub Actions for this revision, native acceptance matrix and production release signing. Docker, PowerShell and a usable Go compiler were not available in the local environment.

The next GitHub Actions run must confirm each mandatory job, including the actual Guard cross-language test in the Docker stage, analyzer results, the remaining native Windows tests, full development-image build and release-readiness evidence. A successful CI run is not release approval. Native acceptance and release-gate requirements, including digest-pinned images and signed evidence, remain mandatory.
