# CI follow-up K-19–K-21

Status: development candidate, NOT RELEASE-APPROVED. Baseline remains 3.2.3.

Input: K16–K18 archive, commit `36c197c`, checksum verified against its supplied SHA256SUMS. CI log `logs_136735526966.zip` reported missing curl in the isolated Node stage and a PowerShell Security module loading failure in the Windows ACL fixture.

- K-19: explicitly install Python, OpenSSL, curl, CA certificates, bash and coreutils in the Node test stage. Check the launcher and test executables before running the suite. Static workflow regression checks enforce these dependencies. No production image dependency was added for this purpose.
- K-20: construct the exact SDDL using Win32 descriptor APIs and apply its owner and protected DACL with SetNamedSecurityInfoW. All errors fail the test. The existing positive and negative ACL assertions and CI elevation requirement remain. Production Guard is unchanged.
- K-21: update action major versions to checkout 5, setup-go 6, setup-node 5, setup-python 6, upload/download-artifact 5 and attest-build-provenance 3. Keep the Go cache disabled and all mandatory jobs and attestation requirements intact. Remote action resolution and execution remain to be verified in GitHub CI.

## Verification

- PASS: input checksum, static CI regression suite, shared security definitions, migration runner regression suite, Linux Guard tests (Go 1.23.2), Windows Guard test binary cross-compilation and Windows cross-vet (Go 1.23.2), git diff whitespace check.
- BLOCKED: targeted Node tests exceeded the local execution time limit; no passing result claimed.
- NOT RUN: native Windows ACL test, actual Docker build, GitHub Actions, Go 1.27.5 full suite, native acceptance matrix and production release signing.

No release approval or feature changes. The next GitHub run must confirm the new fixture and Docker stage, including action compatibility.
