# CI follow-up K-24

Status: development candidate, NOT RELEASE-APPROVED. Approved baseline remains 3.2.3. Component versions remain server 3.3.0, agents and Guard 3.2.0, agent API 1.

## Input and CI evidence

Input K22–K23 archive, commit `efaa3b18bfd845cc75cb929243b6036c41ae6cb8`, SHA-256 `206ec25e242859d41785086922a4332da967ad0120bcfdc441ad55c19d32c374`, verified against the supplied checksum. GitHub log `logs_136748548878.zip` shows Linux and pinned 3.2.3 chroot migration jobs passed, native Windows Go tests passed, and the complete development Docker image built with all three test markers and uploaded metadata. The Windows job alone failed: PSScriptAnalyzer reported `PSAvoidUsingConvertToSecureStringWithPlainText` in the disposable-VM test script `scripts/home-windows-acceptance.ps1`, line 26. The analyzer invocation now works correctly; subsequent Windows PowerShell tests and release-readiness were not run.

## Changes

- Replace the deterministic plaintext conversion in the acceptance script with a test-only helper, `scripts/windows-acceptance-token.ps1`, that generates 32 random bytes, appends the `home-` prefix and 64 lowercase hexadecimal characters directly to a SecureString and makes it read-only. The random byte buffer is cleared and the RNG disposed. The acceptance script disposes its SecureString during cleanup. No real credential is supplied, stored or printed by the helper.
- Keep the helper next to the acceptance script when copying the source to a disposable VM. The existing mock enrollment API, lifecycle assertions, task protections and local Guard policy remain unchanged.
- Add non-destructive `scripts/windows-acceptance-token.test.ps1`, automatically discovered by the existing CI test loop in Windows PowerShell 5.1 and PowerShell 7. It checks type, length, read-only status, actual token grammar and distinct generated values. Only synthetic strings are inspected; unmanaged BSTR buffers are zeroed and freed.
- Extend static CI regression checks to ensure direct SecureString construction, no plaintext conversion or analyzer suppression, and the shared helper's use by both scripts.

No production code, runtime policy, workflow severity or analyzer rule, version, base-image reference, signing material, baseline checksum or license change. The existing upload-artifact runtime deprecation warning remains unrelated to the blocking error.

## Verification

- PASS: input checksum and clean Git commit; PowerShell structural smoke check (24 scripts); static CI regression; Windows task-policy regression.
- PASS: complete Docker layout simulation suite, including prebuilt-package rejection cases and the static workflow test in the reconstructed context.
- PASS: static negative checks reject reintroduced plaintext conversion and rule suppression; shared security definitions and Git tracked-file policy, whitespace and object integrity.
- NOT RUN: native PowerShell parser, PSScriptAnalyzer, the new PowerShell runtime regression, actual Docker build or GitHub Actions for K24. The local environment does not provide PowerShell or Docker. The previous K22–K23 log proves the prior revision's Docker build, not this revision's.
- Native acceptance, signed release production, pinned base images and complete release evidence still required.

A passing GitHub CI run is necessary but does not approve the release.
