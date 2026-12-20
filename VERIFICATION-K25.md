# CI follow-up K-25 and Windows test-suite audit

Status: development candidate, NOT RELEASE-APPROVED. Approved baseline remains 3.2.3. Server 3.3.0, agents and Guard 3.2.0, protocol API 1.

## Input and CI evidence

Input K24 archive, commit `bb018eef46062e5e9a06ba3f04c68219a9c80144`, SHA-256 `e4f5643db87c60c9973eaf42b3a82dd16689f3e9e2bb067de7483d4b0036e2ca`, verified against the supplied checksum. GitHub log `logs_136751794366.zip` shows native Windows Go tests and PSScriptAnalyzer passed, along with Linux, the complete development Docker image, 130 Node tests and pinned 3.2.3 chroot migration. Windows PowerShell 5.1 failed during the first test because Test-PackageName was not imported; remaining PowerShell tests and release-readiness were not reached.

## Changes and proactive audit

| Test | Review / action |
|---|---|
| home-guard.test.ps1 | Import the real Test-PackageName dependency and fail explicitly if an extraction target is missing. |
| home-tls.test.ps1 | Reviewed transport helper, fallback modes, mocks, no network and request diagnostics; no further definite defect found statically. |
| home-windows-lifecycle.test.ps1 | Fully render the Windows launcher template, including the release verifier and synthetic public key; use the actual package version from package.json. Missing template expansion would prevent a meaningful parser test. |
| windows-acceptance-token.test.ps1 | Reviewed SecureString helper, format, read-only state, random input and cleanup; native test still pending. |
| windows-command-policy.test.ps1 | Import real Test-PackageName used by Test-JobPackages and Invoke-WinGet. Add explicit missing-function checks. |
| windows-go-bridge.test.ps1 | CI previously supplied no mandatory Executable parameter. Build the actual native Go helper from this commit and pass its path in both editions. Use a deterministic simulated HTTP 401 result to test retention (transient failures retry within the same invocation), explicitly restore authentication before replay, and assert schema 2, exit 12, archived acknowledgement and no re-execution. Capture native stdout, stderr and exit code directly, using BOM-free stdin. This is an offline fixture, not a real package operation. |
| windows-journal.test.ps1 | Remove stale reference to deleted Get-PatchplanHomeAgent.ps1; parse existing Runner, Install-Runner, Transport and Inventory sources. Select pwsh.exe on Core and powershell.exe on Desktop from the current PSHOME. |
| windows-runtime-upgrade.test.ps1 | Reviewed real extracted Initialize-GoRuntime, mocks and local file invariants; no further definite defect found statically. |
| windows-signing.test.ps1 | Reviewed actual extracted validation function, certificate/hash mocks and rejection cases; no further definite defect found statically. |
| windows-task-policy.test.ps1 | Reviewed actual deployment functions, task settings mocks and rejection cases; no further definite defect found statically. |

CI continues all discovered PowerShell tests under both editions even if one fails, logs each name and result, and fails the whole Windows job when any failure was recorded. No test is skipped, marked optional, or allowed to mask a failure. The bridge test must exist and its binary must build; PSScriptAnalyzer severity and release-readiness dependencies remain unchanged. The actual Windows bridge uses the native adapter's real package-manager activity check: a runner with another installation active may report busy, which is not a successful bridge test.

No change to the production runtime, policy, signing material, baseline digest, license or versions. The extra fixes are limited to the test harness and CI.

## Verification

- PASS: input checksum, exact expected Git commit, PowerShell structural checks (24 files), static CI and Windows task-policy regression, shared source checks.
- PASS: complete Docker layout simulation, including native Go stage file layout, prebuilt package rejection cases and the workflow regression in the filtered build context.
- PASS: six negative static mutations (both missing function imports, missing launcher expansion, deleted journal source, absent executable argument, masked final failure).
- NOT RUN: Windows PowerShell 5.1/7, PSScriptAnalyzer and native Go bridge execution for K25; these tools/platforms are unavailable in this environment. A structural smoke test is not a native parser or execution test.
- NOT RUN: actual Docker build or full GitHub CI for this revision, native platform acceptance, signed release production.

The next CI run should provide detailed results for all ten tests in both PowerShell editions. Static review cannot guarantee a green native run. A green CI run does not approve the release; native acceptance and digest-pinned signed release evidence remain mandatory.
