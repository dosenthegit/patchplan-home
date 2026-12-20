# CI follow-up K-26 — Windows subprocess input encoding

Status: development candidate, NOT RELEASE-APPROVED. Approved baseline remains 3.2.3. Component versions remain server 3.3.0, agents and Guard 3.2.0, API 1.

## Input and CI evidence

Input K25 archive, commit `466f7d22eaae8d292f95c51d1ede829cbfb1642c`, SHA-256 `fcdff99e4092da1615ebb7617b865c42ec440f4a24b12d1a056c21195935827d`, verified against the supplied checksum. The user supplied a Windows CI log excerpt showing 19 of 20 tests passed: 9/10 under Windows PowerShell 5.1 and 10/10 under PowerShell 7. The only observed failure was the native Go bridge fixture on 5.1: exit 1, invalid character U+FEFF at the start of JSON instead of expected exit 12. The complete Linux job from this run was not provided; no new Linux result is asserted.

## Changes

- Added shared `Start-HomeUtf8InputProcess` and `Send-HomeUtf8ProcessInput` in the existing protected, manifest-verified `Transport.ps1`. .NET with StandardInputEncoding receives an explicit strict UTF-8 encoding without a BOM before process startup. .NET Framework uses a temporary Console.InputEncoding change with guaranteed restoration, following the existing Guard admission pattern. The writer checks the preamble, sends raw strict UTF-8 and closes the stream for EOF. It neither strips nor accepts a BOM in protocol data, retries operations nor terminates a subprocess.
- **Production:** `Runner.ps1` uses both helpers for its native Go job process; the existing exit-code handling, journaling, no-timeout wait and no-kill rule are unchanged.
- **Production:** `Transport.ps1` uses both helpers for the curl configuration sent on stdin. The config still carries credentials only through stdin, not command line arguments. TLS, certificate checks, request options, timeout and error handling remain unchanged.
- **Tests:** the native bridge fixture now invokes the same production helpers; its simulated HTTP 401 and report-only recovery assertions remain in place. Its mock adapter explicitly uses strict UTF-8 input as well.
- Added a non-destructive raw pipe test, `scripts/windows-stdin-encoding.test.ps1`, discovered by the existing CI test loop in both editions. It forces the legacy console encoding, sends null, non-ASCII JSON and curl-like config, compares raw bytes (including EOF) in a harmless local child and verifies restoration of the parent console input encoding.
- Added static checks for the helper implementation and all call sites, and package-build checks that the actual Windows package contains the shared helper and both production callers. The existing Guard admission implementation is unmodified. Go source, strict JSON decoder, signatures, local policy and release gate are unchanged.

The Windows candidate packages and their hashes must be rebuilt and signed from this revision; old K25 signed artifacts or evidence cannot be reused as approval for K26. The CI development build continues to use unsigned development packages only.

## Verification

- PASS: verified input checksum and exact source commit; static CI regression; PowerShell structural check (25 files); Windows task-policy regression; shared security definitions.
- PASS: six negative static mutations (BOM-capable input, lost console restoration, disabled preamble guard, bypass of the helper at each of the three callers).
- PASS: complete Docker layout simulation, including mandatory workflow checks in the filtered context and signed prebuilt package rejection cases.
- PASS: fixture package and launcher build, manifest/hash validation, reproducibility of fixture archives, signed release set verification and server-only version independence.
- NOT RUN: Windows PowerShell 5.1 and 7 runtime tests, PSScriptAnalyzer, native Go bridge, raw stdin test and actual Docker build for K26. The local environment does not provide PowerShell, a usable Go compiler or Docker. Prior CI results are not K26 native evidence.

The next GitHub Actions run must confirm all eleven PowerShell scripts under both editions (22 runs) and the required Linux, migration and release-readiness jobs. Full native platform acceptance, digest-pinned images and signed release evidence remain mandatory.
