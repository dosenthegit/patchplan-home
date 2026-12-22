# For the independent reviewer

Your points G1–G8 are answered one by one in `REVIEW-RESPONSE.md`, the latest corrections in `CHANGE-REPORT.md`. The list below is what I would challenge next.

Base `94c2e77284646c32b69aedf47295cd9c1f20cbd8`, branch `k38-final`. Read the diff, not only the reports. Please try to refute the following; each names the place.

## Claims to challenge

1. **Waivers.** `verify_scan_exceptions` and `scan_decision` in `scripts/release-gate.py`. Can any waiver hide a second finding, another image, another scan or an incomplete scan? Is the same call made in `production-pipeline.py` for candidate and promotion? The location is `PkgPath`, else the scan target: is that unique enough for operating system packages?
2. **Interrupted upgrade.** `packaging/upgrade-linux.py`, `maint-linux.py`; Windows `Restore-HomeUpgrade` (two identical copies, compared by CI). `scripts/upgrade-recovery.test.py` stops at every step. Is there a step it does not see, for example between file system calls?
3. **Guard `status`.** `guard/main.go`. It replaced separate questions. Does it reveal or allow anything new? The Linux executor asks again just before it runs, and Guard's authorization is still consumed once.
4. **One Windows engine.** `RequestRestart` in `agents/windows/go/job`, `Request-WindowsRestart` in `Runner.ps1`. Can a restart be requested twice, or be reported as done when it was not? `RestartPending` and `otherChannel` in `runner_windows.go`: can the two channels still collide? Not run on Windows.
5. **Archive bound.** Can a hostile server make the host lose evidence of an unresolved outcome by flooding it?
6. **Database.** `database.mjs`. `inspect` reads an immutable connection, or a temporary copy when a log exists. Can the two give another answer than the later normal connection?
7. **Dockerfile reader.** `check_dockerfile`. Is there syntax that BuildKit understands differently from this reader but that is still accepted?
8. **Evidence reuse.** `release/risk-policy.json`. Is one real machine of each family (the sentinel) enough for `server-process`?
9. **Ledger.** `published_packages` and `package_history`. Can a package version get other contents without a refusal, short of rewriting `main` and deleting releases?
10. **Lab.** Do the cases in `lab/linux/cases.py` check the whole criterion in `ACCEPTANCE-MATRIX.md`? `coverage: full` for Windows is a statement about the design: the code has never run.
11. **Removed cases.** The reasons at the end of `ACCEPTANCE-MATRIX.md`.

## Earlier statements that I correct

- I wrote that package version 3.2.3 equals the baseline's number. The baseline is *server* 3.2.3; its packages were 3.1.11.
- The first upgrade fix was reported as complete although `repair` ended with exit code 1. That was wrong. The cause was the lock; see `IMPLEMENTATION-REPORT.md`.
- My removal of three Guard modes broke every Linux package job for some commits. The unit tests did not see it, the VM did. Treat untested Windows code with the same suspicion.

## Not verifiable here

Windows, Docker builds, GHCR, GitHub Actions, the Trivy database, production keys, other distributions. Image figures for the Alpine choice come from Docker Hub's public data, not from a scan of this image.
