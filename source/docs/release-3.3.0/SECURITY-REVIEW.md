# Security review 3.3.0

> **Historical development record.** This report describes an earlier 3.3.0 work round, not the final release status or current mandatory acceptance procedure. See the [official release record](RELEASE-READINESS.md) and [current release procedure](../PRODUCTION-RELEASE.md). Original findings and results are preserved below. The historical waiver procedure below was superseded by the production zero-finding rule; it does not permit any CVE exceptions today.

Done by the implementer. It does not replace an independent review.

## Guarantees that must not weaken

| Guarantee | State | Shown by |
|---|---|---|
| Guard is an independent local boundary | Unchanged for admission. New `status` call: runs after the same policy and integrity checks, only reads, consumes no authorization. The separate questions `patch`, `bulk`, `restart` are gone | `guard/main_test.go`; VM case `local-policy` asks Guard directly |
| The server never raises rights | Unchanged. The server lost every call that could stage or fetch agent code | `scripts/windows-local-profile.test.ps1`, `agents/go/local_policy_test.go`, VM cases `local-policy`, `compromised-server` |
| Replay protection | Unchanged | Guard tests |
| An uncertain outcome is never run again | Unchanged for packages. Windows restarts now follow the same journal: at most one request, also after an interruption before or after it | `TestRestartIsRequestedAtMostOnce`, `scripts/windows-restart-worker.test.ps1`, VM cases |
| Only signed packages; no downgrade except local verified rollback | Unchanged; packages before 3.3.0 are refused | `release-verify`, `home-setup-isolated`, VM cases |
| Fail-closed release | Stricter: one CVE rule, bound waivers, small Dockerfile language, wider reuse conditions, observations bound to one artifact set, immutable package versions | `release-gate`, `production-pipeline`, `risk-release` tests |
| Separate production, acceptance and lab keys | Unchanged. Lab releases refuse the committed roots | `lab/releases.py` |
| No secrets for untrusted pull requests | Unchanged: `ci` has read permission and no secrets | `ci-workflow.test.py` |

## What a waiver can and cannot do

It covers one CVE, package, installed version and location in one image digest and one scan report, for at most 30 days. It cannot cover a missing scan, an unsupported operating system, an old scanner module or a finding that was fixed before. No tool creates one. Expiry is evaluated again in the publication job, just before the image is copied. The approver is a name in a document signed with the acceptance key: the signature, not the name, is the authority.

## New or changed attack surface

- `lab/` can reset and cut the power of machines. Hypervisor, snapshot and guest must report the same configured UUID; names, tag, bridge, marker, SSH host key and isolation are checked too, and a Proxmox lock is never skipped. It is not part of the image or packages.
- The database refuses unknown files before it opens them for writing, and leaves no file beside them.
- Alpine uses musl. Node.js publishes musl builds as unofficial; the Docker image `node:alpine` is the official Docker image built on them. This is a trust decision that the owner should know. Alpine's advisories list mostly fixed issues, so a low count is partly a reporting difference. Trivy uses the same source.

## Remaining risks

| Risk | Assessment |
|---|---|
| Nothing was run on Windows after the engine change | High until tested. Blocks the release |
| No scan of the finished image | Unknown result. Blocks the release |
| One password, no second factor | Accepted condition: never on the internet |
| Proxy without a forwarded client address | One attacker can lock out all logins for a while. Documented and visible in `PPH_AUTH` |
| Full rights and a compromised server | The server can order all updates and restarts that the host allowed. By design; choose lower rights |
| Server exclusions are not a local boundary | By design; lock packages locally |
| Restart that Windows delays | The host stays closed until it has started again or an administrator decides. Safe, but it needs attention |
| Interrupted package script with rpm or apk | The package manager does not record it. The hold and the administrator's check are the protection |
| Restart need without hook covers kernels only | Libraries are not detected on minimal systems |
| Review by one maintainer | `CODEOWNERS` cannot give a second pair of eyes. Use an independent reviewer for `release/`, gate and workflows |
| Secret scanning | A pattern check in CI; GitHub scanning must be switched on by the owner |
