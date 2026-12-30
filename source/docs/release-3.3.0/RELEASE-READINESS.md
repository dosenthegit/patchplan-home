# Official release record — 3.3.0

**PUBLISHED — 26 December 2026, 17:36:38 UTC (18:36:38 CET).**

This is the historical closeout record for the official production release, not approval of later builds. The [GitHub release v3.3.0](https://github.com/dosenthegit/patchplan-home/releases/tag/v3.3.0) and its attested publication receipt establish the released artifact identity.

| Item | Recorded value |
|---|---|
| Product and agent package version | 3.3.0 |
| Production commit | `1a8e62b61bc3090d09374f764a7dd805be6d5cdb` |
| Approved signing and publishing policy revision at publication | `1a8e62b61bc3090d09374f764a7dd805be6d5cdb` |
| Production CI | [51972445870](https://github.com/dosenthegit/patchplan-home/actions/runs/51972445870), 118/118 recorded contract tests |
| Production release | [51977736281](https://github.com/dosenthegit/patchplan-home/actions/runs/51977736281): plan, candidate, accept and publish passed |
| Acceptance | READY evidence, five candidate agent cases passed |
| CVE decision | Zero findings in server and integration image at release; both checked again before publication |
| Publication receipt | PUBLISHED, same run; released assets read back |
| Ledger | [PR #8](https://github.com/dosenthegit/patchplan-home/pull/8) merged; package identity recorded in [published-packages.json](../../release/published-packages.json). PR #9 corrected ledger test fixtures before merge. |
| Development baseline at ledger closeout | `421084679dd1a9985a474783406d9d1d98462c2d` |
| CI on ledger merge | [51996222405](https://github.com/dosenthegit/patchplan-home/actions/runs/51996222405), passed |
| Release index SHA-256 | `f6ad120064326aa541b2210c6a856a48eb15a589a5dd4f8c1d309e4889b05e3d` |
| OCI manifest digest | `sha256:7a3e49c4a137612492a9e11e6a82ced91f551a512b49764d71efa11dbcb90500` |
| OCI index digest | `sha256:d39f9ea750f3f658300c7b3ef1d1a0b3dfcc03fa14af11134aecb435f433bc86` |

Approved deployment reference (from `APPROVED-IMAGE.txt` and the receipt):

```text
ghcr.io/dosenthegit/patchplan-home@sha256:7a3e49c4a137612492a9e11e6a82ced91f551a512b49764d71efa11dbcb90500
```

The zero-finding decision refers to the vulnerability database used during release. It does not imply that future vulnerability databases will have no findings. The extended native 272-result catalogue is not a requirement for each release and this record does not claim that every optional case passed. The [release acceptance documentation](../RELEASE-ACCEPTANCE.md) and [compatibility table](../COMPATIBILITY.md) describe what the automatic gate actually verifies.

Use the [production release procedure](../PRODUCTION-RELEASE.md) for subsequent versions. Never change the published 3.3.0 tag, image, package hashes or release assets. The development branch can advance independently of the released artifact.

## Historical development records

The other files in this directory preserve earlier work and findings (through 23 December 2026). The candidate status, then-unresolved tests, waivers and offline-signed procedures in those reports are historical, not the current release rules or evidence of an unresolved production blocker. Consult this record and the current gate documentation instead. The old [3.2.3 archive reference](../../release/baseline-3.2.3.json) is retained solely as historical provenance; its old GitHub variable and archive-download workflow are not required for 3.3.0 or later releases.
