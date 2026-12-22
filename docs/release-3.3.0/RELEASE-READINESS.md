# Release readiness 3.3.0

## Decision: NO-GO for production

The source is a technically improved candidate. It is not a release.

| Condition | Status |
|---|---|
| F1–F3 corrected and regression tested | PASS |
| G1–G8 of the independent review corrected and regression tested on Linux | PASS; Windows parts NOT RUN on Windows |
| Regression of Go, Node, Python on Linux | PASS |
| Agent on a real Linux machine | See `TEST-RESULTS.md`: Ubuntu 24.04 with lab keys. Development result, not evidence |
| Agent on the other seven Linux platforms | NOT RUN |
| Agent on Windows 11, Server 2022, Server 2025 | NOT RUN |
| CI for this commit | NOT RUN. Not pushed |
| Real image build on Alpine | BLOCKED here: no Docker registry |
| Scan of the finished image, SBOM | BLOCKED: needs the image |
| Production signature | BLOCKED: owner's key |
| Signed acceptance evidence, 272 results | NOT RUN: 0 of 272 |
| Full release gate on real evidence | BLOCKED by the above. The gate was tested with fixtures and refuses synthetic evidence |
| Independent review | First round answered in `REVIEW-RESPONSE.md`; the corrections themselves are not reviewed |

REUSED: none. The first release needs complete current evidence.

## Into GitHub

The delivery contains the source as a ZIP and the same commits as a Git bundle. The bundle also removes deleted files; unpacking a ZIP over an old checkout does not.

```bash
git clone https://github.com/dosenthegit/patchplan-home && cd patchplan-home
git fetch /path/to/patchplan-home-3.3.0.bundle k38-final:release-3.3.0
git diff --stat main release-3.3.0
git push origin release-3.3.0        # then a pull request to main
```

With the ZIP instead: empty the working tree first (`git rm -rq .`), unpack, `git add -A`.

## Road to GO

1. Independent review and green CI on the pull request.
2. Lab on Windows and the remaining Linux platforms; correct what it finds.
3. Merge, freeze, candidate, scan decision, complete evidence, signature.
4. Full gate without a failure, then the owner's written decision.

A failure in steps 1–2 can change package bytes. No evidence should be recorded before the commit is frozen.
