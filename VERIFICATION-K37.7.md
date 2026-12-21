# K37.7 production security hardening

**NOT RELEASE-APPROVED.** K37.6 remains the reference candidate. This change
requires a new main CI run and a new private candidate. The signed release
policy, 274 mandatory platform/test pairs, trust roots, agents and Guard are unchanged.

## Runtime and dependency review

The K37.6 scan identified 22 HIGH entries under the global npm installation.
The server starts through Node directly. The runtime stage now removes npm,
npx and the root npm cache after the locked dependency install. The build and
the UID 1000 smoke test import both production dependencies. The smoke test
also rejects residual npm paths and dangling command links. Removal affects
the final filesystem. The original pinned Node base layers still contain npm.
Build and test stages retain their tooling.

The existing Trivy 0.77.0 digest remains pinned. Six HIGH entries were found
in its Go dependencies. Run **K37.7 Trivy upgrade review** from main to check
the latest stable official release. With a newer version the job resolves its
digest, copies the scanner from a stopped container, examines Go module
metadata and scans both binaries using the pinned scanner. A missing image,
ambiguous module replacements or failed checks require review. The proposed
binary is never executed. Check publisher provenance, licenses, CA bundle,
CLI compatibility and the full candidate scan before adopting a new digest.
No automatic update, signing, publication or vulnerability exception occurs.

## Candidate checks

Run ordinary CI and then the private candidate with its numeric CI run ID.
Inspect comparisonK376 in the digest diagnostics. It reports entry counts
and deltas for each severity, npm tar HIGH, Trivy HIGH and HIGH with fixes.
Historical counts can change with scanner databases. Compare the full reports
before attributing any difference to a dependency change. The supplied K37.6
scan reproduced all counts and its recorded SHA-256 locally.

For the MiniZip critical finding, scanReview.miniZipReview examines bounded
ZIP, TAR, gzip, bzip2 and XZ layers including nested content. Review
archivesChecked, archiveFailures, archiveNameIndicators, archiveContentIndicators,
unexaminedArchives and limitReached alongside the existing fields. Limits include
four layers, 20,000 inner entries, 64 MiB per archive or expanded member and
256 MiB cumulative expansion. No member paths are extracted to disk or exported.
Unsupported formats, malformed data and limits require independent investigation.
Heuristics can miss stripped or unrecognised content. The two K37.6 archive
names and bytes were absent from the diagnostics. Their contents remain unknown.

## Exception record

No exception granted. CVE-2023-45853 remains open pending review of the
new digest. Record the exact package/version, scanner report hash, immutable
manifest, relevant Debian advisory, archive coverage, any residual uncertainty,
reviewer and decision in private evidence. Fix and rebuild if affected.
Use the existing independently signed acceptance procedure for justified
exceptions. Never transfer an exception from an earlier image without review.

## Verification scope

Local tests cover the release gate, candidate pipeline, CI contracts, simulated
Docker build, archive fixtures and scan comparison. Docker, live registry,
native Windows, full Go builds and actual fresh scans require the GitHub runs.
No production approval follows from local fixtures.
