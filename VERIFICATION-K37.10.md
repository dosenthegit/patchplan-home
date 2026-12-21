# K37.10 candidate security review

**Not release-approved.** Base source is the K37.7.1 snapshot associated
with main commit `831743e9f50775e5724ff0bdfd6fd5184d313ff7`.
Check that main still matches before applying. Keep review/k37-8 separate.
No change to the server API, GUI, agents, Guard, acceptance keys or release version.

## Build and verification

The last upstream review did not identify a newer stable distribution.
This is a downstream rebuild of Trivy v0.77.0. The pinned upstream image
supplies only its CA bundle. The pinned Go builder fetches the versioned
module through proxy.golang.org using sum.golang.org, records its module
checksum in the build log, changes x/net to v0.64.0, verifies cached modules
and compiles with Go 1.27.5 and GOPROXY off. Review the build log and source
checksum. The checksum database does not authenticate publisher intent.
The CLI must work in the final restricted container. Candidate scanning
uses a separate BuildKit export with the same binary hash as the runtime.
The candidate itself is never used as a source of runner executables.

The Node 26 Bookworm digest remains unchanged pending registry comparison.
Run **K37.10 Node and Trivy upgrade review** on main. The job compares
the current Node digest with the upstream tag, scanning differing base
images with the same database. It cannot change a pin. Base counts include
npm removed from the runtime. A new approved pin requires a fresh commit and CI.

## Decision procedure

1. Require green main CI, including both image builds and migration.
   Verify the scanner build and review job results before production signing.
2. Run Production Candidate with that exact main CI run ID. Inspect
   comparisonK3771 in the diagnostic and retain all seven candidate files.
   The baseline is the original scan, not a simultaneous database refresh.
3. Require module coverage, OS and Node package inventories, zero remaining
   targeted findings and zero unexpected critical findings. The six target
   IDs account for eight package findings. New HIGH findings still require
   review. A change in the database can change totals independently of code.
4. The only recognized CRITICAL case is CVE-2023-45853 on the exact Debian
   zlib1g version. If present, require the K37.8.1 fingerprints, bounded
   inventory, archive checks and no indicators. This does not establish
   absence. A separate, signed, digest-specific assessment remains mandatory.
   A changed ownership or archive layout requires investigation.
5. Exercise a real central SBOM scan including a cold database download.
   Collect native acceptance evidence for the new commit and manifest.
   Publication rechecks the scanner policy, signed evidence and scan age.
   No scan suppression, automatic exception or publication is authorized.

Local tests use synthetic fixtures and the previous candidate report. The
new scanner build, registry data, final image, and actual remediation counts
require GitHub Actions. If a check fails retain the diagnostic and do not
substitute the old CLI or publish the candidate.
