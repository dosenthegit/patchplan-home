# K37.8.1 existing candidate review

Continue on the existing `review/k37-8` branch. Overlay this snapshot in a clean checkout
and push that branch to trigger K37.8.1. Keep main at the frozen candidate commit.
Use Re-run jobs on that run if necessary. Normal CI may run its own
test builds independently. This workflow never rebuilds or starts the candidate.
Do not merge the review branch before promoting the frozen candidate. A new
main commit requires new CI and candidate evidence under the existing policy.

The job uses the read-only GitHub token. The repository needs read access to
the private candidate package. It verifies the original workflow attestation,
commit, index and manifest bytes, config descriptor, local pull identity and
mounts. It exports the stopped filesystem without extracting paths. The review
reuses K37.7.1 limits. No signing key, registry write or release action is used.

Download k378-existing-candidate-review even on failure. The JSON contains
bounded GZIP records with path and content fingerprints, a fixed directory
category, suffix and magic checks, sizes and decoder outcome. No raw names
or file contents are exported. Missing magic, malformed headers, truncation,
CRC and length failures, resource limits and unexpected formats require review.
A missing signature alone cannot establish that the object is harmless.
Compare fingerprints privately against known package files if needed.
A checked result only means the expected coverage and indicator tests passed.
A failed verification, missing artifact or incomplete review supplies no clearance.

CVE-2023-45853 remains open. Review the exact Debian package and version,
the Debian tracker, bundled code and archive results before documenting any
independently signed exception. The six Trivy HIGH findings remain unchanged.
This review does not refresh the original scan, replace native evidence or
approve publication. Keep the report separate from the signed evidence tree.
Local tests use synthetic files and mocked registry calls. Live GHCR access
and the actual archive outcome require GitHub Actions.

K37.8.1 requires exactly one 83-byte ASCII text file matching both SHA-256
fingerprints recorded by K37.8. It must lack archive magic and MiniZip
indicators. The file remains subject to regular content scanning and is
reported separately from decoded GZIP archives. Other invalid GZIP files
still block completion. The normal candidate scanner has no classifier.
The bounded second pass checks Debian package lists for the exact path.
Unlisted or unavailable ownership is inconclusive. The alternatives flag
only identifies a path and header pattern. Neither observation establishes
provenance. No exception or release approval is granted.
