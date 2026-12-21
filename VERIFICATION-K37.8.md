# K37.8 existing candidate review

Create branch `review/k37-8` from commit `831743e9f50775e5724ff0bdfd6fd5184d313ff7`.
Overlay this snapshot in a clean checkout and push the branch. Keep main at
the original candidate commit. The push triggers K37.8 existing candidate
review. Use Re-run jobs on that run if necessary. Normal CI may run its own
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
