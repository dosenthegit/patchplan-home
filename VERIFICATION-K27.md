# K27 — public package permissions and final-image runtime regression

**Status: RC2 candidate, NOT RELEASE-APPROVED.** Patchplan Home 3.2.3 remains
the stable baseline. Server 3.3.0, agent/Guard 3.2.0 and API 1 are unchanged.

## Input and failure

Local frozen K26 source archive SHA-256:
`6276b314c7f64a3e16efd82fba95826de8c06ca4c52b368e0f4df9f6d13e16d2`
(verified against SHA256SUMS-K26.txt). Local source commit:
`cb7278537d6b660668863d5810126d0a659196d1`. The user tested the lab image
built from the corresponding GitHub K26 source commit
`6e08acd60297dd2121f992d87f8bc3e325691183`.

RC1 was built and signed successfully but failed the first NAS runtime check.
The user supplied the startup exception EACCES for
`/app/home-packages/INSTALL-SHA256SUMS`, and an independent inspection of the
actual image showed UID/GID 1000, root-owned mode 0555 package directory and
root-owned mode 0400 public package files. The lab workflow's umask 077 had
produced mode 0600 input files; Docker's former write-bit removal alone
produced mode 0400. A build-time seal created by root did not detect the
problem. This was an image packaging defect, not a NAS volume permission
defect.

## Implemented

- Normalize only the public distribution directory in a common stage after
  building or verifying the packages: regular files 0444, directory 0555;
  refuse links, nested directories and other non-regular entries. Explicit
  root ownership on the final COPY. No package bytes, signatures or hashes
  are changed by the normalization.
- Keep the root-owned immutable application, existing security boundary,
  UID/GID 1000, image integrity seal, read-only runtime and signing gate.
  Add an actual build-time seal verification as the final runtime UID.
- Mandatory Linux CI builds both modes. The signed prebuilt regression uses
  the real Go binaries and signer with a newly generated disposable test key
  outside the context, then reproduces the RC1 input mode 0600. It is not
  a release image. No private key, package set or image is uploaded by CI.
  Only image metadata is retained.
- Start both final images with normal entrypoint, fresh data volume,
  read-only filesystem, capabilities dropped, no-new-privileges, no exposed
  network or real credentials. Require the image's own healthy status,
  successful health probe, exact package mode/status and names, root
  ownership, 0444/0555 modes, no write access as UID/GID 1000, and a valid
  sealed tree. The isolated test has an explicit documentation-only trusted
  proxy address because a network-none container has no default gateway.
- The manual RC2 lab workflow accepts only the exact main commit that
  already passed CI. It uses the existing lab key, runs the same final
  image smoke check and exports the new image tag only after success, with
  source commit, image ID, metadata and checksums. No registry publishing.
- Instructions for reusing the NAS deployment and secret file are in
  `docs/RC2-SYNOLOGY-LAB.md`. The previous RC1 tag must remain distinct.

## Local verification

| Check | Result |
|---|---|
| K26 input archive checksum and local commit | PASS |
| Static CI checks, both mandatory final-image tests, gate dependency and no publication | PASS |
| Shell syntax of both added scripts and YAML structure of both workflows | PASS |
| Both common package stage simulations with mode 0600 inputs | PASS; public files 0444 and directory 0555, bytes unchanged |
| Negative simulation of original write-bit-only command | PASS; reproduces 0400 public file modes |
| Negative simulation of metadata symlink | PASS; refused |
| Existing signed prebuilt stage, wrong/missing component or package, tampered, foreign-key and missing dependency cases | PASS (simulation) |
| Release gate, acceptance evidence and provenance negative regression suite | PASS; repository remains unpinned and not release-approved |
| Fixture package build, reproducibility, signatures, manifest and launcher hashes, shared sources | PASS |
| Node package, network boundary and server lock suites | PASS 12/12 with required PATCHPLAN_TIMEZONE=Europe/Stockholm (initial invocation without timezone correctly failed two suites; rerun with documented configuration passed) |
| Isolated smoke network policy with no gateway and explicit proxy address | PASS (unit check) |
| Actual Docker build and normal container start of either K27 image | NOT RUN locally; no Docker daemon/CLI |
| Full CI, native Windows/PowerShell, full Go suites, Synology and native acceptance of K27 | NOT RUN locally; run GitHub CI and the lab workflow next |

The package stage simulation verifies layout, command results, modes and
bytes; it does not simulate Docker ownership or native image startup.
The mandatory actual runtime smoke at GitHub is the new regression gate.
No new release approval or successful NAS start is asserted. Do not reuse
RC1 image acceptance evidence for RC2. The full release gate still requires
pinned base image digests, production signing, provenance, scans and native
acceptance evidence for the exact release.

## Public-source sanitization

This archive supersedes the earlier K27 bundle. The Synology deployment
instructions use the configured HTTPS origin rather than a personal lab
hostname. The repository and history in this archive were reconstructed from
the clean K26 input, not amended in the earlier K27 repository. Functional
K27 code and test behavior are unchanged.
