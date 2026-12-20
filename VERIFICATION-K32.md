# RC3 K32 — version-independent maintenance integration fixtures

**Development candidate — NOT RELEASE-APPROVED.**
Server 3.3.0; released package version 3.2.1; Linux and Windows runtime
components 3.2.0; Guard 3.2.0; API 1. K32 is a test-only correction.

## Finding and evidence

The owner supplied the migration-323 artifact from GitHub Actions commit
`aa318264cfccb53a364348abef1d3c860937d2fe`. The artifact's log matched
its declared SHA-256 digest
`ec695acb6dac7ef40990aa55494937a5d335862aa6285b5366655be787bf8c42`.
Its baseline SHA-256 matched `release/baseline-3.2.3.json`:
`5e1ea256ae025b4fd272b9ea52a722ad503bda9cf4bc6e49b8314e63ee38b715`.
The supplied result was FAIL (exit 1). The preceding source-based migration,
resume, rollback, replay/policy/token preservation, uninstall, recovery and
clean reinstall assertions passed. The baseline's agent package version
is 3.1.11, while its source version is 3.2.3.

RC3 increased the signed package version from 3.2.0 to 3.2.1. The old
`maint_suite` hard-coded its next package version to 3.2.1. The local
verification boundary correctly returned "not newer than the installed
release. Nothing was executed." The maintenance integration test, not the
migration runner or production release verifier, needed correction.

## Implementation

- Derive the successor from the installed fixture's manifest and assert
  that the installed version is the current package version.
- Generate the next-release archive names, signed manifests, assertions
  and interrupted-upgrade metadata from the same successor version.
- Generate a further successor for the simulated interrupted upgrade.
  The helper handles the verifier's numeric component range, carries on
  overflow, and fails closed if no successor is representable.
- Verify rejection of both a same-version package and an older package
  signed by the trusted fixture key; assert that the installed manifest,
  agent binary, configuration and Guard policy bytes do not change.
- Add a helper regression matrix to the existing CI/Docker migration
  test, including current and future package versions, overflow and
  invalid inputs. Existing migration failure/blocked behavior remains.

The fixture uses 3.2.1 -> 3.2.2 -> 3.2.3 solely in disposable test
packages. The source package version remains 3.2.1. Neither the installed
Guard nor the verifier, release gate, workflow definitions, production
signing, application or agent code is modified. The test signing keys are
generated and held only in temporary test directories.

## Local verification

The original source and the patched working tree were tested with the
exact pinned baseline using the existing migration runner inside an
isolated Linux user namespace and disposable chroot:

```sh
unshare -Ur python3 -I scripts/ci-migration-test.py \
  --baseline /path/to/patchplan-home-3.2.3.zip \
  --result /path/to/migration-result.json
```

- Before K32: FAIL (exit 1), same error as the supplied GitHub artifact.
- After K32: PASS (exit 0), log SHA-256
  `f730436fbaf74da173dc59b5e41db8644f39eb598fbf24ea6300a9a49afd5d65`.
  All nine logged checkpoints completed, including the version-independent
  signed upgrade, same-version and signed-downgrade refusal, rollback,
  crash recovery, offline repair and offline removal.
- `python3 -I scripts/ci-migration.test.py`: PASS, including K32's
  successor-version matrix and all existing migration-runner cases.

Additional targeted checks:
- Standalone clean Linux chroot suite (without the previous-source archive): PASS.
- Signed packaging and reproducibility (`home-build.test.py`): PASS.
- Release gate positive and negative fixture cases (`release-gate.test.py`): PASS.
- Static mandatory CI, image smoke and publication rules (`ci-workflow.test.py`): PASS.
- Python RFC 8032 and OpenSSL Ed25519 verification checks: PASS; the
  remainder of `release-verify.test.py` could not run because the Go
  compiler is not available in this environment. No claim of full
  Go/PowerShell/Docker verification is made.

These are development test results from a working tree using fixture
binaries, fixture enrollment, a fixture Guard using the real Python
release verifier, and ephemeral signing keys. They are not signed
acceptance evidence for a new GitHub commit. No release approval follows
from this result.

## Next gate

Push the complete corrected source tree to the existing main branch.
Require a fresh green Linux job, Windows job, migration-323 job and any
dependent readiness/build workflows. Confirm the new migration artifact
reports PASS and the actual new commit. Use the resulting RC3 Synology
Lab image only for isolated lab testing; repeat the outstanding native
acceptance cases. Strict Home and production release approval remain
subject to the unmodified security and release gates.
