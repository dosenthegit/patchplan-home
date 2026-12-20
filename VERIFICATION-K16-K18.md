# CI follow-up K-16–K-18

Development candidate — not release-approved. Baseline remains 3.2.3.
Input: English acceptance candidate, commit 012a5ac; GitHub Actions logs 136732371521.

- K-16: Add OpenSSL to the Node test stage only. The original CI log reports `spawnSync openssl ENOENT` for two tests. The production stage is unchanged.
- K-17: Replace the Windows ACL test fixture's incremental icacls grants with an exact protected SDDL descriptor. Existing explicit ACEs could survive the previous setup; this is a hypothesis, not a confirmed native root cause. The production Guard is unchanged. The test checks private ACL acceptance, Everyone access rejection, inherit-only Users access rejection, and restoration. Fixture setup failures are fatal; lack of elevation in GitHub Actions is fatal. Native Windows execution remains required.
- K-18: Disable setup-go caching in all three jobs because the dependency-free modules have no go.sum. Static CI tests check this and the OpenSSL dependency.

Local verification: static CI checks PASS; Linux Guard tests PASS (Go 1.23.2); Windows cross-compilation attempt timed out; native Windows, Docker and full CI not run here. No release approval or production signing.

Repository configuration remains required: set PATCHPLAN_HOME_323_ZIP_URL to the owner-controlled HTTPS location of the exact baseline archive pinned in release/baseline-3.2.3.json. Do not change the pinned digest to bypass the migration gate.
