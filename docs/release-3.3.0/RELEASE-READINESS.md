# Release readiness 3.3.0

**Not released.** 3.3.0 becomes a release when the workflow *production release* ends with PUBLISHED, and in no other way ([PRODUCTION-RELEASE.md](../PRODUCTION-RELEASE.md)).

| Condition | Where to see it |
|---|---|
| Green CI of the commit, all jobs of `release/ci-contract.json` | Actions, workflow `ci` |
| Settings of the repository made once: environments without bypass, package access, publishing account, approved policy revision in both environments | *Set up GitHub once* in PRODUCTION-RELEASE.md |
| Package rights checked with the disposable package, after the approved policy revision is set, and compared by eye with the public package | Actions, workflow `registry access check` without *create*, steps 5 to 8 in PRODUCTION-RELEASE.md |
| Signed candidate tested and scanned: READY | job `accept` of the release run |
| PUBLISHED | attested receipt of the same run, then the entry in `release/published-packages.json` |

The other files in this directory are reports of the work until 23 December 2026. They describe the state and the process of that time, among other things acceptance on machines with offline signatures. That process is replaced; its cases remain as extended validation.
