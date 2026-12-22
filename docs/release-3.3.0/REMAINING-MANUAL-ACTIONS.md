# What the owner must do

In this order. Nothing here can be done without your accounts, keys or machines.

1. **Look at the change.** `REVIEW-FOR-CHATGPT.md` is written for an independent reviewer.
2. **Put the branch in GitHub** as a pull request to `main` (commands in `RELEASE-READINESS.md`). CI now runs Windows, both real image builds and the Alpine image for the first time with this code. Every failure there is a finding, not noise.
3. **GitHub settings:** *Require review from Code Owners*, secret scanning with push protection, and the two environments with required reviewers. Compare the three key fingerprints with your offline records.
4. **Lab:** allow and create the machines on an isolated bridge (`lab/README.md`), or say where else they may run. No machine of yours was contacted. The Windows, Rocky, Fedora, Alpine and openSUSE parts of the lab have never run: expect small corrections in the lab code first. Each machine needs its UUID, SSH host key and, once for the lab, addresses of your own network that the guests must not reach. arm64 needs an arm64 machine.
5. **Candidate:** freeze the commit, run *Production candidate* with your production key in its environment. Read the scan. Decide yourself about every CRITICAL finding.
6. **Evidence:** `lab.py run`, then the cases for a person in section 3 of `ACCEPTANCE-TEST-PLAN.md`. Review the logs and sign with the offline acceptance key.
7. **Decide and publish** with *Production release*. Publish `RELEASE-TRUST.txt` outside the server, and commit the entry that the job prints to `release/published-packages.json`.
8. **Your own installation:** agents and database from before 3.3.0 are not migrated. Plan a new empty volume and enroll the hosts again. Keep the old volume.

The decision to discontinue 3.2.3 comes from your brief. If you want to keep the old history visible, keep the old server image and volume; there is no import.
