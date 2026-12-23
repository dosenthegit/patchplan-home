# Making a release

There is one CI (`ci`), one release workflow (`production release`) and one gate (`scripts/release-gate.py`). You start the release once and approve twice. Nothing has to be copied, downloaded, signed offline or tested by hand.

## The normal way

1. Merge the change to `main` and wait for a green `ci`.
2. *Actions → production release → Run workflow* on `main`. The version field may stay empty.
3. Approve `production-signing`. Look at the job `plan` first: it shows the commit, the changed components and whether the release chain itself changed.
4. Approve `production-publish` when `accept` is green.
5. Merge the pull request *Ledger: Patchplan Home X.Y.Z is published*.

Then publish `RELEASE-TRUST.txt` through a channel that the Home server does not control, and deploy by the digest in `APPROVED-IMAGE.txt`.

```mermaid
flowchart LR
  A[Run workflow on main] --> B[plan<br>finds the green CI of this commit]
  B --> C{{Approval<br>production-signing}}
  C --> D[candidate<br>sign, build, private registry, scan]
  D --> E[accept<br>real agent, evidence, gate<br>READY]
  E --> F{{Approval<br>production-publish}}
  F --> G[publish<br>approved policy, gate again, new scan,<br>copy the digest, GitHub release<br>PUBLISHED]
  G --> H[ledger<br>pull request]
```

| State | Meaning | Where it is written |
|---|---|---|
| BLOCKED | A demand is not met. Nothing public has changed, unless the message says that a publication was interrupted. | the failed job, first `RELEASE BLOCKED` line |
| NOT RELEASE-APPROVED | A signed candidate exists in the private registry. | `candidate-<n>-NOT-RELEASE-APPROVED` |
| READY | The evidence is complete and attested. **Still not published.** | `release-evidence-<n>` |
| PUBLISHED | Image tag, GitHub release and assets are public and were read back. | `release-receipt-<n>`, attested |

## What is decided where

| Job | Rights | Does |
|---|---|---|
| `plan` | read | Version equals `package.json` and is new; the commit is the head of `main`; both environments have a reviewer and allow only `main`; the newest green CI of exactly this commit, every job and test of the contract, live attestation. |
| `candidate` | signing key in one step, private registry | Signs without Docker, builds without the key, binds registry bytes, manifest, configuration and local pull, starts and scans the exact digest. |
| `accept` | read | Tests that digest and its signed packages with the real agent, writes the evidence and runs the gate. Then it rehearses the publication up to the first write, with the real registry and attestations. |
| `publish` | write releases and public registry | Compares the release chain with the approved policy, verifies everything again live, scans the same digest again, copies it. No key, no build. |
| `ledger` | own branch | Proposes the entry in `release/published-packages.json` and starts CI for it. Never writes to `main`. |

What the evidence contains and why it can be trusted: [RELEASE-ACCEPTANCE.md](RELEASE-ACCEPTANCE.md).

## Set up GitHub once

| Where | Setting |
|---|---|
| Branch rule for `main` | Pull request, the five kinds of CI jobs as required checks (`release-readiness` is enough: it needs all others), *Require review from Code Owners*, no force push, no deletion, no bypass. |
| Environment `production-signing` | Required reviewer, `main` only, no self-bypass. Secret `PATCHPLAN_PRODUCTION_RELEASE_KEY`. |
| Environment `production-publish` | Required reviewer, `main` only, no self-bypass. Variable **`PATCHPLAN_POLICY_REVISION`** = the full ID of the commit on `main` whose release chain you have reviewed. No signing key. |
| Variables | `PATCHPLAN_PRODUCTION_RELEASE_PUBKEY`, `PATCHPLAN_ACCEPTANCE_PUBKEY`, `PATCHPLAN_LAB_RELEASE_PUBKEY`, equal to `release/trust-roots.json`. |
| Packages | `<repository>` and `<repository>-candidate` exist in GHCR and give this repository write access; the candidate package is private. |
| Actions, General | *Allow GitHub Actions to create and approve pull requests*, for the ledger. Without it the entry is on the branch `ledger/vX.Y.Z` and you open the pull request yourself. |
| Code security | Secret scanning with push protection, Dependabot alerts. |

The secrets `PATCHPLAN_PRIVATE_EVIDENCE_REPO` and `PATCHPLAN_PRIVATE_EVIDENCE_TOKEN` are no longer used; delete them. The acceptance key is only for extended validation, stays offline and is never a GitHub secret.

### The approved policy

A release could weaken the checks that judge it. Therefore the release chain (`protected` in `release/risk-policy.json`: workflows, gate, contract, tests that produce evidence, trust roots) must be byte for byte the one of `PATCHPLAN_POLICY_REVISION`. That variable is outside every commit, only an administrator can change it, and the program that compares is taken from the approved commit.

- Most releases change nothing in the chain, and the variable stays as it is.
- When the chain changed, `plan` lists the files and the ID to set. Read those files in the pull request, then set the variable.
- No variable, an unknown commit, or a commit that is not part of `main` means BLOCKED.

What remains: the entry point is the workflow file of the release commit, because GitHub always runs that one. A commit that replaces the workflow could leave out the comparison. The branch rule, code owners and both reviewers stop that, not a program. With one maintainer, all of them are you: review changes of the chain on another day, or ask somebody else. An attacker with your administrator account can publish; keep hardware-backed two-factor sign-in on it.

## Versions

- Every release needs a new `version` in `package.json`, in a reviewed commit. Nothing raises it by itself.
- When the bytes of the agent packages change, raise `agentVersion` and `components` too. When they do not, keep them: the packages are then signed again with identical bytes and hosts have nothing to upgrade.
- If you forget, the candidate stops before anything is pushed: *package version … was published with other content; raise agentVersion*.

## When something stops

**Before `publish`:** nothing is public. Correct the cause on `main`, wait for CI, start again. Unused candidates in the private registry are harmless.

| Message | Do |
|---|---|
| There is no green CI for this commit | Run `ci` on `main`, then start the release again. |
| CI for this commit is still running | Wait, then start again. |
| run all jobs again, not only the failed ones | In that CI run: *Re-run all jobs*. |
| main has a newer commit | Start the release again. |
| CVE rule refused the scan | Take the corrected version (base image, package, module) in a commit. There is no exception. |
| older than seven days | Run `ci` again on `main`, then start the release again. |
| The release chain differs from the approved policy revision | Review the listed files, set the variable, *Re-run failed jobs*. |

**During `publish`:** the job may stop after the image was copied or while files are uploaded. Nothing is overwritten or removed. Correct the cause and use ***Re-run failed jobs*** in the same run. It finds out what is there, compares every byte with the approved ones and completes it: image tag only, draft without or with some files, or everything published but no receipt. A new commit on `main` does not matter now. Do not start a new run: it would build another image, and it is refused.

If the message says *has other content* or *already names other content*, something else wrote there. Keep everything, find out who, and raise the version. Never delete or move a tag.

If the run can no longer be repeated (GitHub keeps it for 30 days), raise the version and release again. The unfinished version stays unfinished: delete only its draft, by hand, and say so in the changelog.

**In `ledger`:** the release is complete. *Re-run failed jobs*, or open the pull request from `ledger/vX.Y.Z`. Until it is merged the next release stops with *published but not entered*.

**A published release is bad:** do not remove it. Raise the version, release the correction, and mark the old release in its notes. On a host, `rollback` goes one step back ([MAINTENANCE.md](MAINTENANCE.md)).
