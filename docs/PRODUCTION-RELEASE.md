# Making a release

There is one CI (`ci`), one release workflow (`production release`) and one gate (`scripts/release-gate.py`). You start the release once and approve twice. Nothing has to be copied, downloaded, signed offline or tested by hand.

## The normal way

1. Merge the change to `main` and wait for a green `ci`.
2. *Actions → production release → Run workflow* on `main`. The version field may stay empty.
3. Approve `production-signing`. Look at the job `plan` first: it shows the commit, the changed components and whether the release chain itself changed.
4. Approve `production-publish` when `accept` is green.
5. Merge the pull request *Ledger: Patchplan Home X.Y.Z*.

Then publish `RELEASE-TRUST.txt` through a channel that the Home server does not control, and deploy by the digest in `APPROVED-IMAGE.txt`.

```mermaid
flowchart LR
  A[Run workflow on main] --> B[plan<br>finds the green CI of this commit]
  B --> C{{Approval<br>production-signing}}
  C --> D[candidate<br>approved policy, then sign,<br>build, private registry, scan]
  D --> E[accept<br>real agent, evidence, gate<br>READY]
  E --> F{{Approval<br>production-publish}}
  F --> G[publish<br>approved policy, gate again, new scans,<br>reserve the version, copy the digest,<br>GitHub release, ledger pull request<br>PUBLISHED]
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
| `plan` | read | Version equals `package.json` and is new; the commit is the head of `main`; both environments have a reviewer, allow only `main` and cannot be bypassed; no earlier release is unfinished; the **newest** CI of exactly this commit is green, every job and test of the contract, live attestation. |
| `candidate` | signing key in one step, private registry | Compares the control chain with the approved policy before anything of the commit runs. Signs without Docker, builds without the key, binds registry bytes, manifest, configuration and local pull, starts and scans the exact digest. |
| `accept` | read | Tests that digest and its signed packages with the real agent, writes the evidence and runs the gate. Then it rehearses the publication up to the first write, with the real registry, attestations and scans. |
| `publish` | releases, branch `ledger/*`; the publishing token in one step | Compares the control chain again, verifies everything again live, scans the server image and the integration image again, reserves the version, copies the digest. No signing key, no build. Never writes to `main`. |

What the evidence contains and why it can be trusted: [RELEASE-ACCEPTANCE.md](RELEASE-ACCEPTANCE.md).

## Set up GitHub once

| Where | Setting |
|---|---|
| Branch rule for `main` | Pull request, `release-readiness` as required check (it needs all other jobs), no force push, no deletion, no bypass. *Require review from Code Owners* only if a second person can review: nobody can approve a pull request of their own, and without bypass you would lock yourself out. |
| Tag rule for `v*` | No update, no deletion. *Immutable releases* (Settings, General) protects the files of a release too. Neither protects the package registry. |
| Environment `production-signing` | Required reviewer, `main` only, *Allow administrators to bypass* off. Secret `PATCHPLAN_PRODUCTION_RELEASE_KEY`. Variable `PATCHPLAN_POLICY_REVISION`. |
| Environment `production-publish` | Required reviewer, `main` only, *Allow administrators to bypass* off. Secret `PATCHPLAN_PUBLISH_TOKEN`, variables `PATCHPLAN_PUBLISH_USER` and `PATCHPLAN_POLICY_REVISION`. No signing key. |
| Variables of the repository | `PATCHPLAN_PRODUCTION_RELEASE_PUBKEY`, `PATCHPLAN_ACCEPTANCE_PUBKEY`, `PATCHPLAN_LAB_RELEASE_PUBKEY`, equal to `release/trust-roots.json`. |
| Actions, General | Workflow permissions: read. *Allow GitHub Actions to create and approve pull requests*, for the ledger. Without it the release still completes, and you open the pull request from `ledger/vX.Y.Z` yourself. |
| Code security | Secret scanning with push protection, Dependabot alerts. |

If you are the only reviewer, leave *Prevent self-review* off; otherwise nobody can approve. The workflow checks reviewers, branch and bypass at every start, and never changes a setting.

The secrets `PATCHPLAN_PRIVATE_EVIDENCE_REPO` and `PATCHPLAN_PRIVATE_EVIDENCE_TOKEN` are no longer used; delete them. The acceptance key is only for extended validation, stays offline and is never a GitHub secret.

### Who may write which package

`packages: write` in a workflow is not limited to one package. The limit is the access list of each package in GHCR, so set it there:

| Package | *Manage Actions access* for this repository | People |
|---|---|---|
| `<repository>-candidate`, private | **Write** | you: Admin |
| `<repository>`, public | **Read** | you: Admin; the publishing account: **Write** |
| `<repository>-acl-test`, only for the check below | **Read** | you: Admin; the publishing account: **Write** |

The publishing account is a GitHub account of its own (a *machine user*), with two-factor sign-in, no access to the repository, and Write on the public package only. GitHub Packages accepts neither a fine-grained token nor a GitHub App, only a *personal access token (classic)*. The token of this account can therefore do exactly what the account can: write one package. A token of your own account could write and delete everything you own, and the workflow refuses it.

1. Create the account and turn on its two-factor sign-in.
2. In *Package settings* of the public package: note the present settings, turn off *Inherit access from repository*, set this repository to **Read** under *Manage Actions access*, and invite the account with the role **Write** under *Manage access*. Accept the invitation as that account.
3. Do the same for the candidate package, with **Write** for the repository and without the account.
4. As the account: *Settings → Developer settings → Tokens (classic)*, scope `write:packages` only (clear `repo` if GitHub selects it), expiry 90 days. Save it as the secret `PATCHPLAN_PUBLISH_TOKEN` of the environment `production-publish`, not of the repository, and the name of the account as the variable `PATCHPLAN_PUBLISH_USER` there.
5. Run *registry access check* with *create*. It makes the empty package `<repository>-acl-test`. Give that package the settings of the table. This needs neither the token nor an approved policy.
6. Review the head of `main`, wait for its green `ci`, and set `PATCHPLAN_POLICY_REVISION` in **both** environments to that commit (below: *The approved policy*). That approves the release chain, not a publication.
7. Run *registry access check* without *create* and approve it. The job with the token first compares the control chain with the approved policy, as the release does, and stops before the token when the variable is missing or another chain is on `main`. Then each identity begins and cancels an upload: the workflow may write the candidate package and not the test package, the account the opposite. The public package is never tried.
8. Compare the settings of the public package with those of the test package by eye: that is the one thing no program can read. Make no release before steps 7 and 8 are done.

*Rotation:* before the token expires, make a new one as in step 4, replace the secret, delete the old one. A release refuses a token without an expiry date, with another scope or of another account before it writes anything. *Suspicion of misuse:* delete the token and set the role of the account to Read; no release is then possible, and existing images are unchanged.

*Going back:* if a release cannot write, nothing is public yet. Check the role in the public package and the account name, then *Re-run failed jobs*. To undo the change, turn *Inherit access from repository* on again and remove the account; hosts and servers that pull the image notice nothing in either direction. The workflow does not publish without the separate account.

### The approved policy

A commit could weaken the checks that judge it. Therefore the control chain must be byte for byte the one of `PATCHPLAN_POLICY_REVISION`, the full ID of a commit on `main` that you have reviewed. The variable is outside every commit, only an administrator can change it, and both the rules and the program that compares are taken from the approved commit. It is compared twice: in `candidate` before the signing key is used, and in `publish` before anything is written. The *registry access check* compares it too, before the publishing token is used. Both environments must name the same commit; a release that was signed under one and is published under another is refused.

The chain is (`protected` in `release/risk-policy.json`):

- everything in `.github/`, `release/` except the ledger, `scripts/`, `lab/` and `tools/`; all Go tests; the package builder, both package verifiers and every new file beside them; hidden files. Changed, removed, renamed, added, another mode or a link: all count,
- every file that no component of the policy knows,
- the stages of the `Dockerfile` that test, verify or build the scanner. The product stages and the digests of ordinary base images do not count, so such an update needs no new approval. The base images of the scanner do.

What this means in practice:

- Most releases change nothing in the chain, and the variable stays as it is. Server, agents, Guard, installers, dependencies, base images and documentation are ordinary changes.
- A new or changed **test** is a change of the chain. When a fix comes with its test, `plan` lists the files. Read them in the pull request, then set the variable in both environments to the commit on `main`. That is no third approval of a release: it is needed once for a change, not once for a release.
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
| There is no CI for this commit on main | Run `ci` on `main`, then start the release again. |
| CI run … of this commit is queued, in progress | Wait, then start again. Any unfinished CI run of the commit on `main` blocks, also after the second approval. |
| The newest CI run … ended with failure, cancelled | An older green run does not count. Correct the cause, or run `ci` again. |
| An earlier release is not recorded | Merge the pull request from the branch that the message names (below: *During `publish`*). |
| run all jobs again, not only the failed ones | In that CI run: *Re-run all jobs*. |
| main has a newer commit | Start the release again. |
| CVE rule refused the scan | Take the corrected version (base image, package, module) in a commit. There is no exception. |
| older than seven days; artifact integration-image … is expired | Run `ci` again on `main`, then start the release again. |
| The release chain differs from the approved policy revision; this environment has no variable PATCHPLAN_POLICY_REVISION | Review the listed files, set the variable in both environments, *Re-run failed jobs*. The same in *registry access check*. |
| signed under another release policy | Both environments must name the same revision. Correct them and start a new release. |

**During `publish`:** before the first public byte the job writes the ledger entry of this release (version, package version, hash of the release index, commit) to the branch `ledger/vX.Y.Z`. That is the reservation; its pull request later puts the same entry on `main`. The job may stop after that, after the image was copied or while files are uploaded. Nothing is overwritten or removed. Correct the cause and use ***Re-run failed jobs*** in the same run. It finds out what is there, compares every byte with the approved ones and completes it: reservation only, image tag only, draft without or with some files, or everything published but no receipt. A new commit on `main` does not matter now. Do not start a new run: it would build another image, and it is refused.

If the message says *has other content*, *already names other content* or *is reserved for other packages*, something else wrote there. Keep everything, find out who, and raise the version. Never delete or move a tag.

**If the run can no longer be repeated** (GitHub keeps it for 30 days, or its artifacts are gone): every later release stops with *An earlier release is not recorded* until you decide.

1. Open a pull request from `ledger/vX.Y.Z` to `main` and merge it. The identity of its packages is then taken for good: the same package version can only be published again with identical bytes.
2. Raise `version`, and `agentVersion` too if the packages have changed since, and release again.
3. The unfinished version stays unfinished: delete only its draft, by hand, and say so in the changelog.

Only if the package registry has no tag `X.Y.Z` and there is no release or draft may you delete the branch instead. The registry is asked as well: an image without a ledger entry stops the next release even if the branch is gone.

**After `publish`:** the release is complete. Until the ledger pull request is merged the next release stops. A pull request that GitHub Actions opens starts no CI. As `release-readiness` is a required check, close and reopen the pull request; that starts CI, and it can be merged when CI is green. The next release needs a green CI of the merged commit too.

**A published release is bad:** do not remove it. Raise the version, release the correction, and mark the old release in its notes. On a host, `rollback` goes one step back ([MAINTENANCE.md](MAINTENANCE.md)).
