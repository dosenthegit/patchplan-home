# Making a release

There is a quick check for every change (`rapid`), a complete CI for the commit that is to be released (`ci`), one release workflow (`production release`) and one gate (`scripts/release-gate.py`). You start `ci` once, the release once, and approve twice. No manual build, artifact transfer, offline signing or extended VM run is required for the normal release. The maintainer still reviews the two approvals, merges the ledger and publishes the independent trust information.

## The normal way

1. Pull request, green `rapid-readiness`, merge. `rapid` runs once more on `main`. Changes that are not released yet need nothing else.
2. When `main` is what you want to release: *Actions → ci → Run workflow* on `main`, once. Wait until `release-readiness` is green. Merge nothing until the release is done: another commit needs its own `ci`.
3. *Actions → production release → Run workflow* on `main`, for the same commit. The version field may stay empty.
4. Approve `production-signing`. Look at the job `plan` first: it shows the commit, the changed components and whether the release chain itself changed.
5. Approve `production-publish` when `accept` is green and says READY. The job verifies everything again, with new scans, and stops before the first write if anything is wrong.
6. Check the attested PUBLISHED receipt against the release, then review the ledger and generated documentation together in the pull request from `ledger/vX.Y.Z`. If Actions cannot open it, use the link in the job summary. Wait for `rapid-readiness` and merge. Never merge the reservation alone while publishing.


| Workflow | Starts | Is |
|---|---|---|
| `rapid` | every pull request to `main` and every commit on it, also of documentation and the ledger | the required check: linters, Node, Go and Python tests, ledger. Some minutes. Never evidence for a release |
| `ci` | by hand | every test of `release/ci-contract.json` on Linux, Windows and ARM64, both images, both scans. Its attested result for exactly the release commit is what `plan` and `publish` demand |
| `production release` | by hand | this page |
| `security scan` | every Monday and by hand | the published image, the integration image of `main` and the server dependencies against today's vulnerabilities. A finding, an incomplete scan or an old database is red. No evidence for a release |

If the pull request cannot be made in the browser: `gh pr create --base main --head ledger/vX.Y.Z --title 'Ledger: Patchplan Home X.Y.Z' --body 'Published release X.Y.Z'`. Always use that branch; never type the entry again.

Then publish `RELEASE-TRUST.txt` through a channel that the Home server does not control, and deploy by the digest in `APPROVED-IMAGE.txt`.

```mermaid
flowchart LR
  R[Pull request and main<br>rapid] --> C0[Run ci on main<br>every test, attested]
  C0 --> A[Run production release<br>on the same commit] --> B[plan<br>finds the green CI of this commit]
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

### Automatic documentation

In a trusted checkout, run `npm run docs:install` once per clone. Git runs the hook at commit time, including ordinary version bumps. The hook reads staged source and stages only generated Markdown changes. Stage any editorial changes first. Existing hooks and custom hook paths are preserved. In that case add `python3 -I scripts/docs-sync.py hook` to your own pre-commit chain. Keep the executable hook only in a checkout whose scripts you trust.

Both CI workflows check the result without write access. For a web edit or a clone without the hook, stage the source, run `npm run docs:sync`, review and stage the resulting Markdown, then run `npm run docs:check`. The command `npm run ledger:verify` checks the staged ledger format and package identities. The mandatory rapid check also checks the commit history and append-only order.

The changelog keeps reviewed prose below the generated summary. New versions receive a heading automatically. A change of the source alone needs no new documentation, so a pull request from Dependabot can pass as it is. Notes for a version that has no number yet go under `## Unreleased` at the top of `CHANGELOG.md`; they become the section of the next version when it gets its number. The list of changed components is written when a version is published: in the GitHub release and, with the ledger, in the documentation. The job `plan` shows it before every release. Component names come from the release risk policy and the difference between indexed files and the last publication. Documentation and ledger changes do not count as product changes. The generator updates versions and schema numbers, not claims about supported upgrade paths, migration safety, test results or the meaning of a feature. Review those claims when behavior changes.

The initial publication record copies the 3.4.2 release identity, date and digest from the existing ledger and README. Component comparison starts from the 3.4.2 main snapshot. The record is informational. Only the production workflow produces the next record, after the receipt is attested and retained. It compares a new live receipt with the attested bytes, then appends a documentation-only commit to the exact reservation. A repeat accepts identical output. If another change is on the branch, inspect it and retry the failed job after resolving the discrepancy. Never force-push. A documentation error at this stage can occur after public release. Keep the receipt and use the same workflow run.

The publication PR contains both the original reservation and the generated documentation. Merge it before starting work on the next version to avoid conflicts in generated sections. If main advanced, preserve both changes and check the resulting documentation before merging.

`PATCHPLAN_POLICY_REVISION` is needed once for a release, after its last pull request, and only if the protected chain has changed: not once for each changed test.

## What is decided where

| Job | Rights | Does |
|---|---|---|
| `plan` | read | Version equals `package.json` and is new; the commit is the head of `main`; both environments have a reviewer, allow only `main` and cannot be bypassed; no earlier release is unfinished; the **newest** CI of exactly this commit is green, every job and test of the contract, live attestation. |
| `candidate` | signing key in one step, private registry | Compares the control chain with the approved policy before anything of the commit runs. Signs without Docker, builds without the key, binds registry bytes, manifest, configuration and local pull, starts and scans the exact digest. |
| `accept` | read | Tests that digest and its signed packages with the real agent, writes the evidence and runs the gate. It cannot publish. |
| `publish` | releases, branch `ledger/*`; the publishing token in one step | Compares the control chain again, verifies everything again live, scans the server image and the integration image again, reserves the version, copies the digest. No signing key, no build. Never writes to `main`. |

What the evidence contains and why it can be trusted: [RELEASE-ACCEPTANCE.md](RELEASE-ACCEPTANCE.md).

## Set up GitHub once

| Where | Setting |
|---|---|
| Branch rule for `main` | Pull request, `rapid-readiness` (source: GitHub Actions) as required check, no force push, no deletion, no bypass. *Require review from Code Owners* only if a second person can review: nobody can approve a pull request of their own, and without bypass you would lock yourself out. |
| Tag rule for `v*` | No update, no deletion. *Immutable releases* (Settings, General) protects the files of a release too. Neither protects the package registry. |
| Environment `production-signing` | Required reviewer, `main` only, *Allow administrators to bypass* off. Secret `PATCHPLAN_PRODUCTION_RELEASE_KEY`. Variable `PATCHPLAN_POLICY_REVISION`. |
| Environment `production-publish` | Required reviewer, `main` only, *Allow administrators to bypass* off. Secret `PATCHPLAN_PUBLISH_TOKEN`, variables `PATCHPLAN_PUBLISH_USER` and `PATCHPLAN_POLICY_REVISION`. No signing key. |
| Variables of the repository | `PATCHPLAN_PRODUCTION_RELEASE_PUBKEY`, `PATCHPLAN_ACCEPTANCE_PUBKEY`, `PATCHPLAN_LAB_RELEASE_PUBKEY`, equal to `release/trust-roots.json`. |
| Actions, General | Keep default workflow permissions read-only. For automatic PR opening, the repository must permit GitHub Actions to create pull requests. The combined create/approve setting also enables approval capabilities for workflows with sufficient rights. Review that tradeoff first. With it off the job still prepares the complete branch and provides a link. This workflow never approves or merges. |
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

The publishing account is a GitHub account of its own (a *machine user*), with two-factor sign-in, no repository collaborator rights, and Write on the public package and the disposable ACL test package only. It has no write access to the candidate package. GitHub Packages accepts neither a fine-grained token nor a GitHub App, only a *personal access token (classic)*. The token uses that account’s package permissions, so grant no additional package rights. Never substitute an owner or repository-scoped token; the workflow validates the publishing identity, scope and expiry.

1. Create the account and turn on its two-factor sign-in.
2. In *Package settings* of the public package: note the present settings, turn off *Inherit access from repository*, set this repository to **Read** under *Manage Actions access*, and invite the account with the role **Write** under *Manage access*. Accept the invitation as that account.
3. Do the same for the candidate package, with **Write** for the repository and without the account.
4. As the account: *Settings → Developer settings → Tokens (classic)*, scope `write:packages` only (clear `repo` if GitHub selects it), expiry 90 days. Save it as the secret `PATCHPLAN_PUBLISH_TOKEN` of the environment `production-publish`, not of the repository, and the name of the account as the variable `PATCHPLAN_PUBLISH_USER` there.
5. Run *registry access check* with *create*. It makes the empty package `<repository>-acl-test`. Give that package the settings of the table. This needs neither the token nor an approved policy.
6. Review the head of `main`, run `ci` on it, wait until it is green, and set `PATCHPLAN_POLICY_REVISION` in **both** environments to that commit (below: *The approved policy*). That approves the release chain, not a publication.
7. Run *registry access check* without *create* and approve it. The job with the token first compares the control chain with the approved policy, as the release does, and stops before the token when the variable is missing or another chain is on `main`. Then each identity begins and cancels an upload: the workflow may write the candidate package and not the test package, the account the opposite. The public package is never tried.
8. Compare the settings of the public package with those of the test package by eye: that is the one thing no program can read. Make no release before steps 7 and 8 are done.

*Rotation:* before the token expires, make a new one as in step 4, replace the secret, delete the old one. A release refuses a token without an expiry date, with another scope or of another account before it writes anything. *Suspicion of misuse:* delete the token and set the role of the account to Read; no release is then possible, and existing images are unchanged.

*If publication fails:* keep the public package isolated from the repository workflow. Verify the public package ACL, account name and token and follow the interrupted-publication procedure below. Never enable inherited write access or give the workflow write permission on the public package as a workaround. Existing published versions are not replaced.

### The approved policy

A commit could weaken the checks that judge it. Therefore the control chain must be byte for byte the one of `PATCHPLAN_POLICY_REVISION`, the full ID of a commit on `main` that you have reviewed. The variable is outside every commit, only an administrator can change it, and both the rules and the program that compares are taken from the approved commit. It is compared twice: in `candidate` before the signing key is used, and in `publish` before anything is written. The *registry access check* compares it too, before the publishing token is used. Both environments must name the same commit; a release that was signed under one and is published under another is refused.

The chain is (`protected` in `release/risk-policy.json`):

- everything in `.github/`, `release/` except the ledger, `scripts/`, `lab/` and `tools/`; all Go tests; the package builder, both package verifiers and every new file beside them; hidden files. Changed, removed, renamed, added, another mode or a link: all count,
- every file that no component of the policy knows,
- the stages of the `Dockerfile` that test, verify or build the scanner. The product stages and the digests of ordinary base images do not count, so such an update needs no new approval. The base images of the scanner do.

What this means in practice:

- Most releases change nothing in the chain, and the variable stays as it is. Ordinary product changes and Markdown documentation outside protected paths do not require a new policy revision. Check the risk plan: a new test, protected file (including historical data under `release/`) or security-sensitive build stage can change the chain. After a ledger merge, update both environment variables together only if the protected chain has changed and the new revision has been reviewed and passed CI.
- A new or changed **test** is a change of the chain. When a fix comes with its test, `plan` lists the files. Read them in the pull request, then set the variable in both environments to the commit on `main`. That is no third approval of a release: it is needed once for a change, not once for a release.
- No variable, an unknown commit, or a commit that is not part of `main` means BLOCKED.

What remains: the entry point is the workflow file of the release commit, because GitHub always runs that one. A commit that replaces the workflow could leave out the comparison. The branch rule, code owners and both reviewers stop that, not a program. With one maintainer, all of them are you: review changes of the chain on another day, or ask somebody else. An attacker with your administrator account can publish; keep hardware-backed two-factor sign-in on it.

## Versions

- Every release needs a new `version` in `package.json`, in a reviewed commit. Nothing raises it by itself.
- When any byte of an agent package changes, raise `agentVersion` (also when a toolchain or packaging input changes its bytes). Raise only the affected program version(s) in `components` when their program changes, and change the API version only for an incompatible protocol change. A server-only release with identical packages raises only `version`. The packages are then built and signed again from the unchanged sources and must be, byte for byte, those of the earlier release: signatures with Ed25519 are deterministic, and the gate refuses other bytes under the same package version. A new Go toolchain changes them. The package identity is checked by the gate; see [COMPATIBILITY.md](COMPATIBILITY.md).
- If you forget, the candidate stops before anything is pushed: *package version … was published with other content; raise agentVersion*.

## When something stops

**Before `publish`:** nothing is public. Correct the cause on `main`, run `ci` there, start again. Unused candidates in the private registry are harmless.

| Message | Do |
|---|---|
| There is no CI for this commit on main | Run `ci` on `main`, then start the release again. Only a run that was started by hand on `main` counts, for exactly this commit; `rapid` never does. |
| CI run … of this commit is queued, in progress | Wait, then start again. Any unfinished CI run of the commit on `main` blocks, also after the second approval. |
| The newest CI run … ended with failure, cancelled | An older green run does not count. Correct the cause, or run `ci` again. |
| An earlier release is not recorded | Merge the pull request from the branch that the message names (below: *During `publish`*). |
| run all jobs again, not only the failed ones | In that CI run: *Re-run all jobs*. |
| main has a newer commit | Start the release again. |
| CVE rule refused the scan | Take the corrected version (base image, package, module) in a commit. There is no exception. |
| vulnerability database is not current | Neither source has a current copy. Nothing was scanned. Wait until Trivy has published one, then *Re-run all jobs* of that CI run, or start the release or the security scan again. See [The vulnerability database](#the-vulnerability-database). |
| older than seven days; artifact integration-image … is expired | Run `ci` again on `main`, then start the release again. |
| The release chain differs from the approved policy revision; this environment has no variable PATCHPLAN_POLICY_REVISION | Review the listed files, set the variable in both environments, *Re-run failed jobs*. The same in *registry access check*. |
| signed under another release policy | Both environments must name the same revision. Correct them and start a new release. |

### The vulnerability database

`ci`, `security scan` and both stages of a release scan images with the Trivy of this source. `scripts/vulnerability-database.py` loads its database once for each group of scans, before the first one: for the server image, for both integration images together, and for the kept integration image. All reports and bills of materials of a group come from that copy.

A copy is accepted if it was built at most 96 hours ago, all its times fit together and it was loaded by this very attempt. Its own next update, a day after it was built, is shown in the log and is no limit: a copy can be used although Trivy should have published a newer one. What became known since it was built is then missing from the scan. Until 2 January 2027 the limits were 48 hours and the next update. The first download names two sources, `mirror.gcr.io/aquasec/trivy-db:2` and `ghcr.io/aquasecurity/trivy-db:2`. Trivy goes on to the second one by itself when the first answers with 429 or 5xx. If the copy is in order but too old, `ghcr.io` is asked once more, alone, because a mirror can lag behind. There is no third download and no waiting. Every other fault ends the step at once. Each download may take 120 seconds.

The log has a line for each attempt, with the times of the copy and the reason:

| Reason | Means |
|---|---|
| not current: older than 96 hours | The copy is genuine and too old. After the second attempt: both sources are behind. Only a new run later helps. |
| the download failed, did not end within 120 seconds | No copy. Look at the state of the registries and run again. |
| incomplete, no readable times or format, inconsistent next update, not from this run | The copy cannot be trusted. Do not run again before you know why. |
| has changed during the scans | Something wrote to the copy while it was in use. Nothing of this group counts. |

**During `publish`:** before the first public byte the job writes the ledger entry of this release (version, package version, hash of the release index, commit) to the branch `ledger/vX.Y.Z`. That is the reservation; its pull request later puts the same entry on `main`. The job may stop after that, after the image was copied or while files are uploaded. Nothing is overwritten or removed. Correct the cause and use ***Re-run failed jobs*** in the same run. It finds out what is there, compares every byte with the approved ones and completes it: reservation only, image tag only, draft without or with some files, or everything published but no receipt. A new commit on `main` does not matter now. Do not start a new run: it would build another image, and it is refused.

If the message says *has other content*, *already names other content* or *is reserved for other packages*, something else wrote there. Keep everything, find out who, and raise the version. Never delete or move a tag.

**If the run can no longer be repeated** (GitHub keeps it for 30 days, or its artifacts are gone): every later release stops with *An earlier release is not recorded* until you decide.

1. Open a pull request from `ledger/vX.Y.Z` to `main` and merge it. The identity of its packages is then taken for good: the same package version can only be published again with identical bytes.
2. Raise `version`, and `agentVersion` too if the packages have changed since, and release again.
3. The unfinished version stays unfinished: delete only its draft, by hand, and say so in the changelog.

Only if the package registry has no tag `X.Y.Z` and there is no release or draft may you delete the branch instead. The registry is asked as well: an image without a ledger entry stops the next release even if the branch is gone.

**After `publish`:** the release is complete. Until the ledger pull request is merged the next release stops. Use the existing PR or the fallback link if the repository disallows automatic opening. If the workflow opened it with `GITHUB_TOKEN`, GitHub may create approval-required PR workflow runs: use *Approve workflows to run* if shown, as described in [GitHub workflow triggering](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow). If `rapid` did not start and no approval is pending, close and reopen the PR yourself. Never bypass `rapid-readiness`; merge when green. The next release needs a `ci` of its own commit. If a correction to a test is necessary, review it through a separate PR before retrying the ledger PR; a protected test change needs the approved policy revision updated in both environments after review and green CI. Do not modify the signed release or its ledger identity.

**A published release is bad:** do not remove it. Raise the version, release the correction, and mark the old release in its notes. On a host, `rollback` goes one step back ([MAINTENANCE.md](MAINTENANCE.md)).
