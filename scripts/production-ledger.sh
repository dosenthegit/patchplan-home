#!/usr/bin/env bash
# Propose the published release for release/published-packages.json: one branch, one pull request with
# CI. Never pushes to main, never forces, and can be run again at any time. If this repository does not
# allow GitHub Actions to open pull requests, the entry stays on the branch and the log says what to do.
set -euo pipefail
work=${RUNNER_TEMP:?}/patchplan-ledger
mkdir "$work"
python3 -I scripts/production-pipeline.py fetch-receipt "$work/receipt" "$GITHUB_RUN_ID" "${RECEIPT_ATTEMPT:?}"
receipt=$work/receipt/release-receipt.json
version=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["ledgerEntry"]["product"])' "$receipt")
branch=ledger/v$version
login=$(printf 'x-access-token:%s' "${GH_TOKEN:?}" | base64 -w0)
echo "::add-mask::$login"
# The token stays in the environment of this step and out of the checkout and the process list.
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.https://github.com/.extraheader GIT_CONFIG_VALUE_0="AUTHORIZATION: basic $login"
git fetch --quiet origin main
git switch --quiet --detach FETCH_HEAD
if [[ $(python3 -I scripts/production-pipeline.py ledger-entry "$receipt") == present ]]; then
  echo "The ledger on main already has $version."
  exit 0
fi
if git fetch --quiet origin "refs/heads/$branch" 2>/dev/null; then
  git diff --quiet FETCH_HEAD -- release/published-packages.json || { echo "::error::The branch $branch exists with another entry. Delete it and run this job again."; exit 1; }
  echo "The branch $branch already has the entry."
else
  git switch --quiet -c "$branch"
  git add release/published-packages.json
  git -c user.name='github-actions[bot]' -c user.email='41898282+github-actions[bot]@users.noreply.github.com' commit --quiet -m "Ledger: Patchplan Home $version is published"
  git push --quiet origin "$branch"
fi
if [[ -z $(gh pr list --repo "$GITHUB_REPOSITORY" --head "$branch" --state open --json number --jq '.[].number') ]]; then
  gh pr create --repo "$GITHUB_REPOSITORY" --head "$branch" --base main --title "Ledger: Patchplan Home $version" \
    --body "Appends the published release $version from the attested receipt of run $GITHUB_RUN_ID. Merge it before the next release; until then the next release stops." || {
    echo "::error::The entry is on the branch $branch, but GitHub Actions may not open pull requests here. Open the pull request yourself, or allow it in Settings, Actions, General. The release itself is complete."
    exit 1
  }
fi
# A push with the workflow's own token starts no workflow, so CI is started here.
gh workflow run ci.yml --repo "$GITHUB_REPOSITORY" --ref "$branch"
