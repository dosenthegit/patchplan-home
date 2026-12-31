#!/usr/bin/env bash
# The only publication path. No signing key is needed here and nothing is built but the scanner.
#   production-publish.sh verify    read everything again and decide; writes nothing outside this machine
#   production-publish.sh copy      reserve the version, then copy the approved image to the public package
#   production-publish.sh release   the GitHub release, its files, the receipt
#   production-publish.sh documentation  verified release docs and ledger pull request
# publish runs these steps after the owner's approval; only copy gets the publishing token, and it runs no
# scanner and no container.
set -euo pipefail
umask 077
part=${1:?}
test -z "${PRODUCTION_KEY:-}"
token=${PUBLISH_TOKEN:-}
unset PUBLISH_TOKEN  # no program gets it from the environment
pipeline() { python3 -I scripts/production-pipeline.py "$@"; }
work=${RUNNER_TEMP:?}/patchplan-release-publish
candidate="ghcr.io/${GITHUB_REPOSITORY,,}-candidate"
production="ghcr.io/${GITHUB_REPOSITORY,,}"
notes="$work/APPROVED-IMAGE.txt"
approved() { python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); print(d["image"]["ref"], d["image"]["indexDigest"], d["release"]["serverVersion"])' "$work/evidence/release-evidence.json"; }

verify() {
  pipeline preflight
  # The release step needs the notes of this version. Without them nothing may become public.
  python3 -I scripts/docs-sync.py notes > "$work/changelog-notes.txt"
  pipeline private-candidate
  pipeline fetch-evidence "$work/evidence" "$GITHUB_RUN_ID" "${EVIDENCE_ATTEMPT:?}"
  read -r ref index _ < <(approved)
  if [[ "${PUBLISHER_PRESENT:-}" != true || -z "${PUBLISH_USER:-}" ]]; then
    echo '::error::BLOCKED: the environment production-publish has no PATCHPLAN_PUBLISH_TOKEN and PATCHPLAN_PUBLISH_USER (docs/PRODUCTION-RELEASE.md, One-time setup). Nothing was written.'
    exit 1
  fi
  docker pull --quiet --platform linux/amd64 "$ref"
  cid=$(docker create "$ref")
  trap 'docker rm "$cid" >/dev/null' EXIT
  # The directory in the image is read-only; docker cp could not fill its own copy without root.
  mkdir "$work/packages"
  docker cp "$cid":/app/home-packages - | tar -x -C "$work/packages" --strip-components=1
  docker rm "$cid" >/dev/null
  trap - EXIT
  bash scripts/scan-image.sh remote "$ref" "$work/scan"
  pipeline fetch-integration "$work/evidence" "$work/integration-image"
  bash scripts/integration-image.sh rescan "$work/integration-scan" "$work/integration-image"
  # The full decision, live. Any missing, changed, synthetic, failed or foreign evidence stops here.
  pipeline approve "$work/evidence" "$work/packages" "$work/scan" "$work/integration-scan" "${POLICY_REVISION:?}" "$GITHUB_RUN_ID"
  pipeline package-history "$work/packages"
  printf 'Release commit: %s\nApproved image: %s@%s\nApproved index: %s@%s\n' \
    "$GITHUB_SHA" "$production" "${ref##*@}" "$production" "$index" > "$notes"
  state=$(pipeline publication-state "$work/packages" "$notes" "$index")
  echo "Publication state: $state"
}

copy() {
  read -r _ index version < <(approved)
  state=$(pipeline publication-state "$work/packages" "$notes" "$index")
  if [[ "$state" == new ]]; then
    : "${token:?}"
    GH_TOKEN=$token pipeline publisher "${PUBLISH_USER:?}"
  fi
  # The identity of these packages is on GitHub before the first public byte is. It stays there.
  pipeline reserve "$work/packages"
  if [[ "$state" == new ]]; then
    # Copy the approved index and every manifest without rebuilding or rewriting digests. No latest tag
    # is created and no existing version is ever overwritten.
    auth=$(mktemp "$work/publisher.XXXXXX")
    trap 'rm -f -- "$auth"' EXIT
    printf '{"auths":{"ghcr.io":{"auth":"%s"}}}' "$(printf '%s:%s' "$PUBLISH_USER" "$token" | base64 -w0)" > "$auth"
    skopeo copy --all --preserve-digests --src-authfile "$DOCKER_CONFIG/config.json" --dest-authfile "$auth" \
      "docker://$candidate@$index" "docker://$production:$version"
    rm -f -- "$auth"
    trap - EXIT
  fi
  pipeline check-published "$index"
}

release() {
  read -r _ index version < <(approved)
  pipeline check-published "$index"
  state=$(pipeline publication-state "$work/packages" "$notes" "$index")
  if [[ "$state" == copied ]]; then
    printf 'Patchplan Home %s\n\nReleased from commit %s after the automatic release gate and two approvals. Deploy by the digest in APPROVED-IMAGE.txt.\n\nTested for every release: see docs/RELEASE-ACCEPTANCE.md. Systems that are supported by design but not tested for every release are listed there.\n' \
      "$version" "$GITHUB_SHA" > "$work/release-notes.txt"
    python3 -I scripts/docs-sync.py notes >> "$work/release-notes.txt"
    gh release create "v$version" --repo "$GITHUB_REPOSITORY" --target "$GITHUB_SHA" \
      --title "Patchplan Home $version" --notes-file "$work/release-notes.txt" --draft
  fi
  if [[ "$state" != published ]]; then
    # A draft is invisible. Add only files that are not there yet; publication-state compared the others.
    present=$(gh release view "v$version" --repo "$GITHUB_REPOSITORY" --json assets --jq '.assets[].name')
    for file in "$work/packages/"* "$notes"; do
      if ! grep -Fxq "${file##*/}" <<< "$present"; then
        gh release upload "v$version" --repo "$GITHUB_REPOSITORY" "$file"
      fi
    done
    pipeline check-draft "$work/packages" "$notes"
    gh release edit "v$version" --repo "$GITHUB_REPOSITORY" --draft=false
  fi
  pipeline receipt "$work/evidence" "$work/packages" "$notes" "$work/release-receipt.json" "$GITHUB_RUN_ID"
}

documentation() {
  rm -f "$work/open-ledger-pr"
  python3 -I scripts/publish-docs.py
  if [[ ! -f "$work/open-ledger-pr" ]]; then return 0; fi
  version=$(cat "$work/open-ledger-pr")
  branch=ledger/v$version
  existing=$(gh pr list --repo "$GITHUB_REPOSITORY" --base main --head "$branch" --state open --json number --jq '.[].number')
  if [[ -z "$existing" ]]; then
    gh pr create --repo "$GITHUB_REPOSITORY" --head "$branch" --base main --title "Ledger: Patchplan Home $version" \
      --body "The published release $version, run $GITHUB_RUN_ID. Merge it before the next release; until then the next release stops." ||
      { echo "::warning::The release is complete, but GitHub Actions may not open pull requests here. Open one from the branch $branch to main yourself."
        printf '[Open the ledger and documentation PR](https://github.com/%s/compare/main...%s?expand=1)\n' "$GITHUB_REPOSITORY" "$branch" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
      }
  fi
}

case "$part" in
  verify|copy|release|documentation) "$part" ;;
  *) echo 'Usage: production-publish.sh verify|copy|release|documentation' >&2; exit 2 ;;
esac
