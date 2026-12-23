#!/usr/bin/env bash
# The only publication path. No signing key is needed here and nothing is built.
# Runs in the protected environment production-publish, after the owner's approval. The job accept runs
# it before that with REHEARSAL=true and without any right to write: it then ends before the first write.
set -euo pipefail
umask 077
test -z "${PRODUCTION_KEY:-}"
pipeline() { python3 -I scripts/production-pipeline.py "$@"; }
work=${RUNNER_TEMP:?}/patchplan-release-publish
revision=${POLICY_REVISION:?}
pipeline preflight
pipeline private-candidate
pipeline fetch-evidence "$work/evidence" "$GITHUB_RUN_ID" "${EVIDENCE_ATTEMPT:?}"
read -r ref index version < <(python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); print(d["image"]["ref"], d["image"]["indexDigest"], d["release"]["serverVersion"])' "$work/evidence/release-evidence.json")
docker pull --quiet --platform linux/amd64 "$ref"
cid=$(docker create "$ref")
trap 'docker rm "$cid" >/dev/null' EXIT
# The directory in the image is read-only; docker cp could not fill its own copy without root.
mkdir "$work/packages"
docker cp "$cid":/app/home-packages - | tar -x -C "$work/packages" --strip-components=1
docker rm "$cid" >/dev/null
trap - EXIT
bash scripts/scan-image.sh remote "$ref" "$work/scan"
# The full decision, live. Any missing, changed, synthetic, failed or foreign evidence stops here.
pipeline approve "$work/evidence" "$work/packages" "$work/scan" "$revision" "$GITHUB_RUN_ID"
pipeline package-history "$work/packages"
candidate="ghcr.io/${GITHUB_REPOSITORY,,}-candidate"
production="ghcr.io/${GITHUB_REPOSITORY,,}"
notes="$work/APPROVED-IMAGE.txt"
printf 'Release commit: %s\nApproved image: %s@%s\nApproved index: %s@%s\n' \
  "$GITHUB_SHA" "$production" "${ref##*@}" "$production" "$index" > "$notes"
state=$(pipeline publication-state "$work/packages" "$notes" "$index")
echo "Publication state: $state"
if [[ "${REHEARSAL:-}" == true ]]; then
  echo "REHEARSED, NOT PUBLISHED: evidence, attestations, registry bytes, a new scan and versions agree for $version."
  echo 'The approved policy revision is compared only in the protected environment.'
  exit 0
fi
# Copy the approved index and every manifest without rebuilding or rewriting
# digests. No latest tag is created and no existing version is ever overwritten.
if [[ "$state" == new ]]; then
  skopeo copy --all --preserve-digests --authfile "$DOCKER_CONFIG/config.json" \
    "docker://$candidate@$index" "docker://$production:$version"
fi
pipeline check-published "$index"
if [[ "$state" == new || "$state" == copied ]]; then
  printf 'Patchplan Home %s\n\nReleased from commit %s after the automatic release gate and two approvals. Deploy by the digest in APPROVED-IMAGE.txt.\n\nTested for every release: see docs/RELEASE-ACCEPTANCE.md. Systems that are supported by design but not tested for every release are listed there.\n' \
    "$version" "$GITHUB_SHA" > "$work/release-notes.txt"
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
