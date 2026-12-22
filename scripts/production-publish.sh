#!/usr/bin/env bash
# This is the only production publication path. No signing key is needed here.
# Run on a trusted GitHub-hosted runner in the protected production-publish environment.
set -euo pipefail
umask 077
test -z "${PRODUCTION_KEY:-}"
python3 -I scripts/production-pipeline.py preflight
python3 -I scripts/production-pipeline.py private-candidate
work=${RUNNER_TEMP:?}/patchplan-release-publish
test -d "$work/evidence"
index=${CANDIDATE_INDEX:?}
ref=$(python3 -I scripts/production-pipeline.py resolve-index "$index")
python3 -I scripts/production-pipeline.py verify-candidate-attestation "$index"
docker pull --platform linux/amd64 "$ref"
cid=$(docker create "$ref")
trap 'docker rm "$cid" >/dev/null' EXIT
docker cp "$cid":/app/home-packages "$work/packages"
docker rm "$cid" >/dev/null
trap - EXIT
# The existing FULL gate is the authority. Any missing, changed, unsigned,
# mismatched, synthetic or failed acceptance evidence stops publication.
python3 -I scripts/production-pipeline.py approve "$work/evidence" "$work/packages" "$index"
python3 -I scripts/production-pipeline.py no-release-tag
python3 -I scripts/production-pipeline.py package-history "$work/packages"
version=$(python3 -c 'import json;print(json.load(open("package.json"))["version"])')
candidate="ghcr.io/${GITHUB_REPOSITORY,,}-candidate"
production="ghcr.io/${GITHUB_REPOSITORY,,}"
# Copy the approved index and every manifest without rebuilding or rewriting
# digests. No latest tag is created and no existing version may be overwritten.
skopeo copy --all --preserve-digests --authfile "$DOCKER_CONFIG/config.json" \
  "docker://$candidate@$index" "docker://$production:$version"
python3 -I scripts/production-pipeline.py check-published "$index"
manifest=${ref##*@}
printf 'Release commit: %s\nApproved image: %s@%s\nApproved index: %s@%s\n' \
  "$GITHUB_SHA" "$production" "$manifest" "$production" "$index" > "$work/APPROVED-IMAGE.txt"
printf 'Patchplan Home %s\n\nFull release gate passed for commit %s. Use the approved digest in APPROVED-IMAGE.txt.\n' \
  "$version" "$GITHUB_SHA" > "$work/release-notes.txt"
# Publish only verified public distribution files, not private native evidence.
# A draft allows a failed asset upload to remain unpublished. The image was
# already fully accepted before copying; partial publication is a blocker for retry.
gh release create "v$version" --repo "$GITHUB_REPOSITORY" --target "$GITHUB_SHA" \
  --title "Patchplan Home $version" --notes-file "$work/release-notes.txt" --draft \
  "$work/packages/"* "$work/APPROVED-IMAGE.txt"
gh release edit "v$version" --repo "$GITHUB_REPOSITORY" --draft=false
echo 'Enter this release in release/published-packages.json now. The next release is refused without it:'
python3 -I - "$version" "$work/packages/RELEASE-INDEX.json" <<'PY'
import hashlib,json,sys
raw=open(sys.argv[2],'rb').read()
print(json.dumps({'product':sys.argv[1],'packages':json.loads(raw)['version'],'releaseIndexSha256':hashlib.sha256(raw).hexdigest()}))
PY
echo "PUBLISHED: Patchplan Home $version ($production@$manifest)"
