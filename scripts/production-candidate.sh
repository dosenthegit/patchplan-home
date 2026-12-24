#!/usr/bin/env bash
# Push only to a pre-existing, verified PRIVATE GHCR candidate package.
set -euo pipefail
umask 077
test -z "${PRODUCTION_KEY:-}" # signing secret must never enter Docker
python3 -I scripts/production-pipeline.py preflight
python3 -I scripts/production-pipeline.py private-candidate
work=${RUNNER_TEMP:?}/patchplan-release
evidence="$work/candidate-metadata"
mkdir -p "$evidence/build"
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
candidate="ghcr.io/${GITHUB_REPOSITORY,,}-candidate"
tag="$candidate:commit-$GITHUB_SHA-run-$GITHUB_RUN_ID-attempt-$GITHUB_RUN_ATTEMPT"
test ! -e release-packages
test -d "$work/release-input"
test ! -L "$work/release-input"
case "$(realpath "$work")/" in "$(pwd -P)/"*) exit 1 ;; esac
python3 -I scripts/release-gate.py "$work/release-input" --pubkey "$PRODUCTION_PUBKEY" --scope signing
# The same package version must never have been published with other content.
python3 -I scripts/production-pipeline.py package-history "$work/release-input"
index_sha=$(sha256sum "$work/release-input/RELEASE-INDEX.json" | cut -d' ' -f1)
python3 -I scripts/production-pipeline.py clean-build-source "$evidence" before

export BUILDX_METADATA_PROVENANCE=max BUILDX_GIT_INFO=true BUILDX_GIT_CHECK_DIRTY=true
docker buildx version
docker buildx build --platform linux/amd64 --provenance=mode=max \
  --build-context "release-input=$work/release-input" \
  --build-arg PATCHPLAN_PACKAGES=prebuilt --build-arg PATCHPLAN_RELEASE_PUBKEY="$PRODUCTION_PUBKEY" \
  --build-arg PATCHPLAN_RELEASE_INDEX_SHA256="$index_sha" \
  --metadata-file "$evidence/build/server-image.metadata.json" \
  --tag "$tag" --push .
python3 -I scripts/production-pipeline.py clean-build-source "$evidence" after
# Verify the candidate still has private visibility before pulling and testing.
python3 -I scripts/production-pipeline.py private-candidate
ref=$(python3 -I scripts/production-pipeline.py candidate-manifest "$evidence")
docker pull --platform linux/amd64 "$ref"
python3 -I scripts/production-pipeline.py verify-candidate-config "$evidence"
bash scripts/image-runtime-smoke.sh "$ref" prebuilt
bash scripts/scan-image.sh remote "$ref" "$evidence/scan"
# The scanner inside the image is the reviewed one that has just been used.
actual=$(docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --entrypoint sha256sum "$ref" /usr/local/bin/trivy | cut -d' ' -f1)
grep -q "SHA256 $actual\$" "$evidence/scan/version.txt"
# Recheck the index actually delivered by the exact pulled image.
actual_index=$(docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --entrypoint sha256sum "$ref" /app/home-packages/RELEASE-INDEX.json | cut -d' ' -f1)
test "$actual_index" = "$index_sha"
python3 -I scripts/production-pipeline.py inspect-candidate "$evidence" "$started" "$index_sha" "${POLICY_REVISION:?}"
# candidate.json names every exported file with its hash. The workflow attests it and the image.
# Never export signed packages, keys, Docker credentials or the raw image configuration.
python3 -I - "$evidence/candidate.json" <<'PY' >> "$GITHUB_OUTPUT"
import json,sys
d=json.load(open(sys.argv[1]))
print('subject_name='+d['ref'])
print('subject_digest='+d['indexDigest'])
PY
