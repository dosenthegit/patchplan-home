#!/usr/bin/env bash
# Push only to a pre-existing, verified PRIVATE GHCR candidate package.
set -euo pipefail
umask 077
test -z "${PRODUCTION_KEY:-}" # signing secret must never enter Docker
python3 -I scripts/production-pipeline.py preflight
python3 -I scripts/production-pipeline.py private-candidate
work=${RUNNER_TEMP:?}/patchplan-k37
evidence="$work/candidate-metadata"
mkdir -p "$evidence/build" "$evidence/scan"
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
candidate="ghcr.io/${GITHUB_REPOSITORY,,}-candidate"
tag="$candidate:commit-$GITHUB_SHA-run-$GITHUB_RUN_ID-attempt-$GITHUB_RUN_ATTEMPT"
python3 -I scripts/release-gate.py release-packages --pubkey "$PRODUCTION_PUBKEY" --scope signing
export BUILDX_METADATA_PROVENANCE=max BUILDX_GIT_INFO=true BUILDX_GIT_CHECK_DIRTY=true
docker buildx version
docker buildx build --platform linux/amd64 --provenance=mode=max \
  --build-arg PATCHPLAN_PACKAGES=prebuilt --build-arg PATCHPLAN_RELEASE_PUBKEY="$PRODUCTION_PUBKEY" \
  --metadata-file "$evidence/build/server-image.metadata.json" \
  --tag "$tag" --push .
# Verify the candidate still has private visibility before pulling and testing.
python3 -I scripts/production-pipeline.py private-candidate
ref=$(python3 -I scripts/production-pipeline.py candidate-manifest "$evidence")
docker pull --platform linux/amd64 "$ref"
python3 -I scripts/production-pipeline.py verify-candidate-config "$evidence"
bash scripts/image-runtime-smoke.sh "$ref" prebuilt
# Use the same digest-pinned Trivy distribution as the runtime image. A fresh
# cache gets current vulnerability DBs; Trivy findings are evaluated by the gate.
scanner=$(sed -n 's/^FROM \([^ ]*\) AS trivy$/\1/p' Dockerfile)
test -n "$scanner"
docker pull --platform linux/amd64 "$scanner"
cid=$(docker create "$scanner")
trap 'docker rm "$cid" >/dev/null' EXIT
docker cp "$cid":/usr/local/bin/trivy "$work/trivy"
docker rm "$cid" >/dev/null
trap - EXIT
"$work/trivy" --version > "$evidence/scan/version.txt"
"$work/trivy" image --cache-dir "$work/trivy-cache" --image-src remote --platform linux/amd64 \
  --scanners vuln --format json --exit-code 0 --output "$work/server-image.trivy.raw.json" "$ref"
python3 -I scripts/production-pipeline.py export-scan "$work/server-image.trivy.raw.json" "$evidence/scan/server-image.trivy.json"
python3 -I scripts/production-pipeline.py inspect-candidate "$evidence" "$started"
# Metadata contains only build information and a dependency scan. Never upload
# release-packages/, keys, Docker credentials or native test evidence here.
python3 - "$evidence/candidate.json" <<'PY' >> "$GITHUB_OUTPUT"
import json,sys
d=json.load(open(sys.argv[1]))
print('subject_name='+d['ref'])
print('subject_digest='+d['indexDigest'])
PY
