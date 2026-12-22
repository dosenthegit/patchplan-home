#!/usr/bin/env bash
# Push only to a pre-existing, verified PRIVATE GHCR candidate package.
set -euo pipefail
umask 077
test -z "${PRODUCTION_KEY:-}" # signing secret must never enter Docker
python3 -I scripts/production-pipeline.py preflight
python3 -I scripts/production-pipeline.py private-candidate
work=${RUNNER_TEMP:?}/patchplan-release
evidence="$work/candidate-metadata"
mkdir -p "$evidence/build" "$evidence/scan"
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
# Export the isolated scanner stage, never execute a binary taken from the candidate on the runner.
docker buildx build --platform linux/amd64 --target scanner-export --output "type=local,dest=$work/scanner" .
test -f "$work/scanner/trivy" && test ! -L "$work/scanner/trivy"
mv "$work/scanner/trivy" "$work/trivy"
expected=$(sha256sum "$work/trivy" | cut -d' ' -f1)
actual=$(docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --entrypoint sha256sum "$ref" /usr/local/bin/trivy | cut -d' ' -f1)
test "$actual" = "$expected"
"$work/trivy" --version > "$evidence/scan/version.txt"
printf "Patchplan build: Trivy v0.77.0, Go 1.27.5, x/net v0.64.0, SHA256 %s\n" "$expected" >> "$evidence/scan/version.txt"
"$work/trivy" image --cache-dir "$work/trivy-cache" --image-src remote --platform linux/amd64 \
  --scanners vuln --list-all-pkgs --ignorefile /dev/null --format json --exit-code 0 --output "$work/server-image.trivy.raw.json" "$ref"
# Software bill of materials of the same digest, from the same reviewed scanner and database.
"$work/trivy" image --cache-dir "$work/trivy-cache" --image-src remote --platform linux/amd64 \
  --skip-db-update --format cyclonedx --output "$evidence/scan/server-image.cdx.json" "$ref"
python3 -I scripts/production-pipeline.py export-scan "$work/server-image.trivy.raw.json" "$evidence/scan/server-image.trivy.json"
python3 -I scripts/production-pipeline.py scan-diagnostics "$evidence"
# Recheck the index actually delivered by the exact pulled image.
actual_index=$(docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --entrypoint sha256sum "$ref" /app/home-packages/RELEASE-INDEX.json | cut -d' ' -f1)
test "$actual_index" = "$index_sha"
python3 -I scripts/production-pipeline.py inspect-candidate "$evidence" "$started" "$index_sha"
python3 -I scripts/candidate-observations.py emit "$evidence" "$work/ci" "$work/observations" "$started" "$GITHUB_RUN_ID" "$CI_RUN_ID"
# Metadata contains only build information and a dependency scan. Never upload
# signed release-input/, keys, Docker credentials or native test evidence here.
python3 - "$evidence/candidate.json" <<'PY' >> "$GITHUB_OUTPUT"
import json,sys
d=json.load(open(sys.argv[1]))
print('subject_name='+d['ref'])
print('subject_digest='+d['indexDigest'])
PY
