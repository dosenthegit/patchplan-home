#!/usr/bin/env bash
# Scan one server image with the reviewed scanner of this source and a database loaded now:
#   scan-image.sh remote REGISTRY-REFERENCE@sha256:... OUTPUT     the exact digest in the registry
#   scan-image.sh local IMAGE OUTPUT                              an image that CI has built
# CI, the candidate and the publication use this one script and one rule: no finding of any severity.
# The scanner is built from the Dockerfile. In a release SCANNER_SOURCE is the checkout of the approved
# policy revision, so that no commit judges itself with a scanner of its own. vulnerability-database.py loads
# the database before the first scan, or nothing is scanned. No program of the scanned image runs on this machine.
set -euo pipefail
umask 077
mode=${1:?} image=${2:?} out=$(realpath -m "${3:?Output directory required}")
test "$(pwd -P)" = "$(git rev-parse --show-toplevel)"
case "$out/" in "$(pwd -P)/"*) echo 'Output directory is inside the source tree' >&2; exit 2 ;; esac
mkdir -p "$out"
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/patchplan-scan.XXXXXX")
trap 'rm -rf -- "${work:?}"' EXIT
mkdir "$work/empty"
case "$mode" in
  remote) [[ "$image" =~ @sha256:[a-f0-9]{64}$ ]]; source=(--image-src remote "$image") ;;
  local) docker save -o "$work/image.tar" "$image"; source=(--input "$work/image.tar") ;;
  *) echo 'Usage: scan-image.sh remote|local IMAGE OUTPUT' >&2; exit 2 ;;
esac
docker buildx build --platform linux/amd64 --target scanner-export --output "type=local,dest=$work/scanner" "${SCANNER_SOURCE:-.}"
test -f "$work/scanner/trivy" && test ! -L "$work/scanner/trivy"
# An empty working directory and environment: no local configuration or ignore file can take part.
trivy() {
  (cd "$work/empty" && env -i PATH=/usr/bin:/bin HOME="$work/empty" DOCKER_CONFIG="${DOCKER_CONFIG:-$work/empty}" "$work/scanner/trivy" "$@")
}
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
trivy --version > "$out/version.txt"
printf 'Patchplan build: Trivy v0.77.0, Go 1.27.5, x/net v0.64.0, OpenTelemetry v1.48.0, SHA256 %s\n' "$(sha256sum "$work/scanner/trivy" | cut -d' ' -f1)" >> "$out/version.txt"
python3 -I scripts/vulnerability-database.py load "$work/scanner/trivy" "$work" "$started"
trivy image --cache-dir "$work/cache" --skip-db-update --platform linux/amd64 --scanners vuln --list-all-pkgs --ignorefile /dev/null \
  --format json --exit-code 0 --output "$work/raw.json" "${source[@]}"
# Software bill of materials of the same image, from the same scanner and database.
trivy image --cache-dir "$work/cache" --platform linux/amd64 --skip-db-update --format cyclonedx --output "$out/server-image.cdx.json" "${source[@]}"
python3 -I scripts/vulnerability-database.py unchanged "$work"
python3 -I scripts/production-pipeline.py export-scan "$work/raw.json" "$out/server-image.trivy.json"
python3 -I scripts/production-pipeline.py scan-check "$out" "$started" "$work/cache/db/metadata.json"
