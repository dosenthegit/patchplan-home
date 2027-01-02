#!/usr/bin/env bash
# The separate integration image: build, run, scan and compare. CI runs the parts in this order.
#   integration-image.sh build|runtime|scan|compare OUTPUT-DIRECTORY
#   integration-image.sh rescan OUTPUT-DIRECTORY IMAGE-DIRECTORY   a release scans the same bytes again
# With INTEGRATION_IMAGE set, scan keeps the clean image and its lists in that directory for rescan.
# The image is compared with the unchanged one of commit 819c72a. Nothing is pushed, no key or
# credential is used, and the raw image configuration never enters OUTPUT-DIRECTORY.
# After the build every step names the images by their ID, never by a tag that could move.
set -euo pipefail
umask 022
baseline=819c72a39187480c3591392c6bd750b6cf901819
part=${1:-}
out=$(realpath -m "${2:?Output directory required}")
from=${3:-}
lists=(identity.json packages.json files.json apk.txt apk-hashes.txt)
test "$(pwd -P)" = "$(git rev-parse --show-toplevel)"
case "$out/" in "$(pwd -P)/"*) echo 'Output directory is inside the source tree' >&2; exit 2 ;; esac
sandbox=(--rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true)
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/patchplan-integration.XXXXXX")
trap 'rm -rf -- "${work:?}"' EXIT
tag() { echo "patchplan-home-integrations:ci-$1"; }
image() { python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["localId"])' "$out/$1/identity.json"; }

# Follow every digest from the build to the files in the image. $2: where the results go.
identify() {
  docker image inspect "$3" > "$work/inspect.json"
  docker save -o "$work/image.tar" "$3"
  python3 -I scripts/check-integration-scan.py image "$work/image.tar" "$work/inspect.json" "$out/$1/build-metadata.json" "$2"
}

build() {
  local name context cache
  test ! -e "$out"
  mkdir -p "$out"
  if ! git cat-file -e "$baseline^{commit}" 2>/dev/null; then
    git fetch -q --no-tags --depth=1 origin "$baseline"
  fi
  git -c tar.umask=022 archive "$baseline" integrations | tar -x -C "$work"
  export BUILDX_METADATA_PROVENANCE=max BUILDX_GIT_INFO=false
  for name in baseline corrected rebuilt; do
    context=integrations cache=()
    if [[ $name == baseline ]]; then context="$work/integrations"; fi
    if [[ $name == rebuilt ]]; then cache=(--no-cache); fi
    mkdir "$out/$name"
    docker buildx build --platform linux/amd64 --load "${cache[@]}" --progress plain \
      --metadata-file "$out/$name/build-metadata.json" -f "$context/Dockerfile" -t "$(tag "$name")" "$context" 2>&1 |
      tee "$out/$name/build.log"
    sha256sum < "$context/Dockerfile" | cut -d' ' -f1 > "$out/$name/dockerfile.sha256"
    identify "$name" "$out/$name" "$(tag "$name")"
    inventory "$name"
  done
}

# What apk and Node.js in the running image say, independently of the scanner and of the layers.
inventory() {
  local image dir="$out/$1"
  image=$(image "$1")
  docker run --pull never "${sandbox[@]}" "$image" apk info -v | LC_ALL=C sort > "$dir/apk.txt"
  docker run --pull never "${sandbox[@]}" "$image" sh -c \
    'for f in /lib/apk/db/installed /usr/lib/apk/db/installed; do if [ -f $f ]; then cat $f; exit; fi; done; exit 1' |
    awk '/^C:/{c=substr($0,3)} /^P:/{p=substr($0,3)} /^V:/{print p, substr($0,3), c}' | LC_ALL=C sort > "$dir/apk-hashes.txt"
  docker run --pull never "${sandbox[@]}" "$image" node -p 'JSON.stringify(process.versions)' > "$dir/versions.json"
  docker run --pull never "${sandbox[@]}" "$image" sh -c \
    'for t in npm npx yarn corepack; do command -v $t || echo "$t: absent"; done; ls -A /usr/local/lib/node_modules' > "$dir/tools.txt"
}

runtime() {
  local server
  # The real server for the end-to-end test: the image that CI has built and started before.
  server=$(docker image inspect --format '{{.Id}}' "${PATCHPLAN_SERVER_IMAGE:-patchplan-home:ci}")
  python3 -I scripts/integration/runtime.test.py "$(image baseline)" "$server" "$out/baseline/runtime.json" 2>&1 | tee "$out/baseline/runtime.log"
  python3 -I scripts/integration/runtime.test.py "$(image corrected)" "$server" "$out/corrected/runtime.json" "$(image baseline)" 2>&1 | tee "$out/corrected/runtime.log"
}

# An empty working directory and environment: no local configuration or ignore file can take part.
trivy() {
  (cd "$work/empty" && env -i PATH=/usr/bin:/bin HOME="$work/empty" "$work/scanner/trivy" "$@")
}

# The reviewed scanner of the server image, exported and run outside every image; see scan-image.sh.
scanner() {
  docker buildx build --platform linux/amd64 --target scanner-export --output "type=local,dest=$work/scanner" "${SCANNER_SOURCE:-.}"
  test -f "$work/scanner/trivy" && test ! -L "$work/scanner/trivy"
  mkdir "$work/empty"
  trivy --version | tee "$out/scanner-version.txt"
  started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  # One current database for all scans of this call, or none of them starts.
  python3 -I scripts/vulnerability-database.py load "$work/scanner/trivy" "$work" "$started"
}

# Which scanner and database were used.
record_scanner() {
  python3 -I - "$work" "$out" "$started" <<'PY'
import hashlib, json, sys
from pathlib import Path
work, out, started = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
version = [l.split()[1] for l in (out / 'scanner-version.txt').read_text().splitlines() if l.startswith('Version:')]
(out / 'scanner.json').write_text(json.dumps({'version': version[0], 'startedAt': started,
    'sha256': hashlib.sha256((work / 'scanner/trivy').read_bytes()).hexdigest(),
    'database': json.loads((work / 'cache/db/metadata.json').read_text())}, indent=1) + '\n')
PY
}

scan() {
  local name file started failed=0
  scanner
  for name in baseline corrected; do
    mkdir "$work/$name"
    identify "$name" "$work/$name" "$(image "$name")"
    for file in identity.json packages.json files.json; do cmp "$work/$name/$file" "$out/$name/$file"; done
    sha256sum < "$work/image.tar" | cut -d' ' -f1 > "$out/$name/archive.sha256"
    trivy image --input "$work/image.tar" --platform linux/amd64 --cache-dir "$work/cache" --skip-db-update \
      --scanners vuln --list-all-pkgs --ignorefile /dev/null --format json --exit-code 0 --output "$work/$name.trivy.json"
    trivy image --input "$work/image.tar" --platform linux/amd64 --cache-dir "$work/cache" --skip-db-update \
      --format cyclonedx --output "$out/$name/sbom.cdx.json"
    # Both runs read the archive whose digests were checked, and the image is still the same.
    test "$(sha256sum < "$work/image.tar" | cut -d' ' -f1)" = "$(cat "$out/$name/archive.sha256")"
    docker image inspect "$(image "$name")" | cmp - "$work/inspect.json"
  done
  python3 -I scripts/vulnerability-database.py unchanged "$work"
  record_scanner
  # Both results are recorded before the step fails.
  python3 -I scripts/check-integration-scan.py verify "$work/baseline.trivy.json" "$out/baseline" "$out/scanner.json" --record-findings || failed=1
  python3 -I scripts/check-integration-scan.py verify "$work/corrected.trivy.json" "$out/corrected" "$out/scanner.json" || failed=1
  if [[ $failed == 0 && -n "${INTEGRATION_IMAGE:-}" ]]; then
    mkdir "$INTEGRATION_IMAGE"
    test "$(sha256sum < "$work/image.tar" | cut -d' ' -f1)" = "$(cat "$out/corrected/archive.sha256")"  # the last one of the loop
    mv "$work/image.tar" "$INTEGRATION_IMAGE/"
    for file in "${lists[@]}"; do cp "$out/corrected/$file" "$INTEGRATION_IMAGE/"; done
  fi
  return "$failed"
}

# The image that CI scanned, with the database of today. fetch-integration has compared every file with the
# attested results of CI; nothing is built, loaded or started here.
rescan() {
  local file started image_dir
  image_dir=$(realpath "${from:?Image directory required}")
  mkdir "$out"
  for file in "${lists[@]}"; do cp "$image_dir/$file" "$out/"; done
  scanner
  trivy image --input "$image_dir/image.tar" --platform linux/amd64 --cache-dir "$work/cache" --skip-db-update \
    --scanners vuln --list-all-pkgs --ignorefile /dev/null --format json --exit-code 0 --output "$work/raw.json"
  trivy image --input "$image_dir/image.tar" --platform linux/amd64 --cache-dir "$work/cache" --skip-db-update \
    --format cyclonedx --output "$out/sbom.cdx.json"
  python3 -I scripts/vulnerability-database.py unchanged "$work"
  sha256sum < "$image_dir/image.tar" | cut -d' ' -f1 > "$out/archive.sha256"
  record_scanner
  python3 -I scripts/check-integration-scan.py verify "$work/raw.json" "$out" "$out/scanner.json"
}

compare() {
  local name file failed=0
  # The account files are checked in the images themselves. Their content stays in the working
  # directory, which is removed; the result has digests and the meaning of the change only.
  for name in baseline corrected rebuilt; do
    mkdir "$work/$name"
    identify "$name" "$work/$name" "$(image "$name")"
    for file in identity.json packages.json files.json; do cmp "$work/$name/$file" "$out/$name/$file"; done
    mv "$work/image.tar" "$work/$name.tar"
  done
  # A refusal is recorded before the step fails.
  python3 -I scripts/check-integration-scan.py compare "$out/baseline" "$out/corrected" "$out/rebuilt" "$work" "$out/comparison.json" || failed=1
  (cd "$out" && find . -type f ! -name SHA256SUMS.txt -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS.txt)
  return "$failed"
}

case "$part" in
  build|runtime|scan|compare|rescan) "$part" ;;
  *) echo 'Usage: integration-image.sh build|runtime|scan|compare|rescan OUTPUT-DIRECTORY [IMAGE-DIRECTORY]' >&2; exit 2 ;;
esac
