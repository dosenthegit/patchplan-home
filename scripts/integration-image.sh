#!/usr/bin/env bash
# The separate integration image: build, run, scan and compare. CI runs the parts in this order.
#   integration-image.sh build|runtime|scan|compare OUTPUT-DIRECTORY
# The image is compared with the unchanged one of commit 819c72a. Nothing is pushed, no key or
# credential is used, and the raw image configuration never enters OUTPUT-DIRECTORY.
set -euo pipefail
umask 022
baseline=819c72a39187480c3591392c6bd750b6cf901819
part=${1:-}
out=$(realpath -m "${2:?Output directory required}")
test "$(pwd -P)" = "$(git rev-parse --show-toplevel)"
case "$out/" in "$(pwd -P)/"*) echo 'Output directory is inside the source tree' >&2; exit 2 ;; esac
sandbox=(--rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true)
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/patchplan-integration.XXXXXX")
trap 'rm -rf -- "${work:?}"' EXIT
tag() { echo "patchplan-home-integrations:ci-$1"; }

build() {
  local name context cache
  test ! -e "$out"
  mkdir -p "$out"
  if ! git cat-file -e "$baseline^{commit}" 2>/dev/null; then
    git fetch -q --no-tags --depth=1 origin "$baseline"
  fi
  git archive "$baseline" integrations | tar -x -C "$work"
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
    inventory "$name"
  done
}

# What apk, Node.js and the file system of the image say themselves, independently of the scanner.
inventory() {
  local image dir="$out/$1"
  image=$(tag "$1")
  docker run "${sandbox[@]}" "$image" apk info -v | LC_ALL=C sort > "$dir/apk.txt"
  docker run "${sandbox[@]}" "$image" sh -c \
    'for f in /lib/apk/db/installed /usr/lib/apk/db/installed; do if [ -f $f ]; then cat $f; exit; fi; done; exit 1' |
    awk '/^C:/{c=substr($0,3)} /^P:/{p=substr($0,3)} /^V:/{print p, substr($0,3), c}' | LC_ALL=C sort > "$dir/apk-hashes.txt"
  docker run "${sandbox[@]}" "$image" node -p 'JSON.stringify(process.versions)' > "$dir/versions.json"
  docker run "${sandbox[@]}" "$image" sh -c \
    'for t in npm npx yarn corepack; do command -v $t || echo "$t: absent"; done; ls -A /usr/local/lib/node_modules' > "$dir/tools.txt"
  # Root without the right to change anything, only to read every directory.
  docker run "${sandbox[@]}" --user 0 --cap-add DAC_READ_SEARCH "$image" sh -c \
    'find / -xdev -type f ! -path "/proc/*" ! -path "/sys/*" ! -path "/dev/*" ! -path /etc/hosts ! -path /etc/hostname ! -path /etc/resolv.conf ! -path /.dockerenv -exec sha256sum {} +' |
    LC_ALL=C sort -k2 > "$dir/files.txt"
}

runtime() {
  python3 -I scripts/integration/runtime.test.py "$(tag baseline)" "$out/baseline/runtime.json" 2>&1 | tee "$out/baseline/runtime.log"
  python3 -I scripts/integration/runtime.test.py "$(tag corrected)" "$out/corrected/runtime.json" "$(tag baseline)" 2>&1 | tee "$out/corrected/runtime.log"
}

# An empty working directory and environment: no local configuration or ignore file can take part.
trivy() {
  (cd "$work/empty" && env -i PATH=/usr/bin:/bin HOME="$work/empty" "$work/scanner/trivy" "$@")
}

identify() {
  docker image inspect "$(tag "$1")" > "$work/inspect.json"
  docker save -o "$work/image.tar" "$(tag "$1")"
  python3 -I scripts/check-integration-scan.py identity "$work/image.tar" "$work/inspect.json" "$out/$1/identity.json"
}

scan() {
  local name started update=() failed=0
  # The reviewed scanner of the server image, exported and run outside every image.
  docker buildx build --platform linux/amd64 --target scanner-export --output "type=local,dest=$work/scanner" .
  test -f "$work/scanner/trivy" && test ! -L "$work/scanner/trivy"
  mkdir "$work/empty"
  trivy --version | tee "$out/scanner-version.txt"
  started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  for name in baseline corrected; do
    identify "$name"
    # The first scan loads a current database; every later one uses the same copy.
    trivy image --input "$work/image.tar" --platform linux/amd64 --cache-dir "$work/cache" "${update[@]}" \
      --scanners vuln --list-all-pkgs --ignorefile /dev/null --format json --exit-code 0 --output "$work/$name.trivy.json"
    update=(--skip-db-update)
    trivy image --input "$work/image.tar" --platform linux/amd64 --cache-dir "$work/cache" "${update[@]}" \
      --format cyclonedx --output "$out/$name/sbom.cdx.json"
    docker image inspect "$(tag "$name")" | cmp - "$work/inspect.json"
  done
  identify rebuilt
  python3 -I - "$work" "$out" "$started" <<'PY'
import hashlib, json, sys
from pathlib import Path
work, out, started = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
version = [l.split()[1] for l in (out / 'scanner-version.txt').read_text().splitlines() if l.startswith('Version:')]
(out / 'scanner.json').write_text(json.dumps({'version': version[0], 'startedAt': started,
    'sha256': hashlib.sha256((work / 'scanner/trivy').read_bytes()).hexdigest(),
    'database': json.loads((work / 'cache/db/metadata.json').read_text())}, indent=1) + '\n')
PY
  # Both results are recorded before the step fails.
  python3 -I scripts/check-integration-scan.py verify "$work/baseline.trivy.json" "$out/baseline" "$out/scanner.json" --record-findings || failed=1
  python3 -I scripts/check-integration-scan.py verify "$work/corrected.trivy.json" "$out/corrected" "$out/scanner.json" || failed=1
  return "$failed"
}

compare() {
  python3 -I scripts/check-integration-scan.py compare "$out/baseline" "$out/corrected" "$out/rebuilt" "$out/comparison.json"
  (cd "$out" && find . -type f ! -name SHA256SUMS.txt -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS.txt)
}

case "$part" in
  build|runtime|scan|compare) "$part" ;;
  *) echo 'Usage: integration-image.sh build|runtime|scan|compare OUTPUT-DIRECTORY' >&2; exit 2 ;;
esac
