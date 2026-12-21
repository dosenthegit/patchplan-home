#!/usr/bin/env bash
# Build the actual signed prebuilt image for CI or a manually dispatched release-candidate lab.
# Never use a production signing key here. The CI key is new for every run.
set -euo pipefail
umask 077
case "${1:-}" in
  ci) image=patchplan-home:ci-signed; metadata=signed-test-image-metadata.json ;;
  rc3) image=patchplan-home:3.3.0-rc3; metadata=rc3-image-metadata.json ;;
  rc4) image=patchplan-home:3.3.0-rc4; metadata=rc4-image-metadata.json ;;
  rc5) image=patchplan-home:3.3.0-rc5; metadata=rc5-image-metadata.json ;;
  *) echo 'Usage: build-lab-image.sh ci|rc3|rc4|rc5' >&2; exit 2 ;;
esac
test "$(pwd -P)" = "$(git rev-parse --show-toplevel)"
test ! -e release-packages
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/patchplan-lab.XXXXXX")
container=
cleanup() {
  result=$?
  trap - EXIT
  rm -rf -- "$work"
  if [[ -n "$container" ]]; then docker rm --force "$container" >/dev/null; fi
  exit "$result"
}
trap cleanup EXIT
# The private key and signer must stay out of the Docker context.
case "$(realpath "$work")/" in "$(pwd -P)/"*) echo 'Temporary directory is inside source tree' >&2; exit 1 ;; esac
key="$work/release.pem"
if [[ "$1" == ci ]]; then
  test -z "${LAB_KEY:-}"
else
  test -n "${LAB_KEY:-}"
  printf '%s\n' "$LAB_KEY" > "$key"
fi
unset LAB_KEY
(cd tools/release-sign && go build -trimpath -o "$work/release-sign" .)
if [[ "$1" == ci ]]; then "$work/release-sign" keygen "$key"; fi
read -r kid pub < <("$work/release-sign" pubkey "$key")
test -n "$kid"
test -n "$pub"

# Reuse the Dockerfile's own tested Go build to obtain the real agent and Guard
# binaries. Do not substitute fixture executables in either signed image.
docker buildx build --load --target go-agent -t "${image}-go" .
container=$(docker create "${image}-go")
docker cp "$container":/out "$work/bin-home"
docker rm "$container" >/dev/null
container=
PATCHPLAN_RELEASE_KEY="$key" PATCHPLAN_RELEASE_PUBKEY="$pub" \
  PATCHPLAN_RELEASE_SIGN_TOOL="$work/release-sign" \
  python3 -B packaging/build.py . "$work/bin-home" "$work/release-packages"
python3 -I scripts/release-gate.py "$work/release-packages" --pubkey "$pub" --scope signing
rm -f "$key"
# Reproduce RC1's restrictive public artifact permissions. They must be
# normalized inside the image, never by relaxing the private key's permissions.
python3 - "$work/release-packages" <<'PY'
from pathlib import Path
import sys
directory = Path(sys.argv[1])
assert directory.stat().st_mode & 0o777 == 0o700
for p in directory.iterdir():
    assert p.is_file() and not p.is_symlink() and p.stat().st_mode & 0o777 == 0o600, p
print('PASS: prebuilt public package input files use mode 0600 (umask 077 regression)')
PY
index_sha=$(sha256sum "$work/release-packages/RELEASE-INDEX.json" | cut -d' ' -f1)
docker buildx build --load --build-context "release-input=$work/release-packages" --build-arg PATCHPLAN_PACKAGES=prebuilt \
  --build-arg PATCHPLAN_RELEASE_INDEX_SHA256="$index_sha" \
  --build-arg PATCHPLAN_RELEASE_PUBKEY="$pub" --metadata-file "$metadata" -t "$image" .
