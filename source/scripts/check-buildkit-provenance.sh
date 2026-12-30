#!/usr/bin/env bash
# Verify actual named-context metadata before signing, using synthetic input.
# No production key, registry credential, or registry push is needed.
set -euo pipefail
umask 077
test -z "${PRODUCTION_KEY:-}"
work=$(mktemp -d "${RUNNER_TEMP:?}/patchplan-provenance.XXXXXXXX")
own_builder=false
cleanup() {
  if "$own_builder"; then docker buildx rm patchplan-release-probe >/dev/null 2>&1 || :; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
mkdir "$work/context" "$work/release-input"
case "${1:-}" in
  '') export DOCKER_CONFIG="$work/docker"; mkdir "$DOCKER_CONFIG"
      own_builder=true
      docker buildx create --name patchplan-release-probe --driver docker-container --use >/dev/null ;;
  existing) test -n "${DOCKER_CONFIG:-}" ;;
  *) exit 1 ;;
esac
printf 'FROM scratch AS release-input\nFROM scratch\nCOPY --from=release-input /probe /probe\n' > "$work/context/Dockerfile"
printf 'synthetic context probe\n' > "$work/release-input/probe"
# Match the genuine Git-backed build, with no user Git identity or signing.
git -C "$work/context" init -q
printf '.git\n' > "$work/context/.dockerignore"
git -C "$work/context" add Dockerfile .dockerignore
git -C "$work/context" remote add origin https://example.invalid/fixture.git
git -C "$work/context" -c user.name='CI fixture' -c user.email=fixture@example.invalid \
  -c commit.gpgsign=false commit -qm 'Synthetic provenance probe'
export BUILDX_METADATA_PROVENANCE=max BUILDX_GIT_INFO=true BUILDX_GIT_CHECK_DIRTY=true
docker buildx build --platform linux/amd64 --provenance=mode=max \
  --build-context "release-input=$work/release-input" \
  --output "type=oci,dest=$work/probe.tar" \
  --metadata-file "$work/metadata.json" "$work/context"
python3 -I scripts/check-buildkit-provenance.py "$work/metadata.json"
