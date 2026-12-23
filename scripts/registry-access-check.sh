#!/usr/bin/env bash
# Which identity may write which GHCR package? Asked with a disposable package that has the same access
# settings as the public one, and with the private candidate package. The public package is never tried.
#   registry-access-check.sh create                      make the disposable package, if it is not there
#   registry-access-check.sh check acl-test|candidate allowed|refused
# The identity is $REGISTRY_USER with $REGISTRY_TOKEN. The question is whether an upload may begin; it is
# cancelled at once and no byte is stored. docs/PRODUCTION-RELEASE.md, One-time setup.
set -euo pipefail
umask 077
base=${GITHUB_REPOSITORY,,}
token=${REGISTRY_TOKEN:?}
unset REGISTRY_TOKEN
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/registry-access.XXXXXX")
trap 'rm -rf -- "${work:?}"' EXIT
request() { curl --silent --show-error --max-time 30 --output "$work/body" --write-out '%{http_code}' "$@"; }

# "allowed", "refused" or an error; anything unexpected is no answer.
may_write() {
  local code location bearer
  printf 'user = "%s:%s"\n' "${REGISTRY_USER:?}" "$token" > "$work/login"
  code=$(request --config "$work/login" "https://ghcr.io/token?service=ghcr.io&scope=repository:$1:pull,push")
  if [[ "$code" == 401 || "$code" == 403 ]]; then echo refused; return; fi
  [[ "$code" == 200 ]] || { echo "the registry answered $code to the sign-in" >&2; return 1; }
  bearer=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["token"])' "$work/body")
  printf 'header = "Authorization: Bearer %s"\n' "$bearer" > "$work/bearer"
  code=$(request --config "$work/bearer" --dump-header "$work/head" --request POST --data '' "https://ghcr.io/v2/$1/blobs/uploads/")
  case "$code" in
    202)
      location=$(sed -n 's/^[Ll]ocation: *//p' "$work/head" | tr -d '\r')
      [[ "$location" == https://ghcr.io/* ]] || location="https://ghcr.io$location"
      request --config "$work/bearer" --request DELETE "$location" >/dev/null || true
      echo allowed ;;
    401|403) echo refused ;;
    *) echo "the registry answered $code to the upload" >&2; return 1 ;;
  esac
}

case "${1:-}" in
  create)
    export DOCKER_CONFIG="$work/docker"
    mkdir "$DOCKER_CONFIG" "$work/image"
    printf '%s' "$token" | docker login ghcr.io -u "${REGISTRY_USER:?}" --password-stdin
    if docker manifest inspect "ghcr.io/$base-acl-test:1" >/dev/null 2>&1; then
      echo "ghcr.io/$base-acl-test is there."
      exit 0
    fi
    printf 'FROM scratch\nLABEL org.opencontainers.image.source=https://github.com/%s\nLABEL org.opencontainers.image.description="Empty. Only for the check of access rights."\nCOPY empty /empty\n' "$GITHUB_REPOSITORY" > "$work/image/Dockerfile"
    : > "$work/image/empty"
    docker build --quiet --tag "ghcr.io/$base-acl-test:1" "$work/image"
    docker push "ghcr.io/$base-acl-test:1"
    echo 'Now give this package the same access settings as the public one and run the check.' ;;
  check)
    [[ "${2:-}" == acl-test || "${2:-}" == candidate ]] && [[ "${3:-}" == allowed || "${3:-}" == refused ]] || { echo 'Usage: registry-access-check.sh check acl-test|candidate allowed|refused' >&2; exit 2; }
    found=$(may_write "$base-$2")
    if [[ "$found" != "$3" ]]; then echo "::error::NOT ISOLATED: writing $base-$2 is $found for $REGISTRY_USER, it must be $3"; exit 1; fi
    echo "PASS: writing $base-$2 is $found for $REGISTRY_USER" ;;
  *) echo 'Usage: registry-access-check.sh create|check' >&2; exit 2 ;;
esac
