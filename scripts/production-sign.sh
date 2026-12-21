#!/usr/bin/env bash
# Only this short-lived step receives the production private key. No Docker or
# registry operation runs here. The expected public root is independently pinned.
set -euo pipefail
umask 077
python3 -I scripts/production-pipeline.py preflight
test -n "${PRODUCTION_KEY:-}"
test ! -e release-packages
work=${RUNNER_TEMP:?}/patchplan-k37
test ! -e "$work/release-packages"
case "$(realpath "$work")/" in "$(pwd -P)/"*) exit 1 ;; esac
test -x "$work/release-sign"
test -d "$work/bin-home"
key=$(mktemp "$work/private.XXXXXX")
trap 'rm -f -- "$key"' EXIT
printf '%s\n' "$PRODUCTION_KEY" > "$key"
unset PRODUCTION_KEY
chmod 0600 "$key"
PATCHPLAN_RELEASE_KEY="$key" PATCHPLAN_RELEASE_PUBKEY="$PRODUCTION_PUBKEY" \
  PATCHPLAN_RELEASE_SIGN_TOOL="$work/release-sign" \
  python3 -B packaging/build.py . "$work/bin-home" "$work/release-packages"
rm -f -- "$key"
python3 -I scripts/release-gate.py "$work/release-packages" --pubkey "$PRODUCTION_PUBKEY" --scope signing
echo 'Production-key signatures verified. Candidate remains NOT RELEASE-APPROVED.'
