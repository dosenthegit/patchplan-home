#!/usr/bin/env bash
# Test the exact private candidate with its real signed packages and write the release evidence.
# No key, no secret and no protected environment is available here, and nothing is published.
set -euo pipefail
umask 077
test -z "${PRODUCTION_KEY:-}"
pipeline() { python3 -I scripts/production-pipeline.py "$@"; }
work=${RUNNER_TEMP:?}/patchplan-accept
mkdir "$work"
pipeline preflight
pipeline fetch-candidate "$work/candidate" "$GITHUB_RUN_ID" "${CANDIDATE_ATTEMPT:?}"
ref=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["image"]["ref"])' "$work/candidate/candidate.json")
[[ "$ref" =~ @sha256:[0-9a-f]{64}$ ]]
pipeline verify-ci "$work/ci"
docker pull --quiet --platform linux/amd64 "$ref"
container=$(docker create "$ref")
trap 'docker rm "$container" >/dev/null' EXIT
# The directory in the image is read-only; docker cp could not fill its own copy without root.
mkdir "$work/packages"
docker cp "$container":/app/home-packages - | tar -x -C "$work/packages" --strip-components=1
docker rm "$container" >/dev/null
trap - EXIT
cases=$(python3 -I -c 'import json; print(",".join(json.load(open("release/ci-contract.json"))["candidateCases"]))')
mkdir "$work/agent"
sudo env "PATH=$PATH" python3 -I scripts/agent-container.test.py --image "$ref" --packages "$work/packages" --cases "$cases" --output "$work/agent"
sudo chown -R "$(id -u):$(id -g)" "$work/agent"
pipeline collect "$work/candidate" "$work/packages" "$work/ci" "$work/agent/agent-container.json" "$work/evidence" "$GITHUB_RUN_ID" "$CANDIDATE_ATTEMPT"
