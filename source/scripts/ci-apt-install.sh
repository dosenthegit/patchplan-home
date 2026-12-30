#!/usr/bin/env bash
# CI only: installs packages of the runner's distribution. The package index of a runner image is
# older than the archive, which no longer has every version the index names (404). The index is
# therefore read again before each attempt. At most three attempts; the last failure ends the step
# with the exit code of the command that failed.
set -euo pipefail
(( $# > 0 )) || { echo 'Usage: ci-apt-install.sh PACKAGE...' >&2; exit 2; }
attempts=3
for (( attempt = 1; ; attempt++ )); do
  if sudo apt-get update -q -o Acquire::Retries=2 \
    && sudo apt-get install -y -q --no-install-recommends -o Acquire::Retries=2 -o DPkg::Lock::Timeout=60 "$@"; then
    break
  else
    code=$?
  fi
  if (( attempt >= attempts )); then
    echo "::error::Package installation failed after $attempts attempts (exit $code): $*"
    exit "$code"
  fi
  echo "::warning::Package installation failed (exit $code), attempt $attempt of $attempts: $*"
  sleep $(( attempt * ${CI_APT_WAIT:-15} ))
done
# apt-get can end without an error although nothing was installed: ask the package database.
for package in "$@"; do
  test "$(dpkg-query -W -f '${db:Status-Status}' "$package")" = installed
done
echo "Installed after $attempt attempt(s): $*"
