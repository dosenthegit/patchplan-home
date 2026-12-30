#!/usr/bin/env bash
# Signed test packages for a machine that cannot build them: the Windows installation test. Builder,
# signer and binaries are those of a release; the keys are made here and destroyed here.
#   test-packages.sh OUTPUT-DIRECTORY
set -euo pipefail
out=$(realpath -m "${1:?Output directory required}")
python3 -I lab/releases.py --work "$out" --base > /dev/null
for name in base next foreign; do
  key=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))[sys.argv[2]]["key"])' "$out/lab-release.json" "$name")
  # package.json names the current version; "next" and "foreign" are the version after it.
  if [[ $name == base ]]; then python3 -I scripts/release-gate.py "$out/$name" --pubkey "$key" --scope signing > /dev/null; fi
  "$out/release-sign" verify "$key" "$out/$name/RELEASE-INDEX.json" "$out/$name/RELEASE-INDEX.sig" > /dev/null
  echo "PASS: $name: $(find "$out/$name" -name '*.zip' | wc -l) packages, signed with a disposable key"
done
rm -rf -- "$out/bin" "$out/release-sign" "$out"/*.pem
# The programs contain the words themselves; a key file is a line of its own.
if grep -rqaE -- '^-----BEGIN [A-Z ]*PRIVATE KEY-----$' "$out"; then echo 'A private key is left' >&2; exit 1; fi
