#!/usr/bin/env bash
# Read-only recommendation. Never run an unreviewed scanner or update the pin.
set -euo pipefail
umask 077
work=$(mktemp -d)
cid=''
cleanup() {
  if [[ -n "$cid" ]]; then docker rm -v "$cid" >/dev/null || :; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
current=$(sed -n 's/^FROM \([^ ]*\) AS trivy$/\1/p' Dockerfile)
[[ $current =~ ^ghcr.io/aquasecurity/trivy:([0-9]+\.[0-9]+\.[0-9]+)@sha256:[a-f0-9]{64}$ ]]
version=${BASH_REMATCH[1]}
latest=$(curl -fsS --max-time 30 https://api.github.com/repos/aquasecurity/trivy/releases/latest |
  python3 -I -c 'import json,sys; print(json.load(sys.stdin)["tag_name"].removeprefix("v"))')
[[ $latest =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
if [[ $(printf '%s\n' "$version" "$latest" | sort -V | tail -1) != "$latest" || $latest == "$version" ]]; then
  echo "No newer stable GitHub release found. Retain the current pin."
  exit 0
fi
tag="ghcr.io/aquasecurity/trivy:$latest"
digest=$(docker buildx imagetools inspect "$tag" --format '{{json .Manifest.Digest}}' | python3 -I -c 'import sys,json; print(json.load(sys.stdin))')
[[ $digest =~ ^sha256:[0-9a-f]{64}$ ]]
proposed="$tag@$digest"
echo "Proposed reference for independent publisher and compatibility review: $proposed"
docker buildx build --platform linux/amd64 --target scanner-export --output "type=local,dest=$work/current" .
go version -m "$work/current/trivy" > "$work/current.modules"
for name in proposed; do
  ref=${!name}
  docker pull --platform linux/amd64 "$ref" >/dev/null
  cid=$(docker create --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true --entrypoint /bin/false "$ref")
  mkdir "$work/$name"
  docker cp "$cid:/usr/local/bin/trivy" "$work/$name/trivy"
  docker rm -v "$cid" >/dev/null
  cid=''
  test -f "$work/$name/trivy" && test ! -L "$work/$name/trivy" || exit 1
  go version -m "$work/$name/trivy" > "$work/$name.modules"
done
cd "$work"
for name in current proposed; do
  ./current/trivy fs --scanners vuln --list-all-pkgs --format json --output "$name.json" "./$name"
done
python3 -I - <<'PY'
import re,json,collections,pathlib
for name in ('current','proposed'):
    modules=pathlib.Path(name+'.modules').read_text()
    go=re.search(r': go([0-9]+\.[0-9]+\.[0-9]+)\s',modules)
    net=re.search(r'\bdep\s+golang.org/x/net\s+v([0-9]+\.[0-9]+\.[0-9]+)\s',modules)
    if not go or not net or '=>' in modules:
        raise SystemExit('Incomplete or replaced module metadata requires manual review')
    targets=[t for t in json.load(open(name+'.json'))['Results'] if t.get('Type')=='gobinary']
    if len(targets)!=1:
        raise SystemExit('Expected exactly one scanned Go binary')
    counts=collections.Counter(v['Severity'] for v in targets[0].get('Vulnerabilities') or [])
    print(name, 'Go',go[1],'x/net',net[1],{k:counts[k] for k in ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN')})
    if name=='proposed' and (tuple(map(int,go[1].split('.')))<(1,27,5) or tuple(map(int,net[1].split('.')))<(0,64,0)):
        raise SystemExit('Proposed scanner falls below the requested module versions')
print('Review only. Verify publisher, notices, CLI compatibility and full image scan before changing the pin.')
PY
