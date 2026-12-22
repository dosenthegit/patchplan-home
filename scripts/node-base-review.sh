#!/usr/bin/env bash
# Read-only comparison. Never run either Node image or change a pin.
set -euo pipefail
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
base=node:26-alpine
current=$(sed -n 's/^FROM node:26\.[0-9.]*-alpine[0-9.]*@\(sha256:[0-9a-f]*\)$/\1/p' Dockerfile)
proposed=$(docker buildx imagetools inspect "$base" --format '{{json .Manifest.Digest}}' |
  python3 -I -c 'import json,sys; print(json.load(sys.stdin))')
[[ $current =~ ^sha256:[a-f0-9]{64}$ && $proposed =~ ^sha256:[a-f0-9]{64}$ ]]
echo "Pinned $current, upstream $proposed"
if [[ $current == "$proposed" ]]; then
  echo 'No base change available.'
  exit 0
fi
docker buildx build --platform linux/amd64 --target scanner-export --output "type=local,dest=$work/bin" .
cd "$work"
for variant in current proposed; do
  opts=()
  if [[ $variant == proposed ]]; then opts+=(--skip-db-update); fi
  "$work/bin/trivy" image --image-src remote --platform linux/amd64 --scanners vuln \
    --cache-dir "$work/cache" --ignorefile /dev/null --format json --output "$variant.json" \
    "${opts[@]}" "$base@${!variant}"
done
python3 -I - <<'PY'
import json
for variant in ('current','proposed'):
    with open(variant+'.json') as f:
        results=json.load(f)['Results']
    assert any(t['Type']=='alpine' for t in results)
    counts=dict.fromkeys(('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'),0)
    for t in results:
        for v in t.get('Vulnerabilities') or []:
            counts[v['Severity']]+=1
    print(variant,counts)
print('Base layers include npm. Verify the final image separately. No automatic selection.')
PY
