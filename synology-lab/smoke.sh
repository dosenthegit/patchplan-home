#!/usr/bin/env bash
# Run K27's actual final-image smoke twice: strict base (unchanged) and lab
# derivative on an isolated runner with seccomp explicitly disabled.
set -euo pipefail
test "$(pwd -P)" = "$(git rev-parse --show-toplevel)"
base=patchplan-home:3.3.0-rc2
lab=patchplan-home:3.3.0-rc2-synology-lab
test "$(docker image inspect -f '{{index .Config.Labels "org.patchplan.release-approved"}}' "$lab")" = false
test "$(docker image inspect -f '{{index .Config.Labels "org.patchplan.variant"}}' "$lab")" = synology-lab
test "$(docker image inspect -f '{{.Id}}' "$base")" != "$(docker image inspect -f '{{.Id}}' "$lab")"
python3 - "$base" "$lab" <<'PYTHON'
import json, subprocess, sys
base, lab = json.loads(subprocess.check_output(['docker','image','inspect',*sys.argv[1:]]))
layers = base['RootFS']['Layers']
assert lab['RootFS']['Layers'][:len(layers)] == layers
assert len(lab['RootFS']['Layers']) > len(layers)
for k in ('User','Cmd','Entrypoint','Healthcheck','WorkingDir'):
    assert base['Config'][k] == lab['Config'][k], k
PYTHON

# Verify the package directory bytes are identical, using an order-independent
# digest listing; the base has already passed the normal runtime smoke.
manifest() {
  docker run --rm --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true --entrypoint /bin/sh "$1" \
    -c 'cd /app/home-packages && sha256sum *'
}
diff -u <(manifest "$base") <(manifest "$lab")
# Test that the relaxed image cannot be started accidentally, even on a modern host.
set +e
result=$(docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true "$lab" 2>&1)
rc=$?
set -e
test "$rc" -ne 0
grep -Fq 'SYNOLOGY LAB requires explicit isolated-test-only acknowledgement' <<<"$result"
# Test the frozen strict boundary against the very same seccomp-disabled
# runner setup, using the real exit status. No secrets or network are used.
set +e
result=$(docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --security-opt seccomp=unconfined \
  --entrypoint node "$base" --input-type=module -e \
  "import {verifyKernelBoundary} from './server-lock.mjs'; import {readFileSync} from 'node:fs'; verifyKernelBoundary(readFileSync('/proc/self/status','utf8'),[{path:'/',ro:true}],process.getuid())" 2>&1)
rc=$?
set -e
test "$rc" -ne 0
grep -Fq 'Container requires UID 1000, all capabilities dropped, no-new-privileges and seccomp filtering.' <<<"$result"

# Use the precise K27 smoke, including its full package/mode/health checks,
# only adding the lab acknowledgement and the seccomp-unconfined test.
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
python3 - "$work/smoke.sh" <<'PY'
from pathlib import Path
import hashlib, sys
p=Path('scripts/image-runtime-smoke.sh')
raw=p.read_bytes()
assert hashlib.sha256(raw).hexdigest()=='7f7925a950ba8ca4eb62f247dc9ca597150c2037760808c410e24f5fd0124aa7'
s=raw.decode()
anchor='--read-only --cap-drop ALL --security-opt no-new-privileges:true '
assert s.count(anchor)==1
s=s.replace(anchor,anchor+'--security-opt seccomp=unconfined --env PATCHPLAN_SYNOLOGY_LAB_ACK=isolated-test-only ')
anchor="assert.equal(process.getgid(), 1000);"
assert s.count(anchor)==1
s=s.replace(anchor,anchor+"""
assert.match(readFileSync('/proc/self/status','utf8'), /^Seccomp:\\s*0$/m);
assert.ok(readFileSync('/app/NOT-RELEASE-APPROVED.txt','utf8').includes('SYNOLOGY LAB - NOT RELEASE APPROVED'));
assert.ok(readFileSync('/app/home-login.mjs','utf8').includes('SYNOLOGY LAB - NOT RELEASE APPROVED'));
const htmlAssets = JSON.parse(readFileSync('/app/dist/server/index.js','utf8').split('\\n')[0].slice('const assets = '.length,-1));
for (const asset of Object.values(htmlAssets)) if (asset.type.startsWith('text/html')) assert.ok(asset.body.includes('SYNOLOGY LAB - NOT RELEASE APPROVED'));
""")
anchor='test "$(docker inspect --format \'{{.State.Health.Status}}\' "$container")" = healthy'
assert s.count(anchor)==1
s=s.replace(anchor,anchor+"""
docker logs "$container" 2>&1 | grep -F 'PPH_SECURITY: SYNOLOGY LAB - NOT RELEASE APPROVED'
docker logs "$container" 2>&1 | grep -F 'PPH_SECURITY: SYNOLOGY LAB Seccomp=0'
""")
Path(sys.argv[1]).write_text(s)
PY
bash "$work/smoke.sh" "$lab" prebuilt
echo 'PASS: isolated lab derivative started; strict base rejected unfiltered syscalls; signed packages identical.'
