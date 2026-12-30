#!/usr/bin/env bash
# K-27: start the final image (not an intermediate stage) with the normal entrypoint,
# default UID and the production security boundary. No ports, no external network,
# no real credentials and no state shared with a deployment.
set -euo pipefail

image=${1:?Usage: image-runtime-smoke.sh IMAGE build|prebuilt}
mode=${2:?Expected package mode required}
case "$mode" in
  build) status=UNSIGNED-DEVELOPMENT ;;
  prebuilt) status=SIGNED ;;
  *) echo 'Invalid expected package mode' >&2; exit 2 ;;
esac
test "$(docker image inspect --format '{{.Os}}/{{.Architecture}} {{.Config.User}}' "$image")" = 'linux/amd64 1000:1000'
volume=$(docker volume create)
container=
cleanup() {
  result=$?
  trap - EXIT
  if [[ -n "$container" ]]; then
    if (( result != 0 )); then docker logs "$container" >&2; fi
    docker rm --force "$container" >/dev/null
  fi
  docker volume rm "$volume" >/dev/null
  exit "$result"
}
trap cleanup EXIT

# With --network none there is no default gateway. Supply a documentation-only
# proxy address, never used for traffic; loopback health probes are still allowed.
container=$(docker run --detach --init --network none \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --pids-limit 128 --memory 2g --memory-swap 2g --cpus 2 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m \
  --mount "type=volume,source=$volume,target=/data" \
  --env PATCHPLAN_TIMEZONE=Europe/Stockholm \
  --env PATCHPLAN_SECURITY_MODE=home --env PATCHPLAN_HOME_ALLOW_HTTP=false \
  --env PATCHPLAN_BACKEND_TRANSPORT=loopback-proxy \
  --env PATCHPLAN_TRUSTED_PROXIES=192.0.2.1/32 \
  --env PATCHPLAN_ORIGIN=https://patchplan-smoke.invalid \
  --env PATCHPLAN_HOME_USERNAME=admin \
  --env PATCHPLAN_HOME_PASSWORD=synthetic-runtime-smoke-only \
  "$image")

# Wait for Docker's own healthcheck to prove that the sealed server, database,
# package catalog and HTTP listener actually started. Fail if the process exits.
healthy=false
for attempt in {1..90}; do
  test "$(docker inspect --format '{{.State.Running}}' "$container")" = true
  if [[ "$(docker inspect --format '{{.State.Health.Status}}' "$container")" == healthy ]]; then
    healthy=true
    break
  fi
  sleep 2
done
test "$healthy" = true
docker exec "$container" node healthcheck.mjs
docker exec "$container" /usr/local/bin/trivy sbom --help >/dev/null

# Check every public file, exact ownership/modes and sealed contents as UID 1000.
# Verify the expected package mode independently of the image tag.
docker exec -i "$container" node --input-type=module - "$mode" "$status" <<'JS'
import assert from 'node:assert/strict';
import {accessSync, constants, lstatSync, readFileSync, readdirSync} from 'node:fs';
import {join} from 'node:path';
import {check} from '/app/scripts/image-integrity.mjs';
const [mode, status] = process.argv.slice(2);
const root = '/app/home-packages';
assert.equal(process.getuid(), 1000);
assert.equal(process.getgid(), 1000);
for (const path of ['/usr/local/lib/node_modules/npm', '/usr/local/bin/npm', '/usr/local/bin/npx']) {
  assert.throws(() => lstatSync(path), {code:'ENOENT'});
}
await import('nodemailer');
await import('pdf-lib');
assert.equal(readFileSync('/usr/share/patchplan-home/tests/packages-mode', 'utf8').trim(), mode);
assert.equal(readFileSync(join(root, 'RELEASE-STATUS'), 'utf8').trim(), status);
const {agentVersion: version} = JSON.parse(readFileSync('/app/package.json', 'utf8'));
const definition = JSON.parse(readFileSync('/app/packaging/release-contents.json', 'utf8'));
const expected = [
  ...definition.targets.map(target => definition.package.replace('{version}', version).replace('{target}', target)),
  ...definition.launchers.map(name => name.replace('{version}', version)),
  ...definition.metadata.filter(name => mode === 'prebuilt' || name !== 'RELEASE-INDEX.sig'),
].sort();
assert.deepEqual(readdirSync(root).sort(), expected);
function checkPermissions(path, directory) {
  const stat = lstatSync(path);
  assert.ok(directory ? stat.isDirectory() : stat.isFile(), path);
  assert.equal(stat.uid, 0, path);
  assert.equal(stat.gid, 0, path);
  assert.equal(stat.mode & 0o7777, directory ? 0o555 : 0o444, path);
  accessSync(path, constants.R_OK | (directory ? constants.X_OK : 0));
  assert.throws(() => accessSync(path, constants.W_OK),
    error => ['EACCES', 'EROFS'].includes(error.code), path);
}
checkPermissions(root, true);
for (const name of expected) checkPermissions(join(root, name), false);
check('/app');
console.log('PASS: final image, UID/GID 1000, exact public package set, read-only permissions, sealed contents and ' + status);
JS
test "$(docker inspect --format '{{.State.Health.Status}}' "$container")" = healthy
echo "PASS: $image started normally and /healthz returned 204 (K-27; not release approval)."
