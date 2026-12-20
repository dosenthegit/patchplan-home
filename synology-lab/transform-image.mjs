// Apply the deliberately non-release Synology overlay to a COPY of the locked RC3 app.
// The standard Dockerfile and strict sources never import or execute this module.
import { readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

export const warning = 'SYNOLOGY LAB - NOT RELEASE APPROVED';
const banner = '<div role="alert" id="synology-lab-warning" style="position:sticky;top:0;z-index:2147483647;background:#8b230f;color:#fff;padding:12px;text-align:center;font:700 14px system-ui">'+warning+' — reduced kernel isolation. Isolated test devices only.</div>';
const sha = data => createHash('sha256').update(data).digest('hex');
function exact(text, old, replacement) {
  assert.equal(text.split(old).length, 2, 'Frozen security source anchor changed');
  return text.replace(old, replacement);
}
export function overlay(root) {
  const sources = {};
  for (const [file, hash] of [
    ['server-lock.mjs','7c8b7c92c11b6353f3ab675c12a21138082fdfb833aa8681d0cd1bb2b5cd6a8c'],
    ['home-login.mjs','e88f43034c49687880c779950f5e52832bb4ed8d7fcacaaab6dc0b4a139db9bb'],
  ]) {
    sources[file] = readFileSync(join(root,file),'utf8');
    assert.equal(sha(sources[file]),hash, 'Not the frozen K27 source: '+file);
  }
  let lock = sources['server-lock.mjs'];
  // NoNewPrivs may be absent on DSM, but an explicitly disabled or malformed
  // value is still rejected. Seccomp may be absent or report unfiltered (0).
  lock = exact(lock, "value('NoNewPrivs')!=='1' || value('Seccomp')!=='2'",
    "!['1',undefined].includes(value('NoNewPrivs')) || !['2','0',undefined].includes(value('Seccomp'))");
  lock = exact(lock, "const mounts=parseMounts(readFileSync('/proc/self/mountinfo','utf8'));",
    "if(config.PATCHPLAN_SYNOLOGY_LAB_ACK!=='isolated-test-only') throw Error('SYNOLOGY LAB requires explicit isolated-test-only acknowledgement.');\n  console.warn('PPH_SECURITY: SYNOLOGY LAB - NOT RELEASE APPROVED; reduced kernel isolation. No production or public access.');\n  const mounts=parseMounts(readFileSync('/proc/self/mountinfo','utf8'));");
  lock = exact(lock, "verifyKernelBoundary(readFileSync('/proc/self/status','utf8'),mounts,process.getuid());",
    "const kernelStatus=readFileSync('/proc/self/status','utf8');\n  verifyKernelBoundary(kernelStatus,mounts,process.getuid());\n  for(const field of ['NoNewPrivs','Seccomp']) { const reported=kernelStatus.match(new RegExp('^'+field+':\\\\s*([^\\\\n]+)','m'))?.[1].trim(); console.warn('PPH_SECURITY: SYNOLOGY LAB '+field+'='+(reported??'not reported')); }");
  lock = exact(lock, 'return {container:true};', 'return {container:true,synologyLab:true,releaseApproved:false};');
  const login = exact(sources['home-login.mjs'],'<body><main><p class="brand">','<body><main>'+banner+'<p class="brand">');

  const bundledPath = 'dist/server/index.js';
  const bundled = readFileSync(join(root,bundledPath),'utf8');
  const firstLineEnd = bundled.indexOf('\n');
  const first = bundled.slice(0,firstLineEnd);
  assert.ok(first.startsWith('const assets = ') && first.endsWith(';'));
  const assets = JSON.parse(first.slice('const assets = '.length,-1));
  let count = 0;
  for (const asset of Object.values(assets)) {
    if (!asset.type.startsWith('text/html')) continue;
    const matches = [...asset.body.matchAll(/<body(?:\s[^>]*)?>/g)];
    assert.equal(matches.length,1,'HTML body shape changed');
    assert.ok(!asset.body.includes(warning));
    asset.body = asset.body.replace(matches[0][0],matches[0][0]+banner);
    count++;
  }
  assert.ok(count >= 8,'Missing HTML assets');
  const dist = 'const assets = '+JSON.stringify(assets)+';'+bundled.slice(firstLineEnd);
  // Only these three files change. Package files, trust, and runtime checks are untouched.
  for(const [file,contents] of [['server-lock.mjs',lock],['home-login.mjs',login],[bundledPath,dist]]) {
    const path = join(root,file);
    chmodSync(path,0o644);
    writeFileSync(path,contents);
    chmodSync(path,0o444);
  }
}
if(process.argv[1]===fileURLToPath(import.meta.url)) overlay('/app');
