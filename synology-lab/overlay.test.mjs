import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, cpSync, readFileSync, writeFileSync, rmSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';
import { overlay, warning } from './transform-image.mjs';
import { verifyKernelBoundary as strict } from '../server-lock.mjs';
const root = fileURLToPath(new URL('../',import.meta.url));
const caps=['CapInh','CapPrm','CapEff','CapBnd','CapAmb'];
const base=caps.map(k=>k+':\t0000000000000000').join('\n')+'\n';
const full=base+'NoNewPrivs:\t1\nSeccomp:\t2\n';
const noSeccomp=base+'NoNewPrivs:\t1\nSeccomp:\t0\n';
const mounts=[{path:'/',ro:true},{path:'/data',ro:false},{path:'/etc/hosts',ro:false}];
test('frozen strict boundary is unchanged; lab accepts only specified DSM reporting exceptions',async t=>{
  const work=mkdtempSync(join(tmpdir(),'patchplan-synology-overlay-'));
  t.after(()=>rmSync(work,{recursive:true,force:true}));
  // Copy real module graph, never deployment configuration or signing material.
  for(const f of ['server-lock.mjs','home-login.mjs','operations.mjs','timezone.mjs','inventory.mjs','windows-central.mjs','package-inventory.mjs','package.json'])
    cpSync(join(root,f),join(work,f));
  for (const dir of ['public','worker','scripts']) {
    if(dir==='scripts'){mkdirSync(join(work,dir));cpSync(join(root,'scripts/build.mjs'),join(work,dir,'build.mjs'))}
    else cpSync(join(root,dir),join(work,dir),{recursive:true});
  }
  const build=spawnSync(process.execPath,['scripts/build.mjs'],{cwd:work,encoding:'utf8'});
  assert.equal(build.status,0,build.stderr);
  const old=readFileSync(join(work,'dist/server/index.js'),'utf8');
  const stock=readFileSync(join(work,'server-lock.mjs'),'utf8');
  overlay(work);
  const {verifyKernelBoundary:lab,verifyContainer}=await import(pathToFileURL(join(work,'server-lock.mjs')));
  for(const s of [full,base,noSeccomp]) assert.doesNotThrow(()=>lab(s,mounts,1000));
  for(const s of [base,noSeccomp,base+'NoNewPrivs:\t0\nSeccomp:\t2\n']) assert.throws(()=>strict(s,mounts,1000));
  for (const s of [base+'NoNewPrivs:\t0\n',base+'NoNewPrivs:\tbogus\n',base+'Seccomp:\t1\n',base+'Seccomp:\tbogus\n',full.replace('CapEff:\t0000000000000000','CapEff:\t1'),full.replace(/CapAmb:[^\n]*\n/, '')]) assert.throws(()=>lab(s,mounts,1000));
  assert.throws(()=>lab(base,mounts,0));
  for (const path of ['/app','/usr','/etc/ld.so.preload','/opt/external']) assert.throws(()=>lab(base,[...mounts,{path,ro:false}],1000));
  assert.throws(()=>lab(base,[{path:'/',ro:false}],1000));
  writeFileSync(join(work,'.locked-image'),'');
  assert.throws(()=>verifyContainer({}),/acknowledgement/);
  const parse=code=>JSON.parse(code.slice('const assets = '.length,code.indexOf('\n')-1));
  const before=parse(old), after=parse(readFileSync(join(work,'dist/server/index.js'),'utf8'));
  assert.deepEqual(Object.keys(before),Object.keys(after));
  for(const [route,asset] of Object.entries(before)) {
    if(asset.type.startsWith('text/html')) assert.ok(after[route].body.includes(warning),route);
    else assert.deepEqual(after[route],asset,route);
  }
  assert.ok(readFileSync(join(work,'home-login.mjs'),'utf8').includes(warning));
  assert.equal(readFileSync(join(root,'server-lock.mjs'),'utf8'),stock);
  assert.throws(()=>overlay(work),/Not the frozen/); // no duplicate overlays
});
