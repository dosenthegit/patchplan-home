import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {prepareDatabase} from '../database.mjs';
import {readFileSync,mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {parseMounts,readOnlyPath,verifyKernelBoundary,policyDocument,loadServerPolicy} from '../server-lock.mjs';
import {scheduler} from '../schedule.mjs';
const status=['CapInh','CapPrm','CapEff','CapBnd','CapAmb'].map(k=>k+':\t0000000000000000').join('\n')+'\nNoNewPrivs:\t1\nSeccomp:\t2\n';
const mounts=parseMounts('1 0 0:1 / / ro - overlay overlay rw\n2 1 0:2 / /data rw - tmpfs tmpfs rw\n3 1 0:3 / /etc/hosts rw - tmpfs tmpfs rw\n4 1 0:4 / /run/trust ro - tmpfs tmpfs rw');
test('kernel checks reject writable code, elevated process and unfiltered syscalls',()=>{
  assert.doesNotThrow(()=>verifyKernelBoundary(status,mounts,1000));
  for(const path of ['/app','/app/node_modules','/usr/local/bin','/etc/ld.so.preload'])
    assert.throws(()=>verifyKernelBoundary(status,[...mounts,{path,ro:false}],1000),/read-only|writable/);
  assert.throws(()=>verifyKernelBoundary(status,[...mounts,{path:'/opt/external',ro:false}],1000),/Unexpected writable/);
  assert.throws(()=>verifyKernelBoundary(status,mounts,0));
  assert.throws(()=>verifyKernelBoundary(status.replace('Seccomp:\t2','Seccomp:\t0'),mounts));
  assert.throws(()=>verifyKernelBoundary(status.replace('NoNewPrivs:\t1','NoNewPrivs:\t0'),mounts));
  assert.throws(()=>verifyKernelBoundary(status.replace('CapEff:\t0000000000000000','CapEff:\t0000000000000001'),mounts));
  assert.equal(readOnlyPath('/run/trust/policy.json',mounts),true);
  assert.equal(readOnlyPath('/data/policy.json',mounts),false);
  assert.equal(readOnlyPath('/data-other',mounts),true);
  assert.equal(readOnlyPath('/run/trust',[...mounts,{path:'/run/trust/keys',ro:false}],{tree:true}),false);
});
function fixture(t,policy={}){
  const db=new DatabaseSync(':memory:');t.after(()=>db.close());
  prepareDatabase(db);
  db.prepare('INSERT INTO rollout_workspace (id,revision,payload) VALUES(1,1,?)').run(JSON.stringify({hosts:[
    {id:'a',name:'a.example.org',os:'Linux',team:'Ops'},
    {id:'b',name:'b.example.org',os:'Windows',team:'QA'}],threshold:48}));
  let now=Date.now();
  const serverPolicy=policyDocument(JSON.stringify(policy));
  const schedules=scheduler(db,()=>now,{serverPolicy});
  return {db,schedules,advance:ms=>now+=ms,serverPolicy};
}
test('deployment settings ignore modified database and reject policy writes',t=>{
  const f=fixture(t,{interval:3,contactThreshold:72});
  assert.equal(f.schedules.ops.settings().locked,true);
  f.db.prepare('INSERT INTO ops_config VALUES(1,5,?)').run(JSON.stringify({restrict:false,interval:1,alerts:'other@example.org'}));
  assert.equal(f.schedules.ops.settings().interval,3);
  assert.equal(f.schedules.ops.settings().alerts,'');
  assert.throws(()=>f.schedules.ops.save({...f.schedules.ops.settings(),alerts:'other@example.org'}),/deployment-managed/);
  assert.deepEqual(loadServerPolicy('').retired,[]);
  for(const p of [{dnsEnrollment:'true'},{contactThreshold:0},{restrict:'false'},{command:'x'},{teams:[{user:'sam'}]},{teams:'Ops'},{restrict:null}])
    assert.throws(()=>policyDocument(JSON.stringify(p)));
});
test('a policy file with the retired operator settings still starts; they are named, not used',()=>{
  const old={interval:4,restrict:true,teams:[{user:'sam',team:'Ops'}],windows:[{key:'team',value:'Ops',days:[6],start:'22:00',end:'04:00'}]};
  const p=policyDocument(JSON.stringify(old));
  assert.deepEqual([p.retired,p.restrict],[['restrict','teams'],true]);
  assert.deepEqual([p.settings.interval,p.settings.windows,'restrict' in p.settings,'teams' in p.settings],[4,old.windows,false,false]);
  assert.deepEqual(policyDocument('{"restrict":false}').retired,['restrict']);
  assert.equal(policyDocument('{"restrict":false}').restrict,false);
});

test('Home has no certificate or DNS enrollment (N-12)',t=>{
  const f=fixture(t);
  const code=f.schedules.api('/api/schedule/runner','POST',{host:'a',channel:'linux',identity:'dns'},null,new URLSearchParams()).token;
  assert.match(code,/^home-[a-f0-9]{64}$/);  // DNS/fingerprint identity requests get an ordinary Home code
  assert.equal(f.schedules.api('/api/runner/enroll','POST',{channel:'linux'},'Bearer '+code,new URLSearchParams()).host,'a');
  assert.throws(()=>f.schedules.api('/api/runner/enroll','POST',{channel:'linux'},'Bearer enroll-'+'a'.repeat(64),new URLSearchParams()),{status:401});
});
