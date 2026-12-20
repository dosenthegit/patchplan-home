import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {mkdtempSync,readFileSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {project,bridge} from '../integration-export.mjs';
import {destination,authorized,render,queue} from '../integrations/service.mjs';
function fixture(){
  const db=new DatabaseSync(':memory:');
  db.exec('CREATE TABLE rollout_workspace(id,payload);CREATE TABLE runner_inventory(host,channel,payload);CREATE TABLE trivy_scan(host,result,received)');
  const hosts=['a','b','c'].map((id,i)=>({id,team:i===2?'other':'ok'}));
  db.prepare('INSERT INTO rollout_workspace VALUES(1,?)').run(JSON.stringify({hosts}));
  const pkg={name:'example',installed:'1',token:'secret'};
  for(const [id,channel] of [['a','linux'],['b','windows-update']])
    db.prepare('INSERT INTO runner_inventory VALUES(?,?,?)').run(id,channel,JSON.stringify({installedPackages:{rows:[pkg]}}));
  db.prepare('INSERT INTO trivy_scan VALUES(?,?,1)').run('b',JSON.stringify({platform:'windows',applications:[pkg]}));
  db.prepare('INSERT INTO trivy_scan VALUES(?,?,1)').run('a',JSON.stringify({findings:[{id:'CVE-1',description:'secret'}]}));
  return [db,{health:()=>hosts.map(({id},i)=>({id,name:'secret',channel:i?'windows-update':'linux',contact:'Reporting'}))}];
}
test('explicit host and team intersection, no message or name leakage',()=>{
  const [db,ops]=fixture();
  assert.throws(()=>project(db,ops,{}));
  const rows=project(db,ops,{hosts:['a','b','c'],team:'ok',inventory:true,findings:true});
  assert.equal(rows.length,2);assert.ok(!JSON.stringify(rows).includes('secret'));
  assert.equal(render('/v1/sbom',rows).components.length,3);
  assert.equal(render('/v1/findings',rows)[0].findings[0].id,'CVE-1');
  assert.equal(render('/v1/health',rows)[0].components,undefined);
  assert.match(render('/metrics',rows),/patchplan_reporting/);
  assert.match(render('/v1/checkmk',rows),/Patchplan a/);
  assert.equal(project(db,ops,{hosts:['b']})[0].components,undefined);
  // 3.2.3 queried a table that Home never creates (Enterprise signing_agent); the key is now ignored instead of failing the export.
  assert.equal(project(db,ops,{hosts:['b'],signing:true})[0].signingMode,undefined);db.close();
});
test('disabled by default, restart suspended, policy change stops export',()=>{
  const [db,ops]=fixture(),dir=mkdtempSync(join(tmpdir(),'patchplan-'));
  const file=join(dir,'policy'),feed=()=>JSON.parse(readFileSync(join(dir,'feed')));
  writeFileSync(file,'{"hosts":["a"],"push":{}}');
  assert.equal(bridge(db,ops,false).info().state,'Disabled');
  const b=bridge(db,ops,true,dir,file);
  assert.equal(feed().active,false);b.act('resume');assert.equal(feed().rows.length,1);
  b.act('suspend');assert.equal(feed().rows,undefined);
  b.act('resume');writeFileSync(file,'{}');b.act('test');assert.equal(b.info().state,'Export failed');
  b.close();db.close();rmSync(dir,{recursive:true});
});
test('fixed DNS names and exact IP only',()=>{
  const d={type:'webhook',ip:'192.0.2.10',url:'https://events.example.org/'};
  destination(d);
  for(const url of ['http://example.org','https://user@example.org','https://example.org/?token=1','https://127.0.0.1'])assert.throws(()=>destination({...d,url}));
  for(const ip of ['127.0.0.1','169.254.169.254','::1'])assert.throws(()=>destination({...d,ip}));
});
test('mTLS, expiry, token, source and exact path required',()=>{
  const token='s'.repeat(40);
  const a={hash:createHash('sha256').update(token).digest('hex'),paths:['/metrics'],expires:'2099-01-01',ip:'192.0.2.1',fingerprint:'abc'};
  const req={method:'GET',url:'/metrics',socket:{authorized:true,remoteAddress:a.ip,getPeerCertificate:()=>({fingerprint256:'abc'})},headers:{authorization:'Bearer '+token}};
  assert.ok(authorized(a,req));
  for(const change of [{expires:'2000-01-01'},{ip:'other'},{fingerprint:'wrong'},{paths:[]},{hash:'0'.repeat(64)}])assert.ok(!authorized({...a,...change},req));
  assert.ok(!authorized(a,{...req,method:'POST'}));
});
test('deduplication, retry, dead letter, revocation and epoch reset',()=>{
  const q=queue(':memory:'),f={epoch:'one',rows:[{id:'a',channel:'linux'}]};
  q.sync(f);q.sync(f);assert.equal(q.counts().queued,1);
  const event=q.next();for(let tries=0;tries<6;tries++)q.finish({...event,tries},false);
  assert.equal(q.counts().failed,1);
  q.sync({...f,cmd:{action:'retry',id:'1'}});assert.equal(q.next().id,event.id);
  q.sync({...f,rows:[]});assert.equal(q.next(),undefined);
  q.sync({...f,epoch:'two'});assert.notEqual(q.next().id,event.id);q.close();
});
test('SBOM respects inventory opt-in and reports missing, stale and incomplete sources',()=>{
  const [db,ops]=fixture();
  const policy={hosts:['a','b'],inventory:false};
  const exportRows=()=>render('/v1/sbom',project(db,ops,policy));
  assert.deepEqual(exportRows().components,[]);
  policy.inventory=true;
  const coverage=exportRows().metadata.properties.map(x=>JSON.parse(x.value));
  assert.equal(coverage[0].status,'missing');
  assert.equal(coverage[1].applications,'stale');
  const source=ops.health();
  const rows=project(db,{health:()=>source.map(r=>({...r,received:Date.now(),scan:'Limited'}))},policy);
  assert.equal(rows[0].inventoryStatus,'incomplete');
  assert.ok(!JSON.stringify(render('/v1/health',rows)).includes('applicationStatus'));
  assert.ok(!JSON.stringify(exportRows()).includes('secret'));
  db.close();
});

import {packageUrl} from '../integrations/sbom.mjs';
import {normalizeInventory} from '../inventory.mjs';

test('Linux package URLs keep architecture, epoch, release and escaped version characters',()=>{
  const deb={manager:'apt-get',distro:'debian',version:'13'};
  assert.equal(packageUrl(deb,{name:'libc6:amd64',arch:'amd64',version:'1:2.3+4-1'}),
    'pkg:deb/debian/libc6@1:2.3%2B4-1?arch=amd64&distro=debian-13');
  assert.equal(packageUrl(deb,{name:'libc6:i386',arch:'amd64',version:'1'}),undefined);
  assert.equal(packageUrl({manager:'apk',distro:'alpine',version:'3.22'},{name:'busybox',arch:'aarch64',version:'1-r0'}),
    'pkg:apk/alpine/busybox@1-r0?arch=aarch64&distro=alpine-3.22');
  for(const manager of ['dnf','dnf5','zypper']){
    assert.equal(packageUrl({manager,distro:'fedora',version:'43'},{name:'lib.test.x86_64',arch:'x86_64',version:'2:1-1.fc43'}),
      'pkg:rpm/fedora/lib.test@1-1.fc43?arch=x86_64&distro=fedora-43&epoch=2');
  }
  assert.equal(packageUrl({}, {name:'foo',version:'1'}),undefined);
});

test('Linux OS, running kernel and supplier are confined to inventory and SBOM',()=>{
  const [db,ops]=fixture();
  const raw={system:{os:'Fedora Linux',version:'43',kernel:'6.17.1',arch:'x86_64',manager:'dnf',distro:'fedora'},
    updates:[],repos:[],updateState:'ok',repoState:'ok',installedPackages:{state:'ok',total:1,
      rows:[{name:'hello.noarch',installed:'1-1',arch:'noarch',vendor:'Example',maintainer:'Team <private@example.org>'}]}};
  db.prepare("UPDATE runner_inventory SET payload=? WHERE host='a'").run(JSON.stringify(normalizeInventory(raw)));
  const rows=project(db,ops,{hosts:['a'],inventory:true});
  const bom=render('/v1/sbom',rows);
  assert.deepEqual(bom.components.map(c=>c.version),['43','6.17.1','1-1']);
  assert.equal(bom.components[2].supplier.name,'Example');
  assert.match(bom.components[2].purl,/arch=noarch/);
  assert.ok(!JSON.stringify(rows).includes('private@'));
  assert.ok(!JSON.stringify(render('/v1/health',rows)).includes('Fedora'));
  assert.ok(!JSON.stringify(project(db,ops,{hosts:['a'],inventory:false})).includes('Fedora'));
  db.close();
});
