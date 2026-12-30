import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {prepareDatabase} from '../database.mjs';
import {mkdtempSync,writeFileSync,rmSync,readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {catalog} from '../home-packages.mjs';
import {security,securityMode} from '../home-access.mjs';
test('Home rejects external roles and other modes',()=>{
 assert.throws(()=>securityMode('enterprise'));
 const db=prepareDatabase(new DatabaseSync(':memory:'));
 const access=security(db,{});
 for(const role of ['viewer','operator','signing',undefined])assert.throws(()=>access.authorize({role,id:'a'}));
 access.authorize({role:'admin',id:'a'});
 db.close();
});
test('Only authenticated HTTPS downloads of the three exact build artifacts',t=>{
 const dir=mkdtempSync(join(tmpdir(),'home-'));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const names=['linux-amd64','linux-arm64','windows-amd64'].map(x=>'patchplan-home-3.0.0-'+x+'.zip');
 writeFileSync(join(dir,'SHA256SUMS'),names.map(n=>{
  writeFileSync(join(dir,n),n);
  return createHash('sha256').update(n).digest('hex')+'  '+n;
 }).join('\n'));
 const launcherNames=['patchplan-home-3.0.0-linux-install.py','patchplan-home-3.0.0-windows-install.ps1'];
 writeFileSync(join(dir,'INSTALL-SHA256SUMS'),launcherNames.map(n=>{
  writeFileSync(join(dir,n),n);
  return createHash('sha256').update(n).digest('hex')+'  '+n;
 }).join('\n'));
 const entry=n=>({name:n,sha256:createHash('sha256').update(n).digest('hex'),size:Buffer.byteLength(n)});
 const writeIndex=(files,status='UNSIGNED-DEVELOPMENT',keyId='0000000000000000')=>{
  writeFileSync(join(dir,'RELEASE-STATUS'),status+'\n');
  writeFileSync(join(dir,'RELEASE-INDEX.json'),JSON.stringify({edition:'home',files:files.sort().map(entry),keyId,product:'patchplan-home',schema:'patchplan-home-release-index-v1',version:'3.0.0'}));
 };
 writeIndex([...names,...launcherNames]);
 const serve=catalog(dir,'3.0.0');
 assert.deepEqual(serve.trust.status,'UNSIGNED-DEVELOPMENT');
 const get=(name,role='admin',method='GET',origin='https://home.test',site='same-origin')=>{
  let result;
  const res={writeHead(status){result={status};return this},end(body){result.body=body}};
  serve({method,headers:{'sec-fetch-site':site}},res,'/api/home-packages/'+name,{role},origin);
  return result;
 };
 for(const name of names)assert.equal(get(name).body.toString(),name);
 const direct=(path,auth,method='GET',origin='https://home.test',channel='linux')=>{
  let result;const res={writeHead(status){result={status};return this},end(body){result.body=body}};
  serve({method,headers:{authorization:auth}},res,path,null,origin,(a,c)=>a==='Bearer allowed'&&c===channel);
  return result;
 };
 assert.equal(direct('/install/launcher/'+launcherNames[0]).status,200);
 assert.equal(direct('/install/launcher/other.py').status,403);
 assert.equal(direct('/install/release-index.json').status,200);
 assert.equal(direct('/install/release-index.sig').status,403); // unsigned build: nothing to verify
 // The served index must list exactly the served files; a signed status needs a real key ID and signature.
 writeIndex([...names,launcherNames[0]]);assert.throws(()=>catalog(dir,'3.0.0'),/index integrity/);
 writeIndex([...names,...launcherNames],'SIGNED');assert.throws(()=>catalog(dir,'3.0.0'),/index integrity/);
 writeIndex([...names,...launcherNames],'SIGNED','0123456789abcdef');assert.throws(()=>catalog(dir,'3.0.0'));
 // K-06: duplicate entries, duplicate or unknown JSON keys and non-canonical bytes are refused.
 const indexPath=join(dir,'RELEASE-INDEX.json'), entries=[...names,...launcherNames].sort().map(entry);
 const rawIndex=JSON.stringify({edition:'home',files:entries,keyId:'0000000000000000',product:'patchplan-home',schema:'patchplan-home-release-index-v1',version:'3.0.0'});
 writeFileSync(join(dir,'RELEASE-STATUS'),'UNSIGNED-DEVELOPMENT\n');
 for(const bad of [
  rawIndex.replace('"files":[','"files":['+JSON.stringify(entries[0])+','),                       // duplicate entry
  rawIndex.replace('{"edition":"home"','{"edition":"home","edition":"home"'),                      // duplicate key
  rawIndex.replace('{"edition":"home"','{"edition":"home","extra":1'),                             // unknown field
  rawIndex.replace('"files":',' "files":'),                                                         // not canonical
  rawIndex.replace(JSON.stringify(entries[0])+',',''),                                             // incomplete
 ]){writeFileSync(indexPath,bad);assert.throws(()=>catalog(dir,'3.0.0'),/index integrity/,bad.slice(0,60));}
 writeIndex([...names,...launcherNames],'SIGNED','0123456789abcdef');
 writeFileSync(join(dir,'RELEASE-INDEX.sig'),'A'.repeat(86)+'==\n');
 const signed=catalog(dir,'3.0.0');assert.equal(signed.trust.keyId,'0123456789abcdef');
 writeIndex([...names,...launcherNames]);
 assert.equal(direct('/install/package/linux/'+names[0]).status,403);
 assert.equal(direct('/install/package/linux/'+names[0],'Bearer allowed').status,200);
 assert.equal(direct('/install/package/linux/'+names[2],'Bearer allowed').status,403);
 assert.equal(direct('/install/package/linux/'+names[0],'Bearer allowed','POST').status,403);
 assert.equal(direct('/install/package/linux/'+names[0],'Bearer allowed','GET','http://test').status,403);
 assert.match(serve.commands('https://home.test').linux,/sha256sum -c/);
 const cmd=serve.commands('https://home.test').linux;
 assert.equal(spawnSync('bash',['-n'],{input:cmd}).status,0);
 const inner=cmd.split("'")[1];
 assert.equal(spawnSync('bash',['-n'],{input:inner}).status,0);
 assert.match(serve.commands('https://home.test').winget,/Get-FileHash/);
 for(const channel of ['windows-update','winget']){
  const cmd=serve.commands('https://home.test')[channel];
  assert.doesNotMatch(cmd,/[\r\n]|SkipCertificateCheck|ServerCertificateValidationCallback|;\s*(?:else|catch|finally)\b/);
  assert.match(cmd,/'SystemDefault','Tls13','Tls12'/);
  assert.match(cmd,/SecurityProtocol=\$prior/);
  assert.match(cmd,/Invoke-HomeTls -Download -Send .*Invoke-WebRequest @tlsOptions/);
  assert.ok(cmd.indexOf('Get-FileHash')<cmd.indexOf('& $p -Server'));
 }
 assert.throws(()=>serve.commands('https://host.test;evil'));

 for(const args of [['../secret'],['SHA256SUMS'],[names[0],'viewer'],[names[0],'admin','POST'],[names[0],'admin','GET','http://test'],[names[0],'admin','GET','https://home.test','cross-site']])assert.equal(get(...args).status,403);
 writeFileSync(join(dir,names[0]),'changed');
 assert.equal(get(names[0]).body.toString(),names[0]);
 assert.throws(()=>catalog(dir,'3.0.0'),/integrity/);
});
import {check,hashTree} from './image-integrity.mjs';
test('Changed and injected application files fail the image check',t=>{
 const dir=mkdtempSync(join(tmpdir(),'tree-'));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const file=join(dir,'server.mjs');
 writeFileSync(file,'original');
 writeFileSync(join(dir,'.image-sha256'),hashTree(dir));
 check(dir);
 writeFileSync(file,'changed');assert.throws(()=>check(dir),/differs/);
 writeFileSync(file,'original');writeFileSync(join(dir,'extra'),'new');assert.throws(()=>check(dir),/differs/);
});
