import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:https';
import {once} from 'node:events';
import {execFile,execFileSync} from 'node:child_process';
import {promisify} from 'node:util';
import {mkdtempSync,readFileSync,writeFileSync,rmSync,readdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {catalog} from '../home-packages.mjs';
import {testReleaseKey} from './test-release-key.mjs';
import {homedir} from 'node:os';

test('Home HTTPS command checks launcher, target and channel before extraction',async t=>{
 const dir=mkdtempSync(join(tmpdir(),'home-tls-'));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const file=n=>join(dir,n);
 const version=JSON.parse(readFileSync('package.json')).agentVersion;
 for(const n of ['guard-linux-amd64','guard-linux-arm64','guard-windows-amd64','patchplan-agent-linux-amd64','patchplan-agent-linux-arm64','patchplan-windows-inventory.exe'])writeFileSync(file(n),'fixture '+n);
 // Signed with a throwaway fixture key; a second fixture key plays a server that signs its own build.
 const owner=testReleaseKey(),attacker=testReleaseKey();
 t.after(()=>{rmSync(owner.dir,{recursive:true,force:true});rmSync(attacker.dir,{recursive:true,force:true})});
 execFileSync('python3',['packaging/build.py',process.cwd(),dir,file('packages')],{env:{...process.env,...owner.env}});
 execFileSync('python3',['packaging/build.py',process.cwd(),dir,file('evil')],{env:{...process.env,...attacker.env}});
 const stageBase=mkdtempSync(join(homedir(),'.pph-stage-'));
 t.after(()=>rmSync(stageBase,{recursive:true,force:true}));
 const serve=catalog(file('packages'),version);
 assert.equal(serve.trust.status,'SIGNED');
 assert.equal(serve.trust.keyId,owner.keyId);
 execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1','-keyout',file('key'),'-out',file('cert')],{stdio:'ignore'});
 let origin, corrupt=false;
 const requests=[];
 const server=createServer({key:readFileSync(file('key')),cert:readFileSync(file('cert'))},(req,res)=>{
   requests.push(req.url);
   if(corrupt){res.writeHead(200).end('raise RuntimeError("unverified")');return}
   serve(req,res,req.url,null,origin,(auth,channel)=>channel==='linux'&&auth==='Bearer home-'+'a'.repeat(64));
 });
 server.listen(0,'127.0.0.1');
 await once(server,'listening');
 t.after(()=>server.close());
 origin='https://127.0.0.1:'+server.address().port;
 const env={...process.env,CURL_CA_BUNDLE:file('cert'),SSL_CERT_FILE:file('cert'),NO_PROXY:'127.0.0.1',no_proxy:'127.0.0.1'};
 // Use an unprivileged stage. Keep the actual command's curl, checksum and cleanup.
 // Substitute a probe for the final privileged invocation so setup never runs.
 const command=serve.commands(origin).linux.replace(/^sudo /,'').replace('/root/patchplan-home.',dir+'/patchplan-home.').replace('python3 -I "$d/installer.py" "$1"','cp "$d/installer.py" "'+file('verified.py')+'"');
 const run=promisify(execFile);
 await run('bash',['-c',command],{env});
 assert.equal(readdirSync(dir).some(x=>x.startsWith('patchplan-home.')),false);
 const probe=`import os,runpy,sys,pathlib,tempfile
L=runpy.run_path(sys.argv[1])
base=sys.argv[3]
try: L['download'](sys.argv[2],'linux-amd64','home-'+'b'*64)
except ValueError as e: assert '403' in str(e)
else: raise AssertionError('bad credentials accepted')
data=L['download'](sys.argv[2],'linux-amd64','home-'+'a'*64)
d=L['stage'](data,pathlib.Path(tempfile.mkdtemp(dir=base)),'linux-amd64','install')
assert (d/'setup.sh').is_file()
assert (d/'patchplan-agent-linux-amd64').read_bytes()==b'fixture patchplan-agent-linux-amd64'
# A server that builds and signs its own package (own key, consistent hashes) is rejected
# before any package code exists on disk outside the private staging directory.
evil=open(sys.argv[4],'rb').read()
try: L['stage'](evil,pathlib.Path(tempfile.mkdtemp(dir=base)),'linux-amd64','install')
except ValueError as e: assert 'signature' in str(e), e
else: raise AssertionError('foreign-key package accepted')
try: L['stage'](data,pathlib.Path(tempfile.mkdtemp(dir=base)),'linux-arm64','install')
except ValueError as e: assert 'platform' in str(e), e
else: raise AssertionError('wrong architecture accepted')`;
 await run('python3',['-I','-c',probe,file('verified.py'),origin,stageBase,file('evil/patchplan-home-'+version+'-linux-amd64.zip')],{env});
 assert.equal(requests.length,3);
 assert.ok(requests.every(path=>!path.includes('home-'+'a'.repeat(64))));
 rmSync(file('verified.py'));
 corrupt=true;
 await assert.rejects(run('bash',['-c',command],{env}),e=>/FAILED/.test(e.stdout));
 assert.ok(!readdirSync(dir).includes('verified.py'));
 assert.ok(!readdirSync(dir).some(x=>x.startsWith('patchplan-home.')));
});
