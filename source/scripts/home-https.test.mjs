import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {once} from 'node:events';
import {spawn,execFileSync} from 'node:child_process';
import {homeTransport} from '../home-https.mjs';
import http from 'node:http';
test('proxy stays HTTP; incomplete or relative TLS paths fail closed',()=>{
 assert.equal(homeTransport({},[]).create,http.createServer);
 assert.throws(()=>homeTransport({PATCHPLAN_TLS_CERT_FILE:'/cert'},['https://test']));
 assert.throws(()=>homeTransport({PATCHPLAN_TLS_CERT_FILE:'cert',PATCHPLAN_TLS_KEY_FILE:'/key'},['https://test']));
});
test('real HTTPS handshake, certificate pinning, wrong hostname and wrong key',async t=>{
 const d=mkdtempSync(join(tmpdir(),'pp-tls-'));t.after(()=>rmSync(d,{recursive:true,force:true}));
 function generate(n){
  const cert=join(d,n+'.pem'),key=join(d,n+'.key');
  execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-sha256','-nodes','-days','1','-subj','/CN=pp.test','-addext','subjectAltName=DNS:pp.test','-keyout',key,'-out',cert],{stdio:'ignore'});
  return {PATCHPLAN_TLS_CERT_FILE:cert,PATCHPLAN_TLS_KEY_FILE:key};
 }
 const a=generate('a'),b=generate('b');
 assert.throws(()=>homeTransport(a,['https://wrong.test']));
 assert.throws(()=>homeTransport(a,['http://pp.test']));
 const mixed=homeTransport({...a,PATCHPLAN_TLS_KEY_FILE:b.PATCHPLAN_TLS_KEY_FILE},['https://pp.test']);
 assert.throws(()=>mixed.create(mixed.options));
 const tls=homeTransport(a,['https://pp.test']);
 const server=tls.create(tls.options,(req,res)=>res.writeHead(req.url==='/healthz'?204:404).end());
 server.listen(0,'127.0.0.1');await once(server,'listening');t.after(()=>server.close());
 const probe=async env=>{
  const child=spawn(process.execPath,['healthcheck.mjs'],{env:{...process.env,...env,PATCHPLAN_PROBE_PORT:String(server.address().port)}});
  return (await once(child,'exit'))[0];
 };
 assert.equal(await probe(a),0);
 assert.equal(await probe(b),1);
});
