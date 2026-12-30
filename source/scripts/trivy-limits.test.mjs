// K-07: the Trivy report is limited while it is written, failures are diagnosed and temporary
// files are removed. The "scanner" is a Node script standing in for Trivy.
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,statSync,rmSync,chmodSync,readdirSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runScanner,scanFailure,scanPackageEvidence} from '../trivy-central.mjs';

const fake=(dir,body)=>{const f=join(dir,'fake.mjs');writeFileSync(f,body);return [process.execPath,[f]];};

test('an oversized report is stopped while it is written, not after',async t=>{
 const dir=mkdtempSync(join(tmpdir(),'trivy-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 // Would write 64 MiB; the limit is 1 MiB.
 const [bin,args]=fake(dir,"const b=Buffer.alloc(65536,120);let n=0;function w(){while(n<1024){n++;if(!process.stdout.write(b))return process.stdout.once('drain',w);}}w();");
 const started=Date.now();
 await assert.rejects(runScanner(bin,args,{},join(dir,'report.json'),1<<20),e=>e.code==='TRIVY_REPORT_TOO_LARGE');
 assert.ok(statSync(join(dir,'report.json')).size<=1<<20,'no byte beyond the limit is kept');
 assert.ok(Date.now()-started<20000,'the scanner is stopped promptly');
 assert.match(scanFailure({code:'TRIVY_REPORT_TOO_LARGE'}),/stopped while writing/);
});
test('a report within the limit is complete; scanner failures keep their diagnostics',async t=>{
 const dir=mkdtempSync(join(tmpdir(),'trivy-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const [bin,args]=fake(dir,"process.stdout.write(JSON.stringify({Results:[]}));process.stderr.write('ok');");
 assert.equal(await runScanner(bin,args,{},join(dir,'a.json'),1<<20),'ok');
 assert.equal(statSync(join(dir,'a.json')).size,JSON.stringify({Results:[]}).length);
 const [bad,badArgs]=fake(dir,"process.stderr.write('write /cache/db: no space left on device');process.exit(1);");
 const error=await runScanner(bad,badArgs,{},join(dir,'b.json')).catch(e=>e);
 assert.equal(error.code,1);
 assert.match(scanFailure(error),/ran out of space/);
 assert.match(scanFailure({code:'ENOSPC'}),/ran out of space/);
});
test('a failed scan returns a failed result, removes its work files and does not throw',async t=>{
 const dir=mkdtempSync(join(tmpdir(),'trivy-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const [bin,args]=fake(dir,"process.stderr.write('boom');process.exit(3);");
 const script=join(dir,'trivy');writeFileSync(script,'#!/bin/sh\nexec "'+bin+'" "'+args[0]+'" "$@"\n');chmodSync(script,0o755);
 const cache=join(dir,'cache');
 const packages=[['bash','5.2-1','amd64','bash','5.2','1','0']];
 const ca=join(dir,'ca.pem');writeFileSync(ca,'');
 const result=await scanPackageEvidence({distro:'debian',release:'12',arch:'amd64',state:'ok',packages},script,cache,{publicCA:ca});
 assert.equal(result.status,'failed');
 assert.match(result.reason,/exit code 3/);
 assert.deepEqual(existsSync(cache)?readdirSync(cache).filter(n=>n.startsWith('work-')):[],[],'temporary work directory removed');
});
