// TEST FIXTURE ONLY: create a throwaway release key and a signer wrapper for build.py.
import {mkdtempSync,writeFileSync,chmodSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
export function testReleaseKey(){
 const dir=mkdtempSync(join(tmpdir(),'pph-test-key-'));
 const signer=new URL('./test-release-signer.mjs',import.meta.url).pathname;
 const tool=join(dir,'release-sign');
 writeFileSync(tool,'#!/bin/sh\nexec "'+process.execPath+'" "'+signer+'" "$@"\n');chmodSync(tool,0o700);
 const key=join(dir,'test-release.pem');
 const [keyId,publicKey]=execFileSync(tool,['keygen',key],{encoding:'utf8'}).trim().split(' ');
 return {dir,key,keyId,publicKey,tool,env:{PATCHPLAN_RELEASE_KEY:key,PATCHPLAN_RELEASE_PUBKEY:publicKey,PATCHPLAN_RELEASE_SIGN_TOOL:tool}};
}
