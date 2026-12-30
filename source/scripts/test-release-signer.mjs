// TEST FIXTURE ONLY. Mimics tools/release-sign (pubkey/sign/keygen) with Node's Ed25519 so
// package tests can produce signed builds without the Go toolchain. Keys are generated per
// test run in a temporary directory; no key is stored in the repository.
import {createPrivateKey,createPublicKey,sign,generateKeyPairSync,createHash} from 'node:crypto';
import {readFileSync,writeFileSync,chmodSync} from 'node:fs';
const [cmd,keyPath]=process.argv.slice(2);
const raw=key=>Buffer.from(createPublicKey(key).export({format:'jwk'}).x,'base64url');
const line=pub=>createHash('sha256').update(pub).digest('hex').slice(0,16)+' '+pub.toString('base64');
if(cmd==='keygen'){
 const {privateKey}=generateKeyPairSync('ed25519');
 writeFileSync(keyPath,privateKey.export({format:'pem',type:'pkcs8'}),{flag:'wx',mode:0o600});chmodSync(keyPath,0o600);
 console.log(line(raw(privateKey)));
}else if(cmd==='pubkey'){
 console.log(line(raw(createPrivateKey(readFileSync(keyPath)))));
}else if(cmd==='sign'){
 const data=readFileSync(0);
 console.log(sign(null,data,createPrivateKey(readFileSync(keyPath))).toString('base64'));
}else{console.error('usage: keygen|pubkey|sign KEY');process.exit(2)}
