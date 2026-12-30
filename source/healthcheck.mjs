import http from 'node:http';
import https from 'node:https';
import {readFileSync} from 'node:fs';
import {X509Certificate} from 'node:crypto';
const file=process.env.PATCHPLAN_TLS_CERT_FILE;
const options={host:'127.0.0.1',port:Number(process.env.PATCHPLAN_PROBE_PORT||3000),path:'/healthz',signal:AbortSignal.timeout(3000)};
if(file){
  const pem=readFileSync(file),pin=new X509Certificate(pem).fingerprint256;
  Object.assign(options,{ca:pem,allowPartialTrustChain:true,checkServerIdentity:(_host,cert)=>
    cert.fingerprint256===pin?undefined:Error('Unexpected local certificate')});
}
(file?https:http).get(options,res=>{res.resume();process.exitCode=res.statusCode===204?0:1;})
 .on('error',()=>{process.exitCode=1;});
