import http from 'node:http';
import https from 'node:https';
import {readFileSync} from 'node:fs';
import {isAbsolute} from 'node:path';
import {X509Certificate} from 'node:crypto';
import {isIP} from 'node:net';

export function homeTransport(env,origins) {
  const certPath=env.PATCHPLAN_TLS_CERT_FILE,keyPath=env.PATCHPLAN_TLS_KEY_FILE;
  if (!certPath && !keyPath) return {create:http.createServer,options:{},tls:false};
  if (!certPath || !keyPath || !isAbsolute(certPath) || !isAbsolute(keyPath))
    throw Error('Direct TLS requires Home and both absolute certificate and key paths');
  if (!origins.length || env.PATCHPLAN_HOME_ALLOW_HTTP==='true') throw Error('Direct TLS requires a configured HTTPS origin');
  const cert=readFileSync(certPath),key=readFileSync(keyPath);
  const x=new X509Certificate(cert);
  if (!(Date.parse(x.validFrom)<=Date.now() && Date.now()<Date.parse(x.validTo))) throw Error('TLS certificate is not currently valid');
  for(const origin of origins) {
    const url=new URL(origin),host=url.hostname.replace(/^\[|\]$/g,'');
    if(url.protocol!=='https:' || !(isIP(host)?x.checkIP(host):x.checkHost(host)))
      throw Error('Direct TLS certificate must cover every configured HTTPS origin');
  }
  return {create:https.createServer,options:{cert,key,minVersion:'TLSv1.2'},tls:true};
}
