import {sbom} from './sbom.mjs';
import fs from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import https from 'node:https';
import tls from 'node:tls';
import {isIP} from 'node:net';
import {lookup} from 'node:dns/promises';
import {createHash,createHmac,randomUUID,timingSafeEqual} from 'node:crypto';
import {pathToFileURL} from 'node:url';
const sha=x=>createHash('sha256').update(x).digest('hex');
const secret=name=>fs.readFileSync('/keys/'+name);
export function destination(d){
  const u=new URL(d.url);
  if(!['webhook','gelf','syslog'].includes(d.type)||u.protocol!=='https:'||u.username||u.password||u.search||u.hash||
     isIP(d.ip)!==4||/^(0|127|169\.254|22[4-9]|23\d|24\d|25\d)\./.test(d.ip)||!/^([a-z0-9-]+\.)+[a-z][a-z0-9-]*$/.test(u.hostname))
    throw Error('Invalid destination');
  return u;
}
export async function send(d,event,key,ca,check){
  const u=destination(d);
  const addresses=await Promise.race([lookup(u.hostname,{all:true,family:4}),
    new Promise((_,reject)=>setTimeout(()=>reject(Error('DNS timeout')),1000).unref())]);
  if(!addresses.length||addresses.some(a=>a.address!==d.ip)||!check())throw Error('Destination unavailable');
  const opts={host:d.ip,port:Number(u.port||443),servername:u.hostname,minVersion:'TLSv1.2',rejectUnauthorized:true,ca};
  if(d.type==='syslog')return new Promise((ok,fail)=>{
    const text='<134>1 '+new Date().toISOString()+' patchplan patchplan - event - '+JSON.stringify(event);
    const s=tls.connect(opts,()=>s.end(Buffer.byteLength(text)+' '+text,()=>{s.destroy();ok()}));
    const timeout=setTimeout(()=>s.destroy(Error('Timeout')),9000);
    s.once('close',()=>{clearTimeout(timeout);fail(Error('Closed'))});s.on('error',fail);
  });
  const body=JSON.stringify(d.type==='gelf'?{version:'1.1',host:'patchplan',short_message:event.type,_event_id:event.id,full_message:JSON.stringify(event)}:event);
  const t=String(Math.floor(Date.now()/1000));
  const signature=createHmac('sha256',key).update(t+'.'+event.id+'.'+body).digest('hex');
  await new Promise((ok,fail)=>{
    const r=https.request({...opts,agent:false,path:u.pathname,method:'POST',signal:AbortSignal.timeout(9000),
      headers:{host:u.host,'content-type':'application/json','content-length':Buffer.byteLength(body),
        'x-patchplan-id':event.id,'x-patchplan-time':t,'x-patchplan-signature':signature}},res=>{
      res.destroy();if(res.statusCode>=200&&res.statusCode<300)ok();else fail(Error('Delivery rejected'));
    });
    r.on('error',fail);r.end(body);
  });
}
export function render(path,rows){
  if(path==='/v1/health')return rows.map(({components,findings,windows,linux,inventoryStatus,applicationStatus,...rest})=>rest);
  if(path==='/v1/findings')return rows.filter(r=>r.findings).map(({id,scanStatus,scanReceived,findings})=>({id,scanStatus,scanReceived,findings}));
  if(path==='/v1/inventory')return rows.filter(r=>r.components).map(({id,received,applicationsReceived,scan,components,inventoryStatus,applicationStatus,windows,linux})=>({id,received,applicationsReceived,scan,components,inventoryStatus,applicationStatus,windows,linux}));
  if(path==='/v1/sbom')return sbom(rows);
  if(path==='/metrics')return rows.map(r=>'patchplan_reporting{host_id="'+encodeURIComponent(r.id)+'",channel="'+encodeURIComponent(r.channel)+'"} '+Number(r.contact==='Reporting')+'\n'+
    'patchplan_overdue{host_id="'+encodeURIComponent(r.id)+'",channel="'+encodeURIComponent(r.channel)+'"} '+Number(r.overdue||0)+'\n').join('');
  if(path==='/v1/checkmk')return rows.map(r=>(r.contact!=='Reporting'?2:r.overdue||['Failed','Stale','Missing'].includes(r.scan)?1:0)+' "Patchplan '+encodeURIComponent(r.id)+' '+encodeURIComponent(r.channel)+'" overdue='+Number(r.overdue||0)+' '+String(r.contact+' '+r.scan).replace(/[^a-zA-Z0-9 -]/g,'')+'\n').join('');
}
export function authorized(a,req){
  const token=req.headers.authorization||'';
  return req.method==='GET'&&req.socket.authorized===true&&req.socket.remoteAddress===a.ip&&
    req.socket.getPeerCertificate().fingerprint256===a.fingerprint&&Date.parse(a.expires)>Date.now()&&
    Array.isArray(a.paths)&&a.paths.includes(req.url)&&/^Bearer [A-Za-z0-9_-]{32,128}$/.test(token)&&
    /^[a-f0-9]{64}$/.test(a.hash)&&timingSafeEqual(Buffer.from(sha(token.slice(7))),Buffer.from(a.hash));
}
export function queue(file){
  const db=new DatabaseSync(file);
  db.exec(`PRAGMA secure_delete=ON;
    CREATE TABLE IF NOT EXISTS state(k TEXT PRIMARY KEY,v TEXT);
    CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY,host TEXT,body TEXT,created INTEGER,due INTEGER,tries INTEGER DEFAULT 0);`);
  const q=s=>db.prepare(s);
  function changed(k,v){
    if(q('SELECT v FROM state WHERE k=?').get(k)?.v===v)return false;
    q('INSERT OR REPLACE INTO state VALUES(?,?)').run(k,v);return true;
  }
  function sync(feed){
    let dropped=0;
    db.exec('BEGIN');
    try{
      if(changed('epoch',feed.epoch))db.exec("DELETE FROM events;DELETE FROM state WHERE k!='epoch'");
      const allowed=JSON.stringify(feed.rows.map(r=>r.id));
      dropped+=Number(q("DELETE FROM events WHERE created<? OR (host!='' AND host NOT IN (SELECT value FROM json_each(?)))").run(Date.now()-2592000000,allowed).changes);
      let {n,b}=q('SELECT count(*) n,coalesce(sum(length(cast(body as blob))),0) b FROM events').get();
      function add(type,row){
        const id=randomUUID(),now=Date.now(),body=JSON.stringify({id,type,at:now,row});
        const bytes=Buffer.byteLength(body);
        if(n>=10000||b+bytes>100000000||bytes>65536){dropped++;return}
        q('INSERT INTO events VALUES(?,?,?,?,?,0)').run(id,row?.id||'',body,now,now);n++;b+=bytes;
      }
      if(feed.cmd&&changed('command',feed.cmd.id)){
        if(feed.cmd.action==='retry')db.exec('UPDATE events SET tries=0,due=0 WHERE tries>=6');
        if(feed.cmd.action==='test')add('test');
      }
      for(const {received,components,findings,scanReceived,applicationsReceived,windows,linux,inventoryStatus,applicationStatus,...row} of feed.rows){
        if(findings)row.findingCount=findings.length;
        if(changed(JSON.stringify([row.id,row.channel]),sha(JSON.stringify(row))))add('health.changed',row);
      }
      db.exec('COMMIT');return dropped;
    }catch(e){db.exec('ROLLBACK');throw e}
  }
  return {sync,close:()=>db.close(),next:()=>q('SELECT * FROM events WHERE due<=? AND tries<6 ORDER BY due LIMIT 1').get(Date.now()),
    finish(e,ok){if(ok)q('DELETE FROM events WHERE id=?').run(e.id);
      else q('UPDATE events SET tries=tries+1,due=? WHERE id=?').run(Date.now()+10000*2**e.tries,e.id)},
    counts:()=>q('SELECT count(*) FILTER(WHERE tries<6) queued,count(*) FILTER(WHERE tries>=6) failed FROM events').get(),
    clear:()=>db.exec('DELETE FROM events;DELETE FROM state')};
}
function run(){
  process.umask(0o077);
  const raw=fs.readFileSync('/policy.json'),hash=sha(raw),p=JSON.parse(raw),d=p.push,a=p.reader;
  if(!a&&!d)throw Error('No integration configured');
  if(d)destination(d);
  const key=d&&d.type!=='syslog'?secret('hmac').toString().trim():null;
  if(key!==null&&key.length<32)throw Error('Short key');
  const ca=d?.privateCA?secret('destination.pem'):undefined;
  const store=queue('/state/delivery.sqlite');
  let feed,stamp,activeRequest=false,minute=0,reads=0;
  const stats={sent:0,dropped:0,apiReads:0,apiDenied:0};
  function current(){
    try{
      if(sha(fs.readFileSync('/policy.json'))!==hash)return;
      const s=fs.statSync('/exports/feed',{bigint:true});
      const tag=s.ino+'-'+s.mtimeNs;
      if(tag!==stamp){
        if(s.size>16000000n)return;
        feed=JSON.parse(fs.readFileSync('/exports/feed'));stamp=tag;
      }
      if(feed.active&&feed.hash===hash&&feed.until>Date.now()&&feed.until<=Date.now()+31000)return feed;
    }catch{}
  }
  if(a){
    const srv=https.createServer({key:secret('server.key'),cert:secret('server.pem'),ca:secret('clients.pem'),
      requestCert:true,rejectUnauthorized:true,minVersion:'TLSv1.2',maxHeaderSize:4096,handshakeTimeout:5000},(req,res)=>{
      res.setHeader('Cache-Control','no-store');res.setHeader('Connection','close');
      if(minute!==Math.floor(Date.now()/60000)){minute=Math.floor(Date.now()/60000);reads=0}
      const f=current();
      if(!f||++reads>60||!authorized(a,req)){stats.apiDenied++;res.writeHead(403);return res.end()}
      const result=render(req.url,f.rows);
      if(result===undefined){res.writeHead(404);return res.end()}
      stats.apiReads++;res.setHeader('Content-Type',typeof result==='string'?'text/plain; charset=utf-8':'application/json');
      res.end(typeof result==='string'?result:JSON.stringify(result));
    });
    srv.maxConnections=4;srv.setTimeout(10000);srv.listen(8443,'0.0.0.0');
  }
  let synced;
  async function tick(){
    if(activeRequest)return;
    const f=current();
    if(!f){if(synced!==null){store.clear();synced=null}return}
    activeRequest=true;
    try{
      if(d&&synced!==stamp){stats.dropped+=store.sync(f);synced=stamp}
      const e=d&&store.next();
      if(e){
        const check=()=>{const v=current();return v?.epoch===f.epoch&&(!e.host||v.rows.some(r=>r.id===e.host))};
        try{await send(d,JSON.parse(e.body),key,ca,check);stats.sent++;stats.lastSuccess=Date.now();store.finish(e,true);console.log(JSON.stringify({event:'delivered',id:e.id,at:stats.lastSuccess}))}
        catch{stats.lastFailure=Date.now();store.finish(e,false);console.warn(JSON.stringify({event:'delivery-failed',id:e.id,attempt:e.tries+1,at:stats.lastFailure}))}
      }
      fs.writeFileSync('/feedback/temp',JSON.stringify({...stats,...store.counts(),epoch:f.epoch,at:Date.now()}));
      fs.renameSync('/feedback/temp','/feedback/status');
    }finally{activeRequest=false}
  }
  setInterval(()=>tick().catch(()=>console.error('Integration worker failure')),500);
}
if(process.argv[1]&&pathToFileURL(process.argv[1]).href===import.meta.url)run();
