// Peers of the integration service for scripts/integration/runtime.test.py. Runs inside containers
// of the image under test, with synthetic data only. Never part of an image.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import https from 'node:https';
import tls from 'node:tls';
import net from 'node:net';
import http from 'node:http';
import {lookup} from 'node:dns/promises';
import {createInterface} from 'node:readline';
import {DatabaseSync} from 'node:sqlite';

const say=x=>console.log(JSON.stringify(x));

// The server's side: the real export code with a synthetic database, one command per line.
async function producer(){
  const {bridge}=await import('/src/integration-export.mjs');
  const db=new DatabaseSync(':memory:'),now=Date.now();
  db.exec('CREATE TABLE rollout_workspace(id,payload);CREATE TABLE runner_inventory(host,channel,payload);CREATE TABLE trivy_scan(host,result,received)');
  const all=[{id:'host-a',team:'ok'},{id:'host-b',team:'ok'},{id:'host-c',team:'other'},{id:'host-d',team:'ok'}];
  const put=hosts=>{db.exec('DELETE FROM rollout_workspace');db.prepare('INSERT INTO rollout_workspace VALUES(1,?)').run(JSON.stringify({hosts,token:'PRIVATE-WORKSPACE'}))};
  put(all);
  db.prepare('INSERT INTO runner_inventory VALUES(?,?,?)').run('host-a','linux',JSON.stringify({token:'PRIVATE-TOKEN',
    system:{os:'Alpine Linux',distro:'alpine',version:'3.25',kernel:'6.18.1',arch:'x86_64',manager:'apk'},
    installedPackages:{state:'ok',rows:[{name:'example',installed:'1.2-r3',arch:'x86_64',maintainer:'Team <PRIVATE@example.test>',secret:'PRIVATE-ROW'}]}}));
  db.prepare('INSERT INTO runner_inventory VALUES(?,?,?)').run('host-b','windows-update',JSON.stringify({
    system:{os:'Windows Server 2025'},installedPackages:{state:'ok',rows:[{name:'KB1',installed:'1'}]}}));
  db.prepare('INSERT INTO trivy_scan VALUES(?,?,?)').run('host-a',JSON.stringify({status:'completed',
    findings:[{id:'CVE-2000-1',package:'example',severity:'HIGH',description:'PRIVATE-DESCRIPTION'}]}),now);
  let contact='Reporting';
  const ops={health:()=>all.map(({id},i)=>({id,name:'PRIVATE-NAME-'+id,channel:i===1?'windows-update':'linux',contact:i?'Reporting':contact,
    scan:'Current',job:'None',offers:1,overdue:i,packages:1,received:now,password:'PRIVATE-PASSWORD'}))};
  const b=bridge(db,ops);say({info:b.info()});
  createInterface({input:process.stdin}).on('line',line=>{
    const [command,value]=line.split(' ');let error;
    try{
      if(command==='hosts')put(all.filter(h=>value.split(',').includes(h.id)));
      else if(command==='contact')contact=value;
      else if(command!=='info')b.act(command);
    }catch(e){error=e.message}
    say({command,error,info:b.info()});
  });
}

// Destinations with real TLS. The path decides how a webhook or GELF request is answered.
function receiver(){
  const read=name=>fs.readFileSync('/certs/'+name);
  let failures=Number(process.argv[3]||0);
  const serve=(name,port)=>https.createServer({key:read(name+'.key'),cert:read(name+'.pem')},(req,res)=>{
    const body=[];req.on('data',x=>body.push(x));
    req.on('end',()=>{
      const status=req.url==='/refuse'||(req.url==='/later'&&failures-->0)?500:204;
      say({port,method:req.method,url:req.url,headers:req.headers,body:Buffer.concat(body).toString(),status,at:Date.now()});
      if(req.url!=='/hang')res.writeHead(status).end();
    });
  }).on('tlsClientError',e=>say({port,tls:e.code||e.message})).listen(port);
  serve('receiver',9443);serve('foreign',9444);serve('othername',9445);
  tls.createServer({key:read('receiver.key'),cert:read('receiver.pem')},socket=>{
    const body=[];socket.on('data',x=>body.push(x));socket.on('error',()=>{});
    socket.on('end',()=>{say({port:6514,frame:Buffer.concat(body).toString()});socket.end()});
  }).listen(6514);
  // Destinations that offer nothing newer than TLS 1.1, and one that accepts a connection and is silent.
  const old={key:read('receiver.key'),cert:read('receiver.pem'),minVersion:'TLSv1',maxVersion:'TLSv1.1',ciphers:'DEFAULT@SECLEVEL=0'};
  https.createServer(old,(req,res)=>{req.resume();say({port:9446,body:'over '+req.socket.getProtocol()});res.writeHead(204).end()}).on('tlsClientError',()=>say({port:9446,refused:true})).listen(9446);
  tls.createServer(old,socket=>{socket.on('error',()=>{});say({port:6515,body:'over '+socket.getProtocol()})}).on('tlsClientError',()=>say({port:6515,refused:true})).listen(6515);
  net.createServer(socket=>{socket.on('error',()=>{});socket.resume();say({port:9447,silent:true,at:Date.now()})}).listen(9447,()=>say({ready:true}));
}

// What a client that accepts old TLS versions reaches at each address: the version, or the error.
async function versions(){
  const read=name=>fs.readFileSync('/certs/'+name),out={};
  const connect=(host,port,version)=>new Promise(done=>{
    const s=tls.connect({host,port,minVersion:version,maxVersion:version,ciphers:'DEFAULT@SECLEVEL=0',rejectUnauthorized:false,key:read('client.key'),cert:read('client.pem')},()=>{done(s.getProtocol());s.destroy()});
    s.on('error',e=>done(e.code||e.message));s.setTimeout(8000,()=>{done('timeout');s.destroy()});
  });
  for(const address of process.argv.slice(3)){
    const [host,port]=address.split(':');out[address]={};
    for(const version of ['TLSv1','TLSv1.1','TLSv1.2','TLSv1.3'])out[address][version]=await connect(host,Number(port),version);
  }
  say(out);
}

// Clients that stop in the middle: how long the service keeps them, and that it answers nothing.
async function stalled(){
  const host=process.argv[3],certs={key:fs.readFileSync('/certs/client.key'),cert:fs.readFileSync('/certs/client.pem')};
  const watch=(socket,event,text)=>new Promise(done=>{
    let began,answer='';socket.on('error',()=>{});socket.on('data',x=>answer+=x);
    socket.on(event,()=>{began=Date.now();if(text)socket.write(text)});
    socket.on('close',()=>done({ms:began?Date.now()-began:-1,answer}));
    setTimeout(()=>{done({ms:-2,answer});socket.destroy()},25000).unref();
  });
  const secure=()=>tls.connect({host,port:8443,servername:'integrations.example.test',ca:fs.readFileSync('/certs/ca.pem'),...certs});
  const [handshake,silent,partial]=await Promise.all([watch(net.connect(8443,host),'connect'),watch(secure(),'secureConnect'),
    watch(secure(),'secureConnect','GET /v1/health HTTP/1.1\r\nHost: integrations.example.test\r\n')]);
  say({handshake,silent,partial});
}

// The way out of the network that this container has or shares. The addresses are for documentation
// only (RFC 5737) and .invalid never exists (RFC 6761): nothing answers even without isolation.
async function outside(){
  const route=fs.readFileSync('/proc/net/route','utf8').split('\n').some(line=>line.split('\t')[1]==='00000000');
  const connect=route?'not tried':await new Promise(done=>{const s=net.connect(443,'192.0.2.1',()=>done('connected'));s.on('error',e=>done(e.code));s.setTimeout(5000,()=>{done('timeout');s.destroy()})});
  const name=route?'not tried':await Promise.race([lookup('outside.invalid').then(()=>'resolved',()=>'unknown'),new Promise(done=>setTimeout(done,8000,'unknown'))]);
  say({route,connect,name});process.exit(0);
}

// The HTTPS proxy in front of the server: one request per line, with the header that such a proxy adds.
function proxy(){
  const [host,origin]=process.argv.slice(3);
  createInterface({input:process.stdin}).on('line',line=>{
    const {method,path,headers,body}=JSON.parse(line);
    const req=http.request({host,port:3000,method,path,agent:false,timeout:15000,headers:{host:new URL(origin).host,'x-forwarded-proto':'https',...headers}},res=>{
      const out=[];res.on('data',x=>out.push(x));res.on('end',()=>say({status:res.statusCode,cookie:res.headers['set-cookie']?.[0].split(';')[0],body:Buffer.concat(out).toString()}));
    });
    req.on('timeout',()=>req.destroy(Error('timeout')));req.on('error',e=>say({error:e.code||e.message}));req.end(body);
  });
  say({ready:true});
}

async function client(){
  const {host,requests}=JSON.parse(process.argv[3]);
  const one=r=>new Promise(done=>{
    const tlsFiles=r.cert?{key:fs.readFileSync(`/certs/${r.cert}.key`),cert:fs.readFileSync(`/certs/${r.cert}.pem`)}:{};
    const req=https.request({host,port:8443,servername:'integrations.example.test',ca:fs.readFileSync('/certs/ca.pem'),agent:false,...tlsFiles,
      method:r.method||'GET',path:r.path,headers:r.token?{authorization:'Bearer '+r.token}:{},timeout:8000,maxVersion:r.tls||'TLSv1.3',minVersion:r.tls||'TLSv1.2'},res=>{
      const body=[];res.on('data',x=>body.push(x));
      res.on('end',()=>done({status:res.statusCode,type:res.headers['content-type'],cache:res.headers['cache-control'],connection:res.headers.connection,body:Buffer.concat(body).toString()}));
      res.on('error',e=>done({error:e.code||e.message}));
    });
    req.on('timeout',()=>req.destroy(Error('timeout')));req.on('error',e=>done({error:e.code||e.message}));req.end();
  });
  const out=[];for(const r of requests)out.push(await one(r));say(out);
}

// More connections than the service accepts: the surplus is closed, the others stay open.
async function connections(){
  const sockets=[],certs={key:fs.readFileSync('/certs/client.key'),cert:fs.readFileSync('/certs/client.pem')};
  for(let i=0;i<8;i++)sockets.push(await new Promise(done=>{
    const s=tls.connect({host:process.argv[3],port:8443,servername:'integrations.example.test',ca:fs.readFileSync('/certs/ca.pem'),...certs},()=>done({s,open:true}));
    s.on('error',()=>done({s,open:false}));s.on('close',()=>done({s,open:false}));
  }));
  say({open:sockets.filter(x=>x.open).length,refused:sockets.filter(x=>!x.open).length});process.exit(0);
}

// Reads the stored queue while the service is stopped; "due" lets the next attempt start at once.
function stored(){
  const db=new DatabaseSync('/state/delivery.sqlite');
  const events=db.prepare('SELECT id,host,created,due,tries FROM events ORDER BY created,id').all();
  if(process.argv[3]==='due')db.exec('UPDATE events SET due=0');
  say({events,mode:(fs.statSync('/state/delivery.sqlite').mode&0o777).toString(8),
    owner:fs.statSync('/state/delivery.sqlite').uid});db.close();
}

// The limits of the queue, with the module that is in the image.
async function limits(){
  const {queue}=await import('/app/service.mjs');
  const row=(id,extra={})=>({id:'h'+id,channel:'linux',...extra});
  let q=queue(':memory:');
  const dropped=q.sync({epoch:'1',rows:Array.from({length:10025},(_,i)=>row(i))});
  assert.equal(dropped,25);assert.equal(q.counts().queued,10000);q.close();
  q=queue(':memory:');assert.equal(q.sync({epoch:'1',rows:[row(1,{job:'x'.repeat(65536)}),row(2)]}),1);assert.equal(q.counts().queued,1);q.close();
  q=queue(':memory:');assert.equal(q.sync({epoch:'1',rows:Array.from({length:1700},(_,i)=>row(i,{job:'x'.repeat(60000)}))})>0,true);
  const bytes=q.counts().queued*60000;assert.ok(bytes<=100000000&&bytes>99000000);q.close();
  q=queue('/state/age.sqlite');q.sync({epoch:'1',rows:[row(1)]});
  const db=new DatabaseSync('/state/age.sqlite');db.prepare('UPDATE events SET created=?').run(Date.now()-2592000000-1000);db.close();
  assert.equal(q.sync({epoch:'1',rows:[row(1)]}),1);assert.equal(q.counts().queued,0);q.close();
  say({count:10000,event:65536,total:100000000,days:30});
}

await ({producer,receiver,client,connections,versions,stalled,outside,proxy,stored,limits}[process.argv[2]])();
