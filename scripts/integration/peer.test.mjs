// Peers of the integration service for scripts/integration/runtime.test.py. Runs inside containers
// of the image under test, with synthetic data only. Never part of an image.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import https from 'node:https';
import tls from 'node:tls';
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
  }).listen(6514,()=>say({ready:true}));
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

await ({producer,receiver,client,connections,stored,limits}[process.argv[2]])();
