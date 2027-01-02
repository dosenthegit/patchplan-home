import {scheduler} from '../schedule.mjs';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {prepareDatabase} from '../database.mjs';
import {createServer} from 'node:net';
import {once} from 'node:events';
import nodemailer from 'nodemailer';
import {reports} from '../reports.mjs';
import {defaults,validateSettings} from '../operations.mjs';
import {service} from '../backup.mjs';

function database(t){
  const db=new DatabaseSync(':memory:');
  t.after(()=>db.close());
  prepareDatabase(db);
  scheduler(db,Date.now);
  return db;
}
function fixture(t,settings={},requireTls=false,db=database(t)){
  const env={PATCHPLAN_SMTP_HOST:'127.0.0.1',PATCHPLAN_SMTP_FROM:'alerts@example.com',...settings};
  return reports(db,()=>({serverTime:Date.now(),details:[]}),env,Date.now,{requireTls});
}
async function mailServer(t){
  const messages=[],envelopes=[],refuse=new Set();
  const server=createServer(socket=>{
    socket.write('220 localhost ESMTP\r\n');
    let buf='',message=null,to=[];
    socket.on('data',chunk=>{
      buf+=chunk;
      while(buf.includes('\r\n')){
        const i=buf.indexOf('\r\n'),line=buf.slice(0,i);
        buf=buf.slice(i+2);
        if(message!==null){
          if(line!=='.'){message+=line+'\n';continue;}
          messages.push(message);envelopes.push(to);message=null;
        }else if(line==='DATA'){message='';socket.write('354 Continue\r\n');continue;}
        else if(line.startsWith('MAIL FROM:'))to=[];
        else if(line.startsWith('RCPT TO:')){
          const address=/<(.*)>/.exec(line)[1];
          if(refuse.has(address)){socket.write('550 No such mailbox\r\n');continue;}
          to.push(address);
        }
        else if(line==='QUIT'){socket.end('221 Bye\r\n');return;}
        socket.write('250 OK\r\n');
      }
    });
  });
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  t.after(()=>server.close());
  return {messages,envelopes,refuse,port:server.address().port};
}
test('SMTP defaults, inline display name and explicit precedence',t=>{
  assert.equal(fixture(t).smtpInfo.name,'Patchplan');
  const inline={PATCHPLAN_SMTP_FROM:'IT Support <alerts@example.com>'};
  assert.equal(fixture(t,inline).smtpInfo.name,'IT Support');
  const v=fixture(t,{...inline,PATCHPLAN_SMTP_FROM_NAME:'Drift',PATCHPLAN_SMTP_MODE:'TLS'}).smtpInfo;
  assert.equal(v.name,'Drift');
  assert.equal(v.from,'alerts@example.com');
  assert.equal(v.port,465);
});
test('SMTP diagnostics do not leak credentials or accept header injection',t=>{
  for(const [key,value] of Object.entries({FROM:'a@example.org, b@example.org',FROM_NAME:'X\r\nBcc: x@example.org',PASSWORD_FILE:'/missing/test-secret',PASSWORD:'test-secret',USER:'test-secret',MODE:'plain',PORT:'65536'})){
    const info=fixture(t,{['PATCHPLAN_SMTP_'+key]:value},true).smtpInfo;
    assert.ok(!info.configured&&info.error,key);
    assert.ok(!JSON.stringify(info).includes('test-secret'));
  }
});
test('SMTP test and alerts use the same display name, with one test recipient and rate limiting',async t=>{
  const {messages,port}=await mailServer(t);
  const r=fixture(t,{PATCHPLAN_SMTP_PORT:port,PATCHPLAN_SMTP_MODE:'plain',PATCHPLAN_SMTP_FROM:'IT Support <alerts@example.com>'});
  const send=to=>r.api('/api/reports/test-email','POST',{to});
  await assert.rejects(send('a@example.org,b@example.org'),/one valid/);
  assert.match((await send('a@example.org')).message,/accepted/);
  await assert.rejects(send('a@example.org'),e=>e.status===429);
  await r.notify(['b@example.org'],'test');
  assert.equal(messages.length,2);
  for(const m of messages)assert.match(m,/^From: IT Support <alerts@example.com>$/m);
});
test('An address that the mail library would leave out is refused where it is entered',async t=>{
  const r=fixture(t),refused='.ops@example.com',usable=['ops@example.com','o.p.s+x@example.com'];
  const save=recipients=>r.api('/api/reports','POST',{name:'Weekly',recipients});
  await assert.rejects(save([usable[0],refused]),/valid email addresses/);
  await assert.rejects(r.api('/api/reports/test-email','POST',{to:refused}),/one valid/);
  assert.ok(!fixture(t,{PATCHPLAN_SMTP_FROM:refused}).smtpInfo.configured);
  assert.ok(!validateSettings({...defaults,alerts:usable[0]+', '+refused}));
  assert.ok((await save(usable)).id);
  assert.ok(validateSettings({...defaults,alerts:usable.join(', ')}));
});
test('A report that did not go to every recipient is never recorded as sent',async t=>{
  const db=database(t),{messages,port}=await mailServer(t);
  const r=fixture(t,{PATCHPLAN_SMTP_PORT:port,PATCHPLAN_SMTP_MODE:'plain'},false,db);
  const {id}=await r.api('/api/reports','POST',{name:'Weekly',recipients:['a@example.org','b@example.org']});
  const send=()=>r.api('/api/reports/send','POST',{id,revision:db.prepare('SELECT revision FROM report_definition WHERE id=?').get(id).revision});
  assert.deepEqual({...await send()},{status:'sent',detail:'Accepted by the SMTP server for 2 recipient(s).'});
  // Saved before the address was refused.
  db.prepare('UPDATE report_definition SET recipients=? WHERE id=?').run('["a@example.org",".b@example.org"]',id);
  const result=await send();
  assert.equal(result.status,'partial');
  assert.match(result.detail,/^1 accepted, 1 rejected/);
  assert.equal(messages.length,2);
});
// The alerts of the server with its own mail code, a real SMTP dialogue and the real table; only the hosts and the
// time are given. minute() is one tick a minute later and returns the recipients of every message of that minute.
async function alerting(t,to){
  const mail=await mailServer(t),db=database(t),hosts=new Set(['one']);
  t.mock.timers.enable({apis:['Date'],now:Date.parse('2026-12-01T10:00:00Z')});
  const reporting=fixture(t,{PATCHPLAN_SMTP_PORT:mail.port,PATCHPLAN_SMTP_MODE:'plain'},false,db);
  const schedule={rebootRequiredHosts:()=>[],ops:{events:{since:()=>[],of:()=>[],unknown:()=>[],now:()=>Date.now()},settings:()=>({...defaults,backupHours:0,alerts:a.to}),
    health:()=>[...hosts].map(id=>({id,name:id,channel:'linux',contact:'Offline'}))}};
  const a={...mail,db,hosts,to,reporting,mono:0,restart(){a.service=service(db,'/nonexistent',schedule,a.reporting,{monotonic:()=>a.mono});},
    state:()=>JSON.parse(db.prepare("SELECT value FROM ops_state WHERE key='alerts'").get().value),
    async minute(){
      t.mock.timers.tick(60000);a.mono+=60000;
      const before=mail.envelopes.length;
      a.service.tick();
      await a.service.stop();
      const {mailError,lastMail}=a.service.status();
      return {sent:mail.envelopes.slice(before).map(e=>[...e].sort()),failed:Boolean(mailError),last:lastMail,now:Date.now()};
    }};
  a.restart();
  return a;
}
const sentAndFailed=({sent,failed})=>({sent,failed}),quiet={sent:[],failed:false};
test('Alerts go once to every recipient, and again when a problem comes back',async t=>{
  // The same mailbox twice, a domain in capitals and a local part that the mail library reports in quotes.
  const a=await alerting(t,'ops@example.org, ops@EXAMPLE.org,First.Last+x@Example.org , a..b@example.org');
  const all=['"a..b"@example.org','First.Last+x@example.org','ops@example.org'];
  const first=await a.minute();
  assert.deepEqual(first,{sent:[all],failed:false,last:first.now,now:first.now});
  assert.deepEqual(Object.keys(a.state()),['to','keys','at','jobs']);
  assert.deepEqual(sentAndFailed(await a.minute()),quiet);
  a.restart();
  assert.deepEqual(sentAndFailed(await a.minute()),quiet);
  a.hosts.add('two');
  assert.deepEqual(sentAndFailed(await a.minute()),{sent:[all],failed:false});
  assert.match(a.messages.at(-1),/two · linux · Offline|two =C2=B7 linux/);
  assert.doesNotMatch(a.messages.at(-1),/one/);
  a.hosts.clear();
  assert.deepEqual(sentAndFailed(await a.minute()),quiet);
  a.hosts.add('one');
  assert.deepEqual(sentAndFailed(await a.minute()),{sent:[all],failed:false});
});
test('A saved recipient that cannot be used is a visible failure and costs the others neither alerts nor copies',async t=>{
  const a=await alerting(t,'ok@example.org, .legacy@example.org');
  assert.deepEqual(await a.minute(),{sent:[['ok@example.org']],failed:true,last:undefined,now:Date.now()});
  a.restart();
  assert.deepEqual(await a.minute(),{sent:[],failed:true,last:undefined,now:Date.now()});
  a.to='ok@example.org, legacy@example.org';
  const corrected=await a.minute();
  assert.deepEqual(corrected,{sent:[['legacy@example.org']],failed:false,last:corrected.now,now:corrected.now});
  assert.deepEqual(sentAndFailed(await a.minute()),quiet);
  // The state of the version before: complete for all, though one address was left out. No second copy, no silence.
  a.to='ok@example.org, .legacy@example.org';
  const {keys}=a.state(),at=Date.now()-1000;
  a.db.prepare("UPDATE ops_state SET value=? WHERE key='alerts'").run(JSON.stringify({to:a.to,keys,at}));
  assert.deepEqual(await a.minute(),{sent:[],failed:true,last:at,now:Date.now()});
  a.to='.legacy@example.org';
  assert.deepEqual(sentAndFailed(await a.minute()),{sent:[],failed:true});
});
test('A recipient that the SMTP server refuses is tried again alone until it is accepted',async t=>{
  const a=await alerting(t,'a@example.org,b@example.org');
  a.refuse.add('b@example.org');
  assert.deepEqual(await a.minute(),{sent:[['a@example.org']],failed:true,last:undefined,now:Date.now()});
  a.restart();
  assert.deepEqual(sentAndFailed(await a.minute()),{sent:[],failed:true});
  a.hosts.add('two');
  assert.deepEqual(sentAndFailed(await a.minute()),{sent:[['a@example.org']],failed:true});
  a.refuse.clear();
  const accepted=await a.minute();
  assert.deepEqual(accepted,{sent:[['b@example.org']],failed:false,last:accepted.now,now:accepted.now});
  assert.match(a.messages.at(-1),/one[^]*two/);
  assert.deepEqual(sentAndFailed(await a.minute()),quiet);
  // Nobody is accepted: nothing counts as sent and the last complete delivery stays.
  a.refuse.add('a@example.org').add('b@example.org');
  a.hosts.add('three');
  assert.deepEqual(await a.minute(),{sent:[],failed:true,last:accepted.now,now:Date.now()});
  a.refuse.clear();
  assert.deepEqual(sentAndFailed(await a.minute()),{sent:[['a@example.org','b@example.org']],failed:false});
  // STUB of the mail library, not its own answer: recipients left out without a rejection, and no list at all.
  for(const [name,result,missing] of [['four',{accepted:['a@example.org'],rejected:[]},['b@example.org']],['five',{},['a@example.org','b@example.org']]]){
    const stub=t.mock.method(nodemailer,'createTransport',()=>({sendMail:async()=>result}));
    a.reporting=fixture(t,{},false,a.db);
    stub.mock.restore();
    a.hosts.clear();
    a.hosts.add(name);
    a.restart();
    assert.equal((await a.minute()).failed,true);
    assert.deepEqual(a.state().missing,Object.fromEntries(missing.map(r=>[r,[JSON.stringify([name,'linux','offline'])]])));
  }
});
