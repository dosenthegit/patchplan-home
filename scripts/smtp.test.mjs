import {scheduler} from '../schedule.mjs';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {prepareDatabase} from '../database.mjs';
import {createServer} from 'node:net';
import {once} from 'node:events';
import {reports} from '../reports.mjs';
import {defaults,validateSettings} from '../operations.mjs';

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
  const messages=[];
  const server=createServer(socket=>{
    socket.write('220 localhost ESMTP\r\n');
    let buf='',message=null;
    socket.on('data',chunk=>{
      buf+=chunk;
      while(buf.includes('\r\n')){
        const i=buf.indexOf('\r\n'),line=buf.slice(0,i);
        buf=buf.slice(i+2);
        if(message!==null){
          if(line!=='.'){message+=line+'\n';continue;}
          messages.push(message);message=null;
        }else if(line==='DATA'){message='';socket.write('354 Continue\r\n');continue;}
        else if(line==='QUIT'){socket.end('221 Bye\r\n');return;}
        socket.write('250 OK\r\n');
      }
    });
  });
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  t.after(()=>server.close());
  return {messages,port:server.address().port};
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
