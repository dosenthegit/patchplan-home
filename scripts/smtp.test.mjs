import {scheduler} from '../schedule.mjs';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {createServer} from 'node:net';
import {once} from 'node:events';
import {reports} from '../reports.mjs';

function fixture(t,settings={},requireTls=false){
  const db=new DatabaseSync(':memory:');
  t.after(()=>db.close());
  db.exec(readFileSync(new URL('../drizzle/0000_workspace.sql',import.meta.url),'utf8'));
  scheduler(db,Date.now);
  const env={PATCHPLAN_SMTP_HOST:'127.0.0.1',PATCHPLAN_SMTP_FROM:'alerts@example.com',...settings};
  return reports(db,()=>[],env,Date.now,{requireTls});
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
  const r=fixture(t,{PATCHPLAN_SMTP_PORT:server.address().port,PATCHPLAN_SMTP_MODE:'plain',PATCHPLAN_SMTP_FROM:'IT Support <alerts@example.com>'});
  const send=to=>r.api('/api/reports/test-email','POST',{to});
  await assert.rejects(send('a@example.org,b@example.org'),/one valid/);
  assert.match((await send('a@example.org')).message,/accepted/);
  await assert.rejects(send('a@example.org'),e=>e.status===429);
  await r.notify(['b@example.org'],'test');
  assert.equal(messages.length,2);
  for(const m of messages)assert.match(m,/^From: IT Support <alerts@example.com>$/m);
});
