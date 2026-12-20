import test from 'node:test';
import assert from 'node:assert/strict';
import {loginLimiter,homeLogin} from '../home-login.mjs';
import {Readable} from 'node:stream';

test('per-source backoff blocks only the failing source',()=>{
 let t=0;const l=loginLimiter({now:()=>t});
 for(let i=0;i<5;i++){assert.equal(l.check('10.0.0.66','admin'),0);l.failure('10.0.0.66','admin');}
 assert.ok(l.check('10.0.0.66','admin')>0,'attacker blocked');
 assert.equal(l.check('192.168.1.2','admin'),0,'administrator from another source is not locked out');
 t+=31_000;assert.equal(l.check('10.0.0.66','admin'),0,'backoff expires');
 l.failure('10.0.0.66','admin');
 assert.ok(l.check('10.0.0.66','admin')>=59,'backoff doubles');
 t+=10*60*60_000;assert.equal(l.check('10.0.0.66','admin'),0,'window forgets');
});

test('account-wide failures slow only sources that already failed; memory is bounded',()=>{
 let t=0;const l=loginLimiter({now:()=>t,maxEntries:50});
 for(let i=0;i<40;i++)l.failure('172.16.0.'+i,'admin');
 assert.ok(l.check('172.16.0.1','admin')>0);
 assert.equal(l.check('192.168.1.2','admin'),0,'a clean source can still sign in');
 for(let i=0;i<500;i++)l.failure('10.1.'+(i>>8)+'.'+(i&255),'user'+i);
 assert.ok(l.size()<=100);
});

test('one attempt per source at a time; success clears the source',()=>{
 const l=loginLimiter();
 l.start('1.2.3.4');assert.equal(l.check('1.2.3.4','admin'),1);l.finish('1.2.3.4');
 for(let i=0;i<4;i++)l.failure('1.2.3.4','admin');
 l.success('1.2.3.4');
 for(let i=0;i<4;i++)l.failure('1.2.3.4','admin');
 assert.equal(l.check('1.2.3.4','admin'),0);
});

function post(body,source){
 const req=Readable.from([Buffer.from(body)]);
 Object.assign(req,{method:'POST',headers:{origin:'https://home.test','content-type':'application/x-www-form-urlencoded','content-length':String(body.length)},patchplanClient:source,socket:{remoteAddress:'192.0.2.1'}});
 let status;const res={writeHead(s){status=s;return this},end(){}};
 return {req,res,status:()=>status};
}

test('sign-in endpoint: attacker source blocked, administrator elsewhere still signs in, audited',async()=>{
 const events=[];
 const login=homeLogin({PATCHPLAN_HOME_USERNAME:'admin',PATCHPLAN_HOME_PASSWORD:'correct horse battery'},{audit:e=>events.push(e)});
 const url=new URL('https://home.test/login');
 for(let i=0;i<6;i++){const r=post('username=admin&password=wrong-'+i,'203.0.113.66');await login.handle(r.req,r.res,url,'https://home.test');assert.equal(r.status(),i<5?401:429);}
 const ok=post('username=admin&password=correct+horse+battery','198.51.100.10');
 await login.handle(ok.req,ok.res,url,'https://home.test');
 assert.equal(ok.status(),303);
 assert.ok(events.some(e=>e.event==='login-failed'&&e.blockedSeconds>0&&e.source==='203.0.113.66'));
 assert.ok(events.some(e=>e.event==='login-throttled'));
 assert.ok(events.some(e=>e.event==='login-succeeded'&&e.source==='198.51.100.10'));
});

test('K-08: a password typed as user name is never logged; the configured account is',async()=>{
 const events=[];
 const login=homeLogin({PATCHPLAN_HOME_USERNAME:'admin',PATCHPLAN_HOME_PASSWORD:'correct horse battery'},{audit:e=>events.push(e)});
 const url=new URL('https://home.test/login');
 const secret='Tr0ub4dor&3-correct-horse';
 for(const body of ['username='+encodeURIComponent(secret)+'&password=x','username='+encodeURIComponent(secret)+'&password=y','username=admin&password=wrong']){
  const r=post(body,'198.51.100.20');await login.handle(r.req,r.res,url,'https://home.test');
 }
 const text=JSON.stringify(events);
 assert.ok(!text.includes(secret)&&!text.includes('Tr0ub4dor'),'raw user name must not reach the log');
 const hashed=events.filter(e=>e.userHash);
 assert.equal(hashed.length,2);
 assert.equal(hashed[0].userHash,hashed[1].userHash,'repeated attempts stay correlatable');
 assert.match(hashed[0].userHash,/^[a-f0-9]{16}$/);
 assert.ok(events.some(e=>e.user==='admin'),'the configured account name is still logged');
 // Rate limiting is unchanged: repeated failures from one source block it, still without the text.
 for(let i=0;i<6;i++){const r=post('username='+encodeURIComponent(secret)+'&password=z'+i,'198.51.100.30');await login.handle(r.req,r.res,url,'https://home.test');}
 assert.ok(events.some(e=>e.source==='198.51.100.30'&&e.userHash===hashed[0].userHash&&(e.blockedSeconds>0||e.event==='login-throttled')),'limits still apply');
 assert.ok(!JSON.stringify(events).includes(secret));
});
