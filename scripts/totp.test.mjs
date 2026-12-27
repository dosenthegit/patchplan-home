// S4 (3.4.0): optional second factor. Time is given to homeLogin, everything else is the real sign-in code.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs,{chmodSync,existsSync,linkSync,mkdirSync,mkdtempSync,readdirSync,readFileSync,rmSync,statSync,symlinkSync,writeFileSync} from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Readable} from 'node:stream';
import {homeLogin,secondFactor,totp,totpSecret} from '../home-login.mjs';
import {networkBoundary} from '../network-boundary.mjs';

const origin='https://home.test',url=new URL(origin+'/login'),password='correct horse battery',S=1000;
const text='JBSWY3DPEHPK3PXPKRUGKIDROVUWG2ZA',secret=totpSecret(text);
const step=t=>Math.floor(t/30000);
function setup(t,{file=text,at=Date.parse('2026-12-27T10:00:00Z'),log=[],env={}}={}){
  const dir=mkdtempSync(join(tmpdir(),'pph-totp-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const path=join(dir,'totp');if(file!==null)writeFileSync(path,file);
  const f={at,mono:0,events:[],log,dir};
  f.state=()=>join(dir,'sign-in',readdirSync(join(dir,'sign-in')).find(n=>n.endsWith('.json')));
  f.start=(change={})=>{
    f.login=homeLogin({PATCHPLAN_HOME_USERNAME:'admin',PATCHPLAN_HOME_PASSWORD:password,PATCHPLAN_HOME_TOTP_FILE:path,PATCHPLAN_DATA_DIR:dir,...env,...change},{now:()=>f.at,monotonic:()=>f.mono,
      audit:e=>{f.events.push(e);if(e.event==='login-succeeded')f.log.push({at:f.at,id:e.secondFactor});},
      lastSignIn:id=>f.log.filter(r=>r.id===id).reduce((m,r)=>Math.max(m,r.at),0)||null});
    return f.login;
  };
  f.move=ms=>{f.at+=ms;f.mono+=Math.max(ms,0);};
  f.code=(ahead=0)=>totp(secret,step(f.at)+ahead);
  f.post=async(code,{word=password,user='admin',source='198.51.100.10',cookie}={})=>{
    const body=new URLSearchParams({username:user,password:word,...code!==undefined&&{code}}).toString();
    const req=Object.assign(Readable.from([Buffer.from(body)]),{method:'POST',headers:{origin,'content-type':'application/x-www-form-urlencoded','content-length':String(body.length),...cookie&&{cookie}},patchplanClient:source});
    const r={};await f.login.handle(req,{writeHead(s,h){r.status=s;r.headers=h;return this;},end(b){r.body=b;r.before=f.events.map(e=>e.event);}},url,origin);
    await new Promise(setImmediate);return r;
  };
  f.start();
  return f;
}
const ready=(t,o)=>{const f=setup(t,o);f.move(60*S);return f;};

test('RFC 6238 vectors (SHA-1) and the six digits of them',()=>{
  const key=Buffer.from('12345678901234567890');
  for(const [time,code] of [[59,'94287082'],[1111111109,'07081804'],[1111111111,'14050471'],[1234567890,'89005924'],[2000000000,'69279037'],[20000000000,'65353130']]){
    assert.equal(totp(key,Math.floor(time/30),8),code);
    assert.equal(totp(key,Math.floor(time/30)),code.slice(2));
  }
});

test('secret: base32 of at least 160 bits, written in the usual ways; examples and short ones are refused',()=>{
  assert.equal(totpSecret('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ').toString(),'12345678901234567890');
  assert.ok(totpSecret(' jbsw y3dp ehpk 3pxp krug kidr ovuw g2za\n').equals(secret));
  assert.equal(totpSecret('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGE======').toString(),'123456789012345678901');
  for(const bad of ['','A'.repeat(32),'JBSWY3DPEHPK3PXP',text.slice(1),text+'1',text+'A',text.replace('J','0'),'otpauth://totp/x?secret='+text,text.repeat(5)])assert.throws(()=>totpSecret(bad),undefined,bad);
});

test('a configured file that is missing, empty, a folder, weak or named empty is a configuration error; without the setting nothing changes',async t=>{
  for(const file of [null,'','\n','A'.repeat(32),'short'])assert.match(setup(t,{file}).login.configurationError,/PATCHPLAN_HOME_TOTP_FILE/);
  for(const path of ['',' ',tmpdir()])assert.match(setup(t).start({PATCHPLAN_HOME_TOTP_FILE:path}).configurationError,/PATCHPLAN_HOME_TOTP_FILE/);
  const f=setup(t,{file:null});
  const plain=f.start({PATCHPLAN_HOME_TOTP_FILE:undefined});
  assert.deepEqual([plain.configurationError,plain.secondFactor],[undefined,false]);
  assert.equal((await f.post()).status,303);
  assert.doesNotMatch((await f.post(undefined,{word:'wrong'})).body,/name="code"/);
});

test('both factors are needed; every refusal is the same page and there is no session before',async t=>{
  const f=ready(t);
  const wrong=String((Number(f.code())+1)%1e6).padStart(6,'0');
  const tries=[[wrong],[undefined],[''],['12345'],['1234567'],['abcdef'],[f.code()+'x']].map(([c])=>[c,{}]).concat([[f.code(),{word:'wrong'}],[f.code(),{user:'other'}],[wrong,{word:'wrong'}]]);
  const pages=new Set();let n=0;
  for(const [code,o] of tries){const r=await f.post(code,{...o,source:'203.0.113.'+ ++n});assert.equal(r.status,401);assert.equal(r.headers['Set-Cookie'],undefined);pages.add(r.body);}
  assert.equal(pages.size,1);
  assert.match([...pages][0],/Invalid username, password or authentication code\./);
  assert.match([...pages][0],/name="code" inputmode="numeric" autocomplete="one-time-code"/);
  const ok=await f.post(f.code().replace(/^(...)/,'$1 '));
  assert.equal(ok.status,303);
  const cookie=ok.headers['Set-Cookie'].split(';')[0];
  assert.equal(f.login.session({headers:{cookie}},origin).principal.role,'admin');
  assert.match(ok.headers['Set-Cookie'],/HttpOnly; SameSite=Strict; Secure/);
});

test('session fixation: the browser cannot bring the identifier, and a new sign-in ends the old session',async t=>{
  const f=ready(t);
  const chosen='__Host-patchplan-home-session=chosen';
  const first=(await f.post(f.code(),{cookie:chosen})).headers['Set-Cookie'].split(';')[0];
  assert.notEqual(first,chosen);
  assert.equal(f.login.session({headers:{cookie:chosen}},origin),undefined);
  f.move(30*S);
  const second=(await f.post(f.code(),{cookie:first})).headers['Set-Cookie'].split(';')[0];
  assert.equal(f.login.session({headers:{cookie:first}},origin),undefined);
  assert.ok(f.login.session({headers:{cookie:second}},origin));
});

test('one step of tolerance in both directions and not two, at the edges of a step',async t=>{
  for(const [offset,ahead,status] of [[0,-2,401],[0,-1,303],[0,0,303],[0,1,303],[0,2,401],[29999,-1,303],[29999,1,303],[29999,2,401]]){
    const f=ready(t);f.move(30*S+offset);
    assert.equal((await f.post(f.code(ahead))).status,status,offset+' '+ahead);
  }
});

test('a code works once; the step that matched counts, so an earlier one is closed too',async t=>{
  const f=ready(t);
  const ahead=f.code(1),now=f.code();
  assert.equal((await f.post(ahead)).status,303);
  assert.equal((await f.post(ahead)).status,401);
  assert.equal((await f.post(now)).status,401,'a code older than the used one');
  f.move(30*S);
  assert.equal((await f.post(ahead)).status,401,'the same code in its own step');
  f.move(30*S);
  assert.equal((await f.post(f.code())).status,303);
});

test('of simultaneous attempts with the same code exactly one succeeds',async t=>{
  const f=ready(t),code=f.code();
  const all=await Promise.all(Array.from({length:8},(_,i)=>f.post(code,{source:'198.51.100.'+i})));
  assert.deepEqual(all.map(r=>r.status).sort(),[303,...Array(7).fill(401)]);
  const more=await Promise.all(Array.from({length:3},()=>f.post(f.code(1))));
  assert.equal(more.filter(r=>r.status===303).length,1,'also from one address, one at a time');
});

test('restart: no code that an earlier process could accept works again, at any moment of a step, also codes of the tolerance',t=>{
  const dir=mkdtempSync(join(tmpdir(),'pph-totp-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const fresh=()=>mkdtempSync(join(dir,'x')); // no audit log and no stored step: the start lock alone must be enough
  let tried=0;
  for(const offset of [0,1,15000,29999])for(const ahead of [-1,0,1])for(const down of [0,1,999,29*S,30*S,31*S,59*S,60*S,61*S,90*S]){
    let at=Date.parse('2026-12-27T10:00:00Z')+offset;
    const now=()=>at,used=step(at)+ahead,code=totp(secret,used);
    at-=90*S;const first=secondFactor(secret,{now,directory:fresh()});at+=90*S;
    assert.equal(first.match(code),used);assert.equal(first.use(used),true);
    at+=down;
    const second=secondFactor(secret,{now,directory:fresh()});
    for(let i=0;i<150;i++,at+=S){assert.equal(second.match(code),0,[offset,ahead,down,i].join());tried++;}
    assert.equal(second.match(totp(secret,step(at))),step(at),'and a new code works');
  }
  assert.equal(tried,18000);
});

test('restart: sign-in opens after at most one minute; until then nothing is judged, counted or revealed',async t=>{
  const f=setup(t);f.move(7*S);f.start();
  const seen=f.events.length;
  for(let i=0;i<20;i++){
    const r=await f.post(i%2?f.code():'000000',{word:i%3?password:'wrong'});
    assert.equal(r.status,503);assert.equal(r.headers['Retry-After'],'53');
    assert.match(r.body,/The server has just started\. Sign-in opens in 53 seconds\./);
  }
  assert.equal(f.events.length,seen);
  f.move(53*S);
  assert.equal((await f.post(f.code())).status,303);
});

test('the clock goes back while the server runs: used and unused earlier codes stay closed',async t=>{
  const f=ready(t);f.move(600*S);
  const unused=f.code();
  await f.post('000000',{word:'wrong'}); // the server has met this step
  f.move(-300*S);
  const r=await f.post(f.code());
  assert.equal(r.status,503);
  assert.match(r.body,/clock of the server is behind/);
  f.move(300*S);
  assert.equal((await f.post(unused)).status,303,'open again when the clock has caught up, still once');
  f.move(-20*S);
  assert.notEqual((await f.post(unused)).status,303,'a small correction');
  const g=ready(t);g.move(600*S);
  const expired=g.code(-2);
  assert.equal((await g.post(expired)).status,401);
  g.move(-30*S);
  assert.equal((await g.post(expired,{source:'203.0.113.1'})).status,401,'one step back does not open an expired code again');
  assert.equal((await g.post(g.code())).status,303);
});

test('the clock goes back and the server restarts: the audit log closes the used codes; a new secret opens sign-in',async t=>{
  const errors=t.mock.method(console,'error',()=>{});
  const f=ready(t);f.move(600*S);
  const code=f.code();
  assert.equal((await f.post(code)).status,303);
  f.move(-600*S);f.start();
  assert.match(errors.mock.calls.at(-1).arguments[0],/PPH_TOTP: the clock is \d+ minutes behind/);
  for(let i=0;i<22;i++){const r=await f.post(code,{source:'203.0.113.'+i});assert.notEqual(r.status,303);f.move(30*S);}
  // Recovery when the earlier time was the wrong one: replace the secret.
  f.move(-600*S);
  const other='KRUGKIDROVUWG2ZAMJZG653OEBTG66BA',dir=mkdtempSync(join(tmpdir(),'pph-totp-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
  writeFileSync(join(dir,'new'),other);
  f.start({PATCHPLAN_HOME_TOTP_FILE:join(dir,'new')});f.move(60*S);
  assert.equal((await f.post(f.code())).status,401,'the old secret is worthless');
  assert.equal((await f.post(totp(totpSecret(other),step(f.at)))).status,303);
});

test('a new secret or a restart ends every session',async t=>{
  const f=ready(t),cookie=(await f.post(f.code())).headers['Set-Cookie'].split(';')[0];
  assert.ok(f.login.session({headers:{cookie}},origin));
  f.start();
  assert.equal(f.login.session({headers:{cookie}},origin),undefined);
});

test('guessing codes with the right password is limited over all addresses, recorded, and ends by itself',async t=>{
  const f=ready(t);let n=0;
  const guess=()=>f.post(String((Number(f.code(2))+1+n)%1e6).padStart(6,'0'),{source:'10.0.'+(n>>8)+'.'+(n++&255)});
  for(let i=0;i<10;i++)assert.equal((await guess()).status,401);
  const blocked=await f.post(f.code(),{source:'10.9.9.9'});
  assert.equal(blocked.status,401,'the right code too, without a hint');
  assert.ok(f.events.some(e=>e.event==='second-factor-refused'&&e.limited));
  assert.equal(blocked.before.filter(e=>e==='second-factor-refused').length,10,'its own record comes after the answer, so that the time does not tell');
  f.move(15*60*S);
  assert.equal((await f.post(f.code())).status,303);
});

test('nobody without the password can lock the administrator out from another address',async t=>{
  const f=ready(t);
  for(let i=0;i<60;i++)await f.post(f.code(),{word:'wrong'+i,source:'203.0.113.'+(i%50)});
  assert.equal(f.events.some(e=>e.event==='second-factor-refused'),false);
  assert.equal((await f.post(f.code())).status,303);
});

test('wrong codes use the same limit for each address as wrong passwords, and forged headers do not give a new one',async t=>{
  const f=ready(t),net=networkBoundary({PATCHPLAN_BACKEND_TRANSPORT:'isolated-http',PATCHPLAN_TRUSTED_PROXIES:'192.0.2.10'});
  // The proxy appends the address that it has seen to what the client has sent.
  const through=forged=>net.check({socket:{remoteAddress:'192.0.2.10'},headers:{host:'home.test','x-forwarded-proto':'https','x-forwarded-for':forged['x-forwarded-for']?forged['x-forwarded-for']+', 203.0.113.66':'203.0.113.66',...forged.forwarded&&{forwarded:forged.forwarded}}},'/login');
  const statuses=[];
  for(let i=0;i<7;i++){const a=through({'x-forwarded-for':'10.0.0.'+i});assert.equal(a.client,'203.0.113.66');statuses.push((await f.post(i%2?'000000':f.code(),{word:i%2?password:'wrong',source:a.client})).status);}
  assert.deepEqual(statuses,[401,401,401,401,401,429,429]);
  assert.equal(through({forwarded:'for=10.0.0.1'}).status,400);
  assert.equal((await f.post(f.code(),{source:'198.51.100.10'})).status,303);
});

test('neither code nor secret reaches the log',async t=>{
  const f=ready(t),code=f.code();
  await f.post(code);await f.post('123456');
  const log=JSON.stringify(f.events);
  for(const v of [code,'123456',text,secret.toString('hex'),secret.toString('base64'),password])assert.ok(!log.includes(v));
  assert.match(log,/"secondFactor":"[a-f0-9]{12}"/);
});

// R01: the last used step is stored in its own file before a session is made.
const fault=(t,name,error)=>{
  const real=fs[name],state={on:true};
  fs[name]=(...a)=>{if(state.on)throw Object.assign(Error('simulated'),{code:error});return real(...a);};syncBuiltinESMExports();
  state.end=()=>{fs[name]=real;syncBuiltinESMExports();};t.after(state.end);
  return state;
};

test('stored step: a used code stays closed after a restart with the clock set back and no audit row at all',async t=>{
  t.mock.method(console,'error',()=>{});
  for(const ahead of [-1,0,1]){
    const f=ready(t);f.move(600*S);
    const code=f.code(ahead);
    assert.equal((await f.post(code)).status,303);
    for(const back of [120,600,86400]){
      f.log.length=0;f.at-=back*S;f.start();
      f.at+=back*S-60*S;
      assert.equal((await f.post(code)).status,503,'closed for everybody until a later step, not judged');
      for(let i=0;i<8;i++){assert.notEqual((await f.post(code,{source:'203.0.113.'+i})).status,303,[ahead,back,i].join());f.at+=15*S;}
      f.at-=60*S;
    }
    f.move(120*S);
    assert.equal((await f.post(f.code())).status,303,'and new codes work');
  }
});

test('stored step: first use makes a private file with the step alone; switching off and on keeps it; a new secret has its own',async t=>{
  t.mock.method(console,'error',()=>{});
  const f=ready(t),code=f.code();
  assert.equal((await f.post(code)).status,303);
  const file=f.state(),text1=readFileSync(file,'utf8');
  assert.deepEqual([statSync(file).mode&0o777,statSync(join(f.dir,'sign-in')).mode&0o777],[0o600,0o700]);
  assert.equal(JSON.parse(text1).step,step(f.at));
  for(const v of [text,secret.toString('hex'),secret.toString('base64'),code])assert.ok(!(text1+file).includes(v));
  f.log.length=0;
  f.start({PATCHPLAN_HOME_TOTP_FILE:undefined});
  assert.equal((await f.post()).status,303,'password only, as configured');
  assert.equal(readFileSync(file,'utf8'),text1);
  f.at-=300*S;f.start();f.at+=300*S; // on again, with the clock set back meanwhile
  assert.notEqual((await f.post(code)).status,303);
  writeFileSync(join(f.dir,'new'),'KRUGKIDROVUWG2ZAMJZG653OEBTG66BA');
  f.start({PATCHPLAN_HOME_TOTP_FILE:join(f.dir,'new')});f.move(60*S);
  assert.equal((await f.post(totp(totpSecret('KRUGKIDROVUWG2ZAMJZG653OEBTG66BA'),step(f.at)))).status,303);
  assert.equal(readFileSync(file,'utf8'),text1);
  assert.equal(readdirSync(join(f.dir,'sign-in')).length,2);
});

test('stored step: when it cannot be written there is no session, the answer is the usual refusal, and the code is used up',async t=>{
  const errors=t.mock.method(console,'error',()=>{});
  for(const [name,error] of [['writeFileSync','ENOSPC'],['fsyncSync','EIO'],['renameSync','EACCES'],['openSync','EROFS']]){
    const f=ready(t),before=readFileSync(f.state(),'utf8'),usual=(await f.post('000000',{word:'wrong'})).body;
    const broken=fault(t,name,error),code=f.code(),r=await f.post(code);
    assert.deepEqual([r.status,r.headers['Set-Cookie'],r.body],[401,undefined,usual],name);
    broken.end();
    assert.equal(f.events.some(e=>e.event==='login-succeeded'),false);
    assert.equal(f.events.some(e=>e.event==='second-factor-refused'),false,'it was no wrong code');
    assert.match(errors.mock.calls.at(-1).arguments[0],new RegExp('PPH_TOTP: a sign-in was refused.*'+error));
    if(name!=='fsyncSync')assert.equal(readFileSync(f.state(),'utf8'),before);
    assert.equal((await f.post(code)).status,401);
    f.move(30*S);
    assert.equal((await f.post(f.code())).status,303,'it recovers by itself');
  }
  assert.ok(!JSON.stringify(errors.mock.calls.map(c=>c.arguments)).includes(text));
});

test('stored step: damaged, unsafe or missing state closes sign-in for everybody and is never replaced',async t=>{
  const errors=t.mock.method(console,'error',()=>{});
  const cases={
    empty:p=>writeFileSync(p,''),part:(p,v)=>writeFileSync(p,v.slice(0,40)),'no JSON':p=>writeFileSync(p,'step 5'),zero:(p,v)=>writeFileSync(p,v.replace(/"step":\d+/,'"step":0')),
    'other form':(p,v)=>writeFileSync(p,' '+v),'other secret':(p,v)=>writeFileSync(p,v.replace(/"secret":"./,'"secret":"z')),long:(p,v)=>writeFileSync(p,v+' '.repeat(300)),
    'writable by others':p=>chmodSync(p,0o666),'second name':p=>linkSync(p,p+'.x'),link:(p,v)=>{writeFileSync(p+'.x',v,{mode:0o600});rmSync(p);symlinkSync(p+'.x',p);},folder:p=>{rmSync(p);mkdirSync(p);},
    'open folder':p=>chmodSync(join(p,'..'),0o777),missing:p=>rmSync(p),'missing with its folder':p=>rmSync(join(p,'..'),{recursive:true}),
  };
  for(const [name,damage] of Object.entries(cases)){
    const f=ready(t);
    assert.equal((await f.post(f.code())).status,303);
    const p=f.state(),value=readFileSync(p,'utf8');
    damage(p,value);const look=()=>existsSync(p)&&statSync(p).isFile()?readFileSync(p,'utf8')+(statSync(p).mode&0o777):existsSync(p);
    const before=look();
    f.start();f.move(120*S);
    assert.match(errors.mock.calls.at(-1).arguments[0],/PPH_TOTP: sign-in is closed/,name);
    const events=f.events.length,pages=new Set();
    for(const [code,o] of [[f.code(),{}],[f.code(),{word:'wrong'}],['000000',{}]]){const r=await f.post(code,o);assert.equal(r.status,503,name);assert.equal(r.headers['Set-Cookie'],undefined);pages.add(r.body);}
    assert.equal(pages.size,1);assert.match([...pages][0],/cannot rely on its stored sign-in state/);
    assert.equal(f.events.length,events,'nothing was judged');
    assert.deepEqual(look(),before,name+' is left as it was');
  }
});

test('stored step: it never goes down, a file that disappears while the server runs is no first use, and the rest of a power cut does not matter',async t=>{
  t.mock.method(console,'error',()=>{});
  const f=ready(t);
  assert.equal((await f.post(f.code())).status,303);
  const p=f.state(),value=JSON.parse(readFileSync(p,'utf8'));
  writeFileSync(p+'.tmp','{"version":1,"sec'); // unfinished: never read, replaced by the next sign-in
  f.start();f.move(60*S);
  assert.equal((await f.post(f.code())).status,303);
  assert.equal(existsSync(p+'.tmp'),false);
  const later=JSON.stringify({...value,step:step(f.at)+10})+'\n';
  writeFileSync(p,later);f.move(60*S);
  assert.equal((await f.post(f.code())).status,401);
  assert.equal(readFileSync(p,'utf8'),later);
  rmSync(p);f.move(600*S);
  assert.equal((await f.post(f.code())).status,401);
  assert.equal(existsSync(p),false);
});

test('without a second factor nothing is stored and a damaged state does not matter',async t=>{
  const f=setup(t,{file:null});mkdirSync(join(f.dir,'sign-in'),{mode:0o777});
  f.start({PATCHPLAN_HOME_TOTP_FILE:undefined});
  assert.equal((await f.post()).status,303);
  assert.deepEqual(readdirSync(join(f.dir,'sign-in')),[]);
});
