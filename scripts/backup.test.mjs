// S1 (3.4.0): automatic backups by default, separate success and failure, planned time, cleaning after a killed
// process, full disk, and one alert for each series of failures.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs,{mkdtempSync,mkdirSync,readdirSync,readFileSync,rmSync,symlinkSync,writeFileSync,existsSync} from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {openDatabase} from '../database.mjs';
import {snapshot,restore,service} from '../backup.mjs';
import {defaults} from '../operations.mjs';
import {policyDocument} from '../server-lock.mjs';

const hour=3600000,minute=60000;
function setup(t,settings={}){
  const root=mkdtempSync(join(tmpdir(),'pph-backup-'));
  const db=openDatabase(join(root,'patchplan-home.sqlite'));
  t.after(()=>{db.close();rmSync(root,{recursive:true,force:true});});
  const f={root,db,folder:join(root,'backups'),settings:{...defaults,...settings},mails:[],mono:0};
  const schedule={rebootRequiredHosts:()=>[],ops:{settings:()=>f.settings,health:()=>[]}};
  f.start=()=>f.service=service(db,root,schedule,{notify:async(to,text)=>{f.mails.push(text);return to;}},{monotonic:()=>f.mono});
  f.files=()=>existsSync(f.folder)?readdirSync(f.folder).sort():[];
  f.tick=async ms=>{t.mock.timers.tick(ms);f.mono+=ms;f.service.tick();await f.service.stop();return f.service.status();};
  return f;
}
const clock=t=>t.mock.timers.enable({apis:['Date'],now:Date.parse('2026-12-27T10:00:00Z')});
const failing=t=>{
  const real=fs.statfsSync,state={full:false};
  fs.statfsSync=(...a)=>state.full?{bavail:1,bsize:4096}:real(...a);syncBuiltinESMExports();
  t.after(()=>{fs.statfsSync=real;syncBuiltinESMExports();});
  return state;
};
const quiet=t=>['error','warn'].map(k=>t.mock.method(console,k,()=>{}));

test('policy: a backup every 24 hours and seven copies unless the file says otherwise; an explicit 0 switches off',()=>{
  assert.deepEqual([policyDocument('{}').settings.backupHours,policyDocument('{}').settings.keep],[24,7]);
  assert.equal(policyDocument('{"backupHours":0}').settings.backupHours,0);
  assert.equal(policyDocument('{"backupHours":6,"keep":3}').settings.keep,3);
});

test('automatic backups run at once and every 24 hours; the planned time and seven copies are kept',async t=>{
  clock(t);const f=setup(t);f.start();
  assert.deepEqual(f.service.status(),{backup:null,backupAhead:null,backupFailure:null,backupNext:Date.now(),mailError:undefined,lastMail:undefined,stateError:false});
  let s=await f.tick(minute);
  assert.equal(f.files().length,1);
  assert.deepEqual([s.backup.name,s.backupFailure,s.backupNext],[f.files()[0],null,s.backup.at+24*hour]);
  f.start(); // a restart does not lose the plan and does not make an extra copy
  await f.tick(23*hour);
  assert.equal(f.files().length,1);
  for(let i=0;i<9;i++)await f.tick(24*hour);
  assert.equal(f.files().length,7);
});

test('backupHours 0 makes no automatic backup and plans none; a manual one still works',async t=>{
  clock(t);const f=setup(t,{backupHours:0});f.start();
  for(let i=0;i<3;i++)assert.equal((await f.tick(48*hour)).backupNext,null);
  assert.deepEqual(f.files(),[]);
  const name=await f.service.run();
  assert.equal(f.service.status().backup.name,name);
});

test('a full disk keeps every earlier backup, the last success stays visible, and one alert is sent for the series',async t=>{
  clock(t);const f=setup(t,{alerts:'ops@example.org'}),disk=failing(t);quiet(t);f.start();
  await f.tick(minute);
  const [good]=f.files(),bytes=readFileSync(join(f.folder,good));
  disk.full=true;
  let s=await f.tick(24*hour);
  const since=s.backupFailure.at;
  assert.deepEqual([s.backup.name,s.backupFailure.reason,s.backupNext],[good,'space',since+5*minute]);
  await f.tick(minute);
  for(let i=0;i<20;i++)s=await f.tick(5*minute);
  f.start();s=await f.tick(5*minute); // the series continues after a restart
  assert.equal(s.backupFailure.since,since);
  assert.deepEqual(f.files(),[good]);
  assert.ok(readFileSync(join(f.folder,good)).equals(bytes));
  assert.equal(f.mails.length,1);
  assert.match(f.mails[0],/^Patchplan server · backup · Failed · not enough free space · earlier backups are kept$/);
  disk.full=false;
  s=await f.tick(5*minute);
  assert.equal(s.backupFailure.resolved,true);
  assert.equal(s.backupNext,s.backup.at+24*hour);
  assert.equal(f.files().length,2);
  await f.tick(minute);
  assert.equal(f.mails.length,1);
  disk.full=true;
  await f.tick(24*hour);await f.tick(minute);
  assert.equal(f.mails.length,2,'a new series is a new alert');
});

test('any other failure is recorded without losing the last success, also when 3.3.0 wrote the last record',async t=>{
  clock(t);const f=setup(t);quiet(t);f.start();
  await f.tick(minute);
  const [good]=f.files();
  f.db.prepare("INSERT OR REPLACE INTO ops_state VALUES('backup',?)").run(JSON.stringify({at:Date.now(),error:true}));
  f.start();
  const s=f.service.status();
  assert.deepEqual([s.backup.name,s.backupFailure],[good,{at:Date.now(),since:Date.now()}]);
  await f.tick(5*minute);
  assert.equal(f.service.status().backupFailure.resolved,true);
  // After a rollback 3.3.0 reads its own record: a success with its name.
  assert.match(JSON.parse(f.db.prepare("SELECT value FROM ops_state WHERE key='backup'").get().value).name,/^patchplan-/);
});

test('a status that cannot be saved is still shown and does not start an endless loop',async t=>{
  clock(t);const f=setup(t),disk=failing(t);quiet(t);f.start();
  disk.full=true;
  f.db.exec("CREATE TRIGGER refuse BEFORE INSERT ON ops_state BEGIN SELECT RAISE(FAIL,'disk full'); END");
  let s=await f.tick(minute);
  assert.equal(s.backupFailure.reason,'space');
  const at=s.backupFailure.at;
  s=await f.tick(minute);
  assert.equal(s.backupFailure.at,at,'the next attempt waits five minutes');
});

test('a clock that was wrong and is set back does not stop the backups',async t=>{
  clock(t);const f=setup(t),disk=failing(t);quiet(t);f.start();
  await f.tick(48*hour);
  disk.full=true;await f.tick(24*hour);disk.full=false;
  t.mock.timers.setTime(Date.parse('2026-12-27T10:00:00Z')); // three days back: a backup and a failure are in the future
  f.start();
  const s=await f.tick(minute);
  assert.equal(s.backup.at,Date.now());
  assert.equal(s.backupFailure.resolved,true);
  assert.equal(s.backupNext,Date.now()+24*hour);
  await f.tick(minute);
  assert.equal(f.files().length,2,'and no backup every minute');
});

// R02
test('the database refuses every write during a full disk: no unhandled error, one alert for each recipient, and the status is saved later',async t=>{
  clock(t);const f=setup(t,{alerts:'a@example.org,b@example.org'}),disk=failing(t);
  const logs=['error','warn'].map(k=>t.mock.method(console,k,()=>{})),unhandled=[];
  const seen=e=>unhandled.push(e);process.on('unhandledRejection',seen);t.after(()=>process.off('unhandledRejection',seen));
  const refuse=new Set(['b@example.org']),sent=[];
  const schedule={rebootRequiredHosts:()=>[],ops:{settings:()=>f.settings,health:()=>[]}};
  const start=()=>service(f.db,f.root,schedule,{notify:async to=>{const ok=to.filter(r=>!refuse.has(r));sent.push(...ok);return ok;}},{monotonic:()=>f.mono});
  let s=start();
  const tick=async ms=>{t.mock.timers.tick(ms);f.mono+=ms;s.tick();for(let i=0;i<50;i++)await new Promise(setImmediate);}; // nobody waits for the results, as in the server
  await tick(minute);await s.stop();
  const [good]=f.files();
  disk.full=true;
  f.db.exec("CREATE TRIGGER no1 BEFORE INSERT ON ops_state BEGIN SELECT RAISE(FAIL,'disk full'); END");
  await tick(24*hour);
  for(let i=0;i<30;i++)await tick(minute);
  assert.deepEqual(unhandled,[]);
  assert.deepEqual(sent,['a@example.org'],'accepted once, not repeated');
  assert.deepEqual(f.files(),[good]);
  let st=s.status();
  assert.deepEqual([st.backup.name,st.backupFailure.reason,st.stateError,st.mailError],[good,'space',true,true]);
  refuse.clear();
  await tick(minute);await tick(minute);
  assert.deepEqual(sent,['a@example.org','b@example.org'],'only the missing recipient is tried again');
  assert.equal(s.status().mailError,undefined);
  const count=logs.flatMap(l=>l.mock.calls).filter(c=>c.arguments[0].startsWith('PPH_STATE')).length;
  assert.equal(count,1,'one line, not one for each minute');
  // Writable again, with nothing new to say: the state is saved all the same, and a restart does not repeat the alert.
  f.db.exec('DROP TRIGGER no1');
  await tick(minute);
  assert.equal(s.status().stateError,false);
  const saved=JSON.parse(f.db.prepare("SELECT value FROM ops_state WHERE key='alerts'").get().value);
  assert.equal(saved.keys.length,1);assert.equal(saved.missing,undefined);
  s=start();await tick(minute);
  assert.equal(sent.length,2);
  disk.full=false;await tick(5*minute);await tick(minute);
  assert.equal(s.status().backupFailure.resolved,true);
  disk.full=true;await tick(24*hour);await tick(minute);
  assert.equal(sent.length,4,'a new series is a new alert for both');
  assert.deepEqual(unhandled,[]);
});

test('a database that cannot be read either: the process goes on, says so once, and recovers',async t=>{
  clock(t);const f=setup(t,{alerts:'a@example.org'}),errors=t.mock.method(console,'error',()=>{});
  const unhandled=[],seen=e=>unhandled.push(e);process.on('unhandledRejection',seen);t.after(()=>process.off('unhandledRejection',seen));
  f.start();await f.tick(minute);
  f.db.exec('ALTER TABLE ops_state RENAME TO gone');
  for(let i=0;i<5;i++)await f.tick(minute);
  assert.equal(f.service.status().mailError,undefined,'what was read before is still known');
  f.start();for(let i=0;i<5;i++)await f.tick(minute);
  assert.equal(f.service.status().mailError,true);
  assert.equal(errors.mock.calls.filter(c=>c.arguments[0].startsWith('PPH_ALERTS')).length,1);
  f.db.exec('ALTER TABLE gone RENAME TO ops_state');
  await f.tick(minute);
  assert.equal(f.service.status().mailError,undefined);
  assert.deepEqual(unhandled,[]);
});

// R04
test('the clock is set back while the service runs: ticks, plan and five-minute attempts go on, and the last backup is still shown',async t=>{
  clock(t);const f=setup(t),disk=failing(t);quiet(t);f.start();
  const true0=Date.now();
  t.mock.timers.setTime(true0+3*24*hour);
  await f.tick(minute);
  const [wrong]=f.files();
  const back=ms=>{t.mock.timers.setTime(Date.now()+ms);};
  back(-3*24*hour);
  let s=f.service.status();
  assert.deepEqual([s.backup,s.backupAhead.name],[null,wrong],'shown, but not as an ordinary time');
  assert.equal(s.backupNext,Date.now()+5*minute,'not at once: the last attempt was just now');
  for(let i=0;i<4;i++)await f.tick(minute);
  assert.equal(f.files().length,1);
  s=await f.tick(minute);
  assert.equal(f.files().length,2);
  assert.deepEqual([s.backup.at,s.backupAhead.name,s.backupNext],[Date.now(),wrong,Date.now()+24*hour]);
  await f.tick(23*hour);assert.equal(f.files().length,2);
  // A failure, and the clock goes back and forward between the attempts: each attempt waits five measured minutes.
  disk.full=true;await f.tick(hour);
  const attempts=[];
  for(const jump of [-2*hour,3*hour,-hour,0,-24*hour,24*hour]){
    back(jump);
    for(let i=1;i<=5;i++){const before=console.error.mock.callCount();await f.tick(minute);attempts.push(console.error.mock.callCount()-before);}
  }
  assert.deepEqual(attempts,Array(6).fill([0,0,0,0,1]).flat());
  disk.full=false;await f.tick(5*minute);
  assert.equal(f.service.status().backupFailure.resolved,true);
  assert.equal(f.service.status().backup.at,Date.now());
});

test('one tick a minute by measured time, however often the server asks and wherever the clock goes',async t=>{
  clock(t);const f=setup(t,{alerts:'ops@example.org'});let asked=0;
  const s=service(f.db,f.root,{rebootRequiredHosts:()=>{asked++;return [];},ops:{settings:()=>f.settings,health:()=>[]}},{notify:async to=>to},{monotonic:()=>f.mono});
  for(let i=0;i<60;i++){ // ten minutes of the server's ten seconds, with the clock two days back after the first
    s.tick();await s.stop();
    f.mono+=10000;t.mock.timers.setTime(Date.now()+10000-(i===6?48*hour:0));
  }
  assert.equal(asked,10);
});

test('the clock jumps ahead and back many times: no series of backups',async t=>{
  clock(t);const f=setup(t);f.start();await f.tick(minute);
  for(let i=0;i<20;i++){t.mock.timers.setTime(Date.now()+(i%2?-1:1)*48*hour);await f.tick(minute);}
  assert.ok(f.files().length<=5,'at most one in five minutes: '+f.files().length);
});

test('retention: backups with a time in the future go first, and only files are counted',async t=>{
  clock(t);const f=setup(t,{keep:3});quiet(t);
  mkdirSync(f.folder);
  const name=(at,n)=>'patchplan-'+at+'-00000000-0000-4000-8000-00000000000'+n+'.sqlite',now=Date.now();
  const outside=join(f.root,'outside');writeFileSync(outside,'keep');
  const ahead=[1,2,3].map(n=>name(now+n*24*hour,n)),dated=[4,5].map(n=>name(now-n*24*hour,n));
  for(const n of [...ahead,...dated])writeFileSync(join(f.folder,n),'x');
  const folder=name(now-hour,8),link=name(now-hour,9);
  mkdirSync(join(f.folder,folder));symlinkSync(outside,join(f.folder,link));
  f.start();
  let s=f.service.status();
  assert.deepEqual([s.backup.name,s.backupAhead.name],[dated[0],ahead[2]],'neither the folder nor the link');
  s=await f.tick(minute);
  assert.deepEqual(f.files(),[...dated,folder,link,s.backup.name].sort());
  assert.equal(readFileSync(outside,'utf8'),'keep');
});

test('leftovers of a killed process are removed; finished, foreign and linked files are not',async t=>{
  const f=setup(t);
  mkdirSync(f.folder);
  const id='patchplan-1700000000000-00000000-0000-4000-8000-000000000000.sqlite';
  const outside=join(f.root,'outside');writeFileSync(outside,'keep');
  for(const n of [id,id+'.tmp',id+'.tmp-journal',id+'.tmp-wal','before-schema-2-1.sqlite','notes.tmp','x'+id+'.tmp'])writeFileSync(join(f.folder,n),'x');
  symlinkSync(outside,join(f.folder,id.replace('000000000000.s','000000000001.s')+'.tmp'));
  f.start();
  const left=f.files();
  assert.deepEqual(left.filter(n=>n.startsWith(id)),[id]);
  for(const n of ['before-schema-2-1.sqlite','notes.tmp','x'+id+'.tmp'])assert.ok(left.includes(n),n);
  assert.equal(readFileSync(outside,'utf8'),'keep');
  writeFileSync(join(f.folder,id+'.tmp'),'x'); // also before the next backup, without a restart
  await f.service.run();
  assert.equal(existsSync(join(f.folder,id+'.tmp')),false);
});

test('a process that is really killed during a backup leaves earlier backups intact and nothing unfinished after the next start',async t=>{
  const f=setup(t);
  f.db.exec("CREATE TABLE filler(x); WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<3000) INSERT INTO filler SELECT randomblob(20000) FROM n");
  const good=await snapshot(f.db,f.root,7).catch(e=>e);
  assert.match(String(good),/^patchplan-/);
  const code=`import {DatabaseSync} from 'node:sqlite';import {snapshot} from ${JSON.stringify(new URL('../backup.mjs',import.meta.url).href)};
    const db=new DatabaseSync(process.argv[1]+'/patchplan-home.sqlite');await snapshot(db,process.argv[1],7);`;
  const child=spawn(process.execPath,['--input-type=module','-e',code,f.root],{stdio:'ignore'});
  const end=Date.now()+20000;
  while(!f.files().some(n=>n.endsWith('.tmp'))&&child.exitCode===null&&Date.now()<end)await new Promise(r=>setTimeout(r,1));
  child.kill('SIGKILL');await once(child,'exit').catch(()=>{});
  assert.ok(f.files().some(n=>n.includes('.tmp')),'the kill hit the backup');
  f.start();
  assert.deepEqual(f.files(),[good]);
  const copy=new DatabaseSync(join(f.folder,good),{readOnly:true});
  assert.equal(copy.prepare('PRAGMA integrity_check').get().integrity_check,'ok');copy.close();
});

test('backup during writes and restore: a consistent state that opens as the database of a server',async t=>{
  const f=setup(t);
  f.db.exec('CREATE TABLE pair(id INTEGER PRIMARY KEY,a,b)');
  f.db.prepare("INSERT INTO rollout_workspace(id,revision,payload) VALUES(1,1,?)").run('{"hosts":[]}');
  const put=f.db.prepare('INSERT INTO pair(a,b) VALUES(?,?)');let n=0;
  const write=(count=2)=>{for(let i=0;i<count;i++){f.db.exec('BEGIN');put.run(++n,'x'.repeat(4000));put.run(-n,'y'.repeat(4000));f.db.exec('COMMIT');}};
  write(300);
  const timer=setInterval(write,3,2);
  const name=await snapshot(f.db,f.root,7);clearInterval(timer);
  const target=await restore(f.root,name,{tokens:'keep'});
  const db=openDatabase(target);
  const {rows,sum}=db.prepare('SELECT count(*) rows,sum(a) sum FROM pair').get();
  assert.ok(rows>=600&&rows%2===0&&sum===0,'only complete transactions');
  assert.equal(db.prepare('SELECT revision FROM rollout_workspace').get().revision,1);
  db.close();
});
