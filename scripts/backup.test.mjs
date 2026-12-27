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
  const f={root,db,folder:join(root,'backups'),settings:{...defaults,...settings},mails:[]};
  const schedule={rebootRequiredHosts:()=>[],ops:{settings:()=>f.settings,health:()=>[]}};
  f.start=()=>f.service=service(db,root,schedule,{notify:async(to,text)=>{f.mails.push(text);return to;}});
  f.files=()=>existsSync(f.folder)?readdirSync(f.folder).sort():[];
  f.tick=async ms=>{t.mock.timers.tick(ms);f.service.tick();await f.service.stop();return f.service.status();};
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
  assert.deepEqual(f.service.status(),{backup:null,backupFailure:null,backupNext:Date.now(),mailError:undefined,lastMail:undefined});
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
