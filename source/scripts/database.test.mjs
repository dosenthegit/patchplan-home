// Identity, schema version, refusal of unsupported databases and the migration path of later releases.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {spawnSync} from 'node:child_process';
import {chmodSync, chownSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, utimesSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {applicationId, databaseState, migrations, openDatabase, prepareDatabase, schemaVersion} from '../database.mjs';
import {scheduler} from '../schedule.mjs';
import {restore} from '../backup.mjs';

function folder(t) {
  const dir=mkdtempSync(join(tmpdir(),'pph-db-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  return dir;
}
const sha=file=>createHash('sha256').update(readFileSync(file)).digest('hex');
const info=db=>[db.prepare('PRAGMA application_id').get().application_id,db.prepare('PRAGMA user_version').get().user_version];

test('a new database gets the identity and the current schema, and opens again unchanged',t=>{
  const file=join(folder(t),'patchplan-home.sqlite');
  let db=openDatabase(file);
  assert.deepEqual(info(db),[applicationId,schemaVersion]);
  db.exec("INSERT INTO rollout_workspace(id,revision,payload) VALUES(1,1,'{\"hosts\":[]}')");
  scheduler(db);
  db.close();
  db=openDatabase(file);
  assert.equal(databaseState(db),'current');
  assert.equal(db.prepare('SELECT count(*) AS n FROM rollout_workspace').get().n,1);
  db.close();
  assert.equal(schemaVersion,1+migrations.length,'every schema number needs its migration');
});

test('older, foreign, newer and damaged databases are refused without changing a byte',t=>{
  const dir=folder(t);
  const cases={
    'before-3.3.0':[db=>db.exec("CREATE TABLE rollout_workspace(id INTEGER PRIMARY KEY,revision INTEGER,payload TEXT);CREATE TABLE schedule_plan(id TEXT);PRAGMA user_version=2;"),/PPH_DATABASE_UNSUPPORTED.*not changed.*empty data volume/],
    'other-program':[db=>db.exec('CREATE TABLE notes(id);PRAGMA application_id=42;PRAGMA user_version=1;'),/PPH_DATABASE_UNSUPPORTED/],
    'numbers-only':[db=>db.exec('PRAGMA user_version=2;'),/PPH_DATABASE_UNSUPPORTED/],
    'newer':[db=>{prepareDatabase(db);db.exec('PRAGMA user_version=99');},/PPH_DATABASE_NEWER.*schema 99.*not changed/],
    'schema-zero':[db=>{prepareDatabase(db);db.exec('PRAGMA user_version=0');},/PPH_DATABASE_NEWER/],
  };
  for(const [name,[create,message]] of Object.entries(cases)){
    const file=join(dir,name+'.sqlite'),db=new DatabaseSync(file);
    create(db);db.close();
    const before=sha(file);
    assert.throws(()=>openDatabase(file),message,name);
    assert.equal(sha(file),before,name+' was changed');
  }
  const damaged=join(dir,'damaged.sqlite');
  writeFileSync(damaged,Buffer.alloc(4096,7));
  const before=sha(damaged);
  assert.throws(()=>openDatabase(damaged),/PPH_DATABASE_UNREADABLE.*not changed/);
  assert.equal(sha(damaged),before);
  assert.equal(readdirSync(dir).filter(n=>/-wal$|-shm$|-journal$/.test(n)).length,0);
});

// G6: also a read-only connection to a WAL database creates a -shm file, and closing it can write.
test('a refused WAL database keeps its bytes, its log and its folder exactly as they were',t=>{
  const root=folder(t);
  const all=dir=>Object.fromEntries(readdirSync(dir).sort().map(n=>[n,sha(join(dir,n))]));
  const kinds={
    foreign:[db=>db.exec('CREATE TABLE notes(id);PRAGMA application_id=42;PRAGMA user_version=1;'),/PPH_DATABASE_UNSUPPORTED/],
    old:[db=>db.exec('CREATE TABLE rollout_workspace(id INTEGER PRIMARY KEY);PRAGMA user_version=2;'),/PPH_DATABASE_UNSUPPORTED/],
    newer:[db=>{prepareDatabase(db);db.exec('PRAGMA user_version=99');},/PPH_DATABASE_NEWER/],
  };
  for(const [name,[create,message]] of Object.entries(kinds)){
    const live=join(root,name+' #1.sqlite'),db=new DatabaseSync(live);
    db.exec('PRAGMA journal_mode=WAL;PRAGMA wal_autocheckpoint=0;');create(db);
    // As after a power loss: identity and schema exist only in the log.
    const crashed=join(root,name+'-crashed');mkdirSync(crashed);
    for(const part of ['','-wal'])copyFileSync(live+part,join(crashed,'home.sqlite'+part));
    db.close();
    const clean=join(root,name+'-clean');mkdirSync(clean);copyFileSync(live,join(clean,'home.sqlite'));
    for(const dir of [crashed,clean]){
      const before=all(dir);
      assert.equal(Object.keys(before).length,dir===crashed?2:1);
      assert.throws(()=>openDatabase(join(dir,'home.sqlite')),message,dir);
      assert.deepEqual(all(dir),before,dir);
    }
  }
  // The own database after a power loss opens with everything that was committed.
  const file=join(root,'own.sqlite'),db=openDatabase(file);
  db.exec("INSERT INTO rollout_workspace(id,revision,payload) VALUES(1,7,'{}')");
  const dir=join(root,'own');mkdirSync(dir);
  for(const part of ['','-wal'])copyFileSync(file+part,join(dir,'home.sqlite'+part));
  db.close();
  const again=openDatabase(join(dir,'home.sqlite'));
  assert.equal(again.prepare('SELECT revision FROM rollout_workspace').get().revision,7);
  again.close();
  assert.deepEqual(readdirSync(dir),['home.sqlite']);
});

test('the inspection uses and removes only its own temporary folder',t=>{
  const root=folder(t),file=join(root,'home.sqlite'),live=join(root,'live.sqlite');
  const db=openDatabase(live);
  db.exec("INSERT INTO rollout_workspace(id,revision,payload) VALUES(1,7,'{}')");
  const crash=()=>{for(const part of ['','-wal'])copyFileSync(live+part,file+part);};
  const old=new Date(Date.now()-2*3600000), at=(name,when)=>utimesSync(join(root,name),when,when);
  // Not ours: other names, a file, a link, a folder with other content, one that is still in use.
  const outside=join(root,'outside');mkdirSync(outside);writeFileSync(join(outside,'copy.sqlite'),'keep');
  for(const name of ['.patchplan-inspect','.patchplan-inspect-toolong1','.patchplan-inspect-other1','.patchplan-inspect-recent']){mkdirSync(join(root,name));writeFileSync(join(root,name,'copy.sqlite'),'keep');}
  writeFileSync(join(root,'.patchplan-inspect-other1','notes.txt'),'keep');
  writeFileSync(join(root,'.patchplan-inspect-aFile1'),'keep');
  symlinkSync(outside,join(root,'.patchplan-inspect-aLink1'));
  for(const name of ['.patchplan-inspect','.patchplan-inspect-toolong1','.patchplan-inspect-other1','.patchplan-inspect-aFile1','outside'])at(name,old);
  const foreign=readdirSync(root).filter(n=>n.startsWith('.patchplan-inspect'));
  // Left behind by a killed process.
  mkdirSync(join(root,'.patchplan-inspect-Killed'));writeFileSync(join(root,'.patchplan-inspect-Killed','copy.sqlite-wal'),'x');at('.patchplan-inspect-Killed',old);
  crash();
  const again=openDatabase(file);
  assert.equal(again.prepare('SELECT revision FROM rollout_workspace').get().revision,7);
  again.close();
  assert.deepEqual(readdirSync(root).filter(n=>n.startsWith('.patchplan-inspect')).sort(),foreign.sort());
  for(const name of foreign.filter(n=>n!=='.patchplan-inspect-aFile1'))assert.equal(readFileSync(join(root,name,'copy.sqlite'),'utf8'),'keep',name);
  // Also without a log, where no folder is needed, an existing one is never touched.
  openDatabase(file).close();
  assert.ok(existsSync(join(root,'.patchplan-inspect','copy.sqlite')));
  db.close();
});

// Runs under every account of a Unix system: root starts the check as an ordinary user, an ordinary
// user runs it as itself. File modes do not stop root. The module is loaded first, because the source
// may lie below a home directory that only its owner may enter.
test('a folder that cannot take the temporary copy is reported as such, not as a damaged database',t=>{
  const privileged=process.getuid()===0,user=privileged?65534:process.getuid();
  const root=folder(t),live=join(root,'live.sqlite'),dir=join(root,'data'),file=join(dir,'home.sqlite');
  const db=openDatabase(live);
  mkdirSync(dir);for(const part of ['','-wal']){copyFileSync(live+part,file+part);if(privileged)chownSync(file+part,65534,65534);}
  db.close();
  chmodSync(root,0o755);chmodSync(dir,0o555);
  const before=[sha(file),sha(file+'-wal')];
  const run=spawnSync(process.execPath,['--input-type=module','-e',`const {openDatabase}=await import(process.argv[1]);if(process.getuid()===0){process.setgroups([]);process.setgid(65534);process.setuid(65534);}console.log(process.getuid());try{openDatabase(process.argv[2]);console.log('opened')}catch(e){console.log(e.message)}`,
    new URL('../database.mjs',import.meta.url).href,file],{encoding:'utf8',cwd:'/'});
  chmodSync(dir,0o755); // so that every user can remove the folder again
  assert.match(run.stdout,new RegExp(`^${user}\nPPH_DATABASE_NOT_CHECKED: .*EACCES mkdtemp.*not changed`),run.stdout+run.stderr);
  assert.deepEqual([sha(file),sha(file+'-wal')],before);
  assert.deepEqual(readdirSync(dir).sort(),['home.sqlite','home.sqlite-wal']);
});

test('a later release migrates step by step after a verified copy; a failed step changes nothing',t=>{
  const dir=folder(t),file=join(dir,'patchplan-home.sqlite');
  let db=openDatabase(file,{steps:[],target:1});
  db.exec("INSERT INTO rollout_workspace(id,revision,payload) VALUES(1,7,'{\"hosts\":[]}');INSERT INTO security_audit(at,actor,role,method,path,status) VALUES(1,'a','admin','POST','/x',200)");
  db.close();
  const steps=[{to:2,sql:'ALTER TABLE host_boot ADD COLUMN lab TEXT;'},{to:3,sql:"CREATE TABLE lab(id INTEGER PRIMARY KEY);INSERT INTO lab VALUES(1);"}];
  const broken=[steps[0],{to:3,sql:'CREATE TABLE lab(id);INSERT INTO missing VALUES(1);'}];
  assert.throws(()=>openDatabase(file,{steps:broken,target:3,clock:()=>1}),/missing/);
  db=openDatabase(file,{steps,target:2,clock:()=>2}); // the first step was completed and is kept
  assert.deepEqual(info(db),[applicationId,2]);
  assert.equal(db.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name='lab'").get().n,0);
  db.close();
  db=openDatabase(file,{steps,target:3,clock:()=>3});
  assert.deepEqual(info(db),[applicationId,3]);
  assert.equal(db.prepare('SELECT revision FROM rollout_workspace').get().revision,7);
  assert.equal(db.prepare('SELECT count(*) AS n FROM security_audit').get().n,1);
  db.close();
  assert.deepEqual(readdirSync(join(dir,'backups')).sort(),['before-schema-2-1.sqlite','before-schema-3-3.sqlite']);
  const copy=new DatabaseSync(join(dir,'backups/before-schema-2-1.sqlite'),{readOnly:true});
  assert.deepEqual(info(copy),[applicationId,1]);copy.close();
  assert.throws(()=>openDatabase(file,{steps,target:2}),/PPH_DATABASE_NEWER/,'no silent downgrade');
  assert.throws(()=>openDatabase(file,{steps,target:5}),/Missing database migration to schema 5|to schema 4/);
});

// N04: what was approved before the upgrade stays exactly that. Only a person chooses "latest".
test('N04: schema 3 keeps what every schedule and run was approved for, from schema 1 and from schema 2',t=>{
  for(const from of [1,2]){
    const dir=folder(t),file=join(dir,'patchplan-home.sqlite');let db=openDatabase(file,{steps:migrations.filter(m=>m.to<=from),target:from});
    const plan=db.prepare("INSERT INTO schedule_plan(id,name,action,packages,targets,wall,repeat,window_minutes,parallel,next_due) VALUES(?,?,?,?,'[{\"id\":\"h\",\"channel\":\"linux\",\"version\":\"2\",\"exact\":true}]','2027-01-01T01:00','daily',60,1,1)");
    const run=db.prepare("INSERT INTO schedule_run(id,plan_id,due,deadline,name,action,packages,parallel) VALUES(?,?,1,2,?,?,?,1)"),result=db.prepare("INSERT INTO schedule_result(run_id,host,hostname,channel,state,reservation,reservation_expires) VALUES(?,'h','h','linux',?,?,?)");
    const rows=[['named','linux','["openssl"]','exact'],['kb','windows-update','["KB5000001"]','exact'],['bulk','winget','[]','all'],['restart','reboot','[]','none'],['scan','trivy','[]','none']];
    for(const [id,action,packages] of rows){plan.run(id,id,action,packages);run.run('r-'+id,id,id,action,packages);result.run('r-'+id,id==='named'?'waiting':'installed',id==='named'?'abc':null,id==='named'?99:null);}
    const before=db.prepare('SELECT * FROM schedule_result ORDER BY rowid').all().map(({retry_protocol,active_attempt_id,attempt_count,first_claimed,first_busy_at,last_busy_at,last_busy_code,next_eligible_at,excluded,...row})=>row);db.close();
    db=openDatabase(file,{clock:()=>5});assert.deepEqual(info(db),[applicationId,3]);
    for(const table of ['schedule_plan','schedule_run'])assert.deepEqual(db.prepare('SELECT action,intent FROM '+table+' ORDER BY rowid').all().map(r=>r.intent),rows.map(r=>r[3]),table+' from schema '+from);
    assert.equal(JSON.parse(db.prepare("SELECT targets FROM schedule_plan WHERE id='named'").get().targets)[0].version,'2','the chosen version stays');
    assert.deepEqual(db.prepare('SELECT * FROM schedule_result ORDER BY rowid').all().map(row=>Object.fromEntries(Object.entries(row).filter(([key])=>key in before[0]))),before);
    assert.throws(()=>db.exec("UPDATE schedule_plan SET intent='everything'"),/CHECK/);assert.equal(readdirSync(join(dir,'backups')).length,1);
    db.exec("INSERT INTO schedule_plan(id,name,action,packages,targets,wall,repeat,window_minutes,parallel) VALUES('forgotten','x','linux','[]','[]','x','once',60,1)");
    assert.equal(db.prepare("SELECT intent FROM schedule_plan WHERE id='forgotten'").get().intent,'exact','the default is the narrowest');db.close();
  }
});

test('X-10: the schema 2 of an unpublished test build is refused unchanged',t=>{
  const dir=folder(t),file=join(dir,'patchplan-home.sqlite');
  const sql=migrations[0].sql,column=/^ALTER TABLE ops_expected ADD COLUMN ordered .*$/m;
  assert.match(sql,column);
  openDatabase(file,{steps:[{to:2,sql:sql.replace(column,'')}],target:2}).close();
  const before=readFileSync(file);
  assert.throws(()=>openDatabase(file),/PPH_DATABASE_UNSUPPORTED: .*unpublished test build/);
  assert.deepEqual(readFileSync(file),before);
  assert.deepEqual(readdirSync(dir),['patchplan-home.sqlite']);
});

test('a snapshot of an unsupported database is not restored',async t=>{
  const dir=folder(t),name='patchplan-1700000000000-12345678-1234-1234-1234-123456789012.sqlite';
  const {mkdirSync}=await import('node:fs');mkdirSync(join(dir,'backups'));
  const db=new DatabaseSync(join(dir,'backups',name));
  db.exec("CREATE TABLE rollout_workspace(payload);CREATE TABLE schedule_plan(id);PRAGMA user_version=2");db.close();
  await assert.rejects(()=>restore(dir,name,{tokens:'revoke'}),/PPH_DATABASE_UNSUPPORTED/);
  assert.deepEqual(readdirSync(dir),['backups']);
});
