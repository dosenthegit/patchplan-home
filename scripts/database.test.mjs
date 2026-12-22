// Identity, schema version, refusal of unsupported databases and the migration path of later releases.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync} from 'node:fs';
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

test('a later release migrates step by step after a verified copy; a failed step changes nothing',t=>{
  const dir=folder(t),file=join(dir,'patchplan-home.sqlite');
  let db=openDatabase(file);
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
  assert.throws(()=>openDatabase(file),/PPH_DATABASE_NEWER/,'no silent downgrade');
  assert.throws(()=>openDatabase(file,{steps,target:5}),/Missing database migration to schema 5|to schema 4/);
});

test('a snapshot of an unsupported database is not restored',async t=>{
  const dir=folder(t),name='patchplan-1700000000000-12345678-1234-1234-1234-123456789012.sqlite';
  const {mkdirSync}=await import('node:fs');mkdirSync(join(dir,'backups'));
  const db=new DatabaseSync(join(dir,'backups',name));
  db.exec("CREATE TABLE rollout_workspace(payload);CREATE TABLE schedule_plan(id);PRAGMA user_version=2");db.close();
  await assert.rejects(()=>restore(dir,name,{tokens:'revoke'}),/PPH_DATABASE_UNSUPPORTED/);
  assert.deepEqual(readdirSync(dir),['backups']);
});
