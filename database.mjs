// Database identity, schema version and migrations (Home 3.3.0 and later).
//
// A Home database carries its identity in PRAGMA application_id and its schema number in
// PRAGMA user_version. An empty file becomes a new database. A database with the current schema is
// opened. A database with an older supported schema is migrated after a verified copy was written.
// Everything else (created before 3.3.0, by another program or by a newer release) is refused
// without changing a single byte of it and without a new file beside it.
import {DatabaseSync} from 'node:sqlite';
import {copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync} from 'node:fs';
import {dirname, join} from 'node:path';
import {pathToFileURL} from 'node:url';

export const applicationId = 0x50504833; // "PPH3"
export const schemaVersion = 3;
// {to: <schema number>, sql: <statements>} for every step after schema 1, in order.
const file = n => readFileSync(new URL('./database/migrate-'+n+'.sql',import.meta.url),'utf8');
export const migrations = [{to:2,get sql(){ return file(2); }},{to:3,get sql(){ return file(3); }}];

const pragma = (db,name) => db.prepare('PRAGMA '+name).get()[name];
const objects = db => db.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").get().n;

/** 'empty', 'current' or 'older'; throws for a database that this release must not touch. */
export function databaseState(db, target = schemaVersion) {
  const id = pragma(db,'application_id'), version = pragma(db,'user_version');
  if (!objects(db) && id === 0 && version === 0) return 'empty';
  if (id !== applicationId)
    throw Error('PPH_DATABASE_UNSUPPORTED: This database was not created by Patchplan Home 3.3.0 or later. It was not changed. '+
      'Keep it for reference and start with an empty data volume; hosts are enrolled again (see README, "Older installations").');
  if (version > target || version < 1)
    throw Error('PPH_DATABASE_NEWER: The database has schema '+version+', this release supports up to '+target+'. It was not changed. '+
      'Use the newer release, or restore a snapshot that was taken before the upgrade.');
  // Schema 2 of an unpublished test build (0d99b22) had another ops_expected. It is refused like any unknown one.
  if (db.prepare("SELECT 1 FROM sqlite_master WHERE name='schedule_attempt'").get() && !db.prepare("SELECT 1 FROM pragma_table_info('ops_expected') WHERE name='ordered'").get())
    throw Error('PPH_DATABASE_UNSUPPORTED: The database was written by an unpublished test build of 3.4.1. It was not changed. '+
      'Restore the copy from before that build, or start with an empty data volume.');
  return version === target ? 'current' : 'older';
}

function transaction(db, work) {
  db.exec('BEGIN IMMEDIATE');
  try { work(); db.exec('COMMIT'); }
  catch (error) { db.exec('ROLLBACK'); throw error; }
}

/** Creates the schema in an empty database or applies the missing migrations. */
export function prepareDatabase(db, {steps = migrations, target = schemaVersion, beforeMigration} = {}) {
  const state = databaseState(db,target);
  if (state === 'empty') transaction(db,()=>{
    db.exec(readFileSync(new URL('./database/schema-1.sql',import.meta.url),'utf8'));
    db.exec('PRAGMA application_id='+applicationId+';PRAGMA user_version=1;');
  });
  let version = pragma(db,'user_version');
  if (version < target) {
    if (state === 'older') beforeMigration?.(version);
    for (const step of steps) {
      if (step.to !== version+1) { if (step.to <= version) continue; throw Error('Missing database migration to schema '+(version+1)); }
      transaction(db,()=>{
        db.exec(step.sql);
        if (db.prepare('PRAGMA foreign_key_check').get()) throw Error('Database migration to schema '+step.to+' left invalid references');
        db.exec('PRAGMA user_version='+step.to);
      });
      version = step.to;
    }
    if (version !== target) throw Error('Missing database migration to schema '+target);
  }
  return db;
}

const inspection = '.patchplan-inspect-';
/** Copies that an earlier process could not remove because it was killed. Only what inspect() itself
 *  creates is touched: a real folder of this user with that exact name, older than an hour (a second
 *  process may be reading its own), that holds nothing but the copy. Never a reason to refuse. */
function removeStaleCopies(parent) {
  for (const name of readdirSync(parent).filter(n=>/^\.patchplan-inspect-[A-Za-z0-9]{6}$/.test(n))) try {
    const folder = join(parent,name), info = lstatSync(folder);
    if (info.isDirectory() && info.uid === process.getuid?.() && Date.now()-info.mtimeMs > 3600000 &&
        readdirSync(folder).every(n=>/^copy\.sqlite(-wal|-shm|-journal)?$/.test(n))) rmSync(folder,{recursive:true});
  } catch (error) { console.warn('PPH_DATABASE: could not remove '+name+': '+error.code); }
}

/** Checks identity and schema without touching the file or its folder's -wal and -shm files.
 *  Even a read-only connection creates a -shm file beside a WAL database, so the file is opened as
 *  immutable. That ignores a write-ahead log: after an unclean stop, a copy with the log is read in a
 *  new private folder of its own (not in /tmp, which is small in the container). */
function inspect(file, target) {
  const filled = name => existsSync(name) && statSync(name).size > 0;
  let check, folder;
  try {
    if (filled(file+'-wal') || filled(file+'-journal')) {
      removeStaleCopies(dirname(file));
      folder = mkdtempSync(join(dirname(file),inspection));
      const copy = join(folder,'copy.sqlite');
      for (const part of ['','-wal','-journal']) if (filled(file+part)) copyFileSync(file+part,copy+part);
      check = new DatabaseSync(copy);
    } else {
      const url = pathToFileURL(file);
      url.searchParams.set('immutable','1');
      check = new DatabaseSync(url,{readOnly:true});
    }
    databaseState(check,target);
  } catch (error) {
    if (String(error.message).startsWith('PPH_')) throw error;
    // The file system refused the copy (full disk, permissions): that says nothing about the database.
    if (error.syscall) throw Error('PPH_DATABASE_NOT_CHECKED: The database could not be checked ('+error.code+' '+error.syscall+'). It was not changed. '+
      'Make room or correct the permissions of its folder and start again.');
    throw Error('PPH_DATABASE_UNREADABLE: The database cannot be read ('+error.message+'). It was not changed. Restore a verified snapshot.');
  } finally {
    check?.close();
    // Only the folder that this call created, and never instead of the result above.
    if (folder) try { rmSync(folder,{recursive:true,force:true}); }
    catch (error) { console.warn('PPH_DATABASE: could not remove '+folder+': '+error.code); }
  }
}

/** Opens the server database. Nothing is written before its identity and schema are accepted. */
export function openDatabase(file, {steps, target, clock = Date.now} = {}) {
  if (existsSync(file) && statSync(file).size > 0) inspect(file,target);
  const db = new DatabaseSync(file);
  try {
    db.exec('PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = ON;');
    prepareDatabase(db,{steps,target,beforeMigration(version){
      const folder = join(dirname(file),'backups');
      mkdirSync(folder,{recursive:true,mode:0o700});
      const copy = join(folder,'before-schema-'+(version+1)+'-'+clock()+'.sqlite');
      db.prepare('VACUUM INTO ?').run(copy);
      const verify = new DatabaseSync(copy,{readOnly:true});
      try { if (verify.prepare('PRAGMA integrity_check').get().integrity_check !== 'ok') throw Error('The copy before the database migration is not valid'); }
      finally { verify.close(); }
      console.log('PPH_DATABASE: copy before migration written to '+copy);
    }});
  } catch (error) { db.close(); throw error; }
  return db;
}
