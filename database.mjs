// Database identity, schema version and migrations (Home 3.3.0 and later).
//
// A Home database carries its identity in PRAGMA application_id and its schema number in
// PRAGMA user_version. An empty file becomes a new database. A database with the current schema is
// opened. A database with an older supported schema is migrated after a verified copy was written.
// Everything else (created before 3.3.0, by another program or by a newer release) is refused
// without changing a single byte of it.
import {DatabaseSync} from 'node:sqlite';
import {existsSync, mkdirSync, readFileSync, statSync} from 'node:fs';
import {dirname, join} from 'node:path';

export const applicationId = 0x50504833; // "PPH3"
export const schemaVersion = 1;
// {to: <schema number>, sql: <statements>} for every step after schema 1, in order.
export const migrations = [];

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

/** Opens the server database. Nothing is written before its identity and schema are accepted. */
export function openDatabase(file, {steps, target, clock = Date.now} = {}) {
  if (existsSync(file) && statSync(file).size > 0) {
    const check = new DatabaseSync(file,{readOnly:true});
    try { databaseState(check,target); }
    catch (error) {
      if (String(error.message).startsWith('PPH_')) throw error;
      throw Error('PPH_DATABASE_UNREADABLE: The database cannot be read ('+error.message+'). It was not changed. Restore a verified snapshot.');
    } finally { check.close(); }
  }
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
