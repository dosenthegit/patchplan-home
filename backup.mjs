import {DatabaseSync,backup} from 'node:sqlite';
import {join} from 'node:path';
import {databaseState} from './database.mjs';
import {mkdirSync,renameSync,rmSync,readdirSync,existsSync,lstatSync,statfsSync} from 'node:fs';
import {randomUUID} from 'node:crypto';
import {alertRecipients} from './operations.mjs';

const pattern=/^patchplan-\d{13}-[a-f0-9-]{36}\.sqlite$/;
const unfinished=/^(patchplan-\d{13}-[a-f0-9-]{36}\.sqlite)\.tmp(?:-journal|-wal|-shm)?$/;
const active=new Set(); // copies that this process is writing now
const spare=16*1024*1024; // left free for the live database on the same volume
const removeCopy=file=>{for(const s of ['','-journal','-wal','-shm'])rmSync(file+'.tmp'+s,{force:true});};
// What a process that was killed left behind. Only regular files with the exact name of an unfinished copy;
// finished backups, copies before a migration and everything else in the folder stay.
function cleanUnfinished(folder){
  for(const name of readdirSync(folder)){
    const base=unfinished.exec(name)?.[1];
    if(!base||active.has(base))continue;
    const file=join(folder,name);
    try{if(lstatSync(file).isFile())rmSync(file,{force:true});}
    catch(e){console.warn('PPH_BACKUP: could not remove the unfinished copy '+name+': '+(e.code||'error'));}
  }
}
// The newest finished backup that is really in the folder. A file gets this name only after its verification.
// Names from the future (the clock was wrong) do not count.
function newestBackup(root,now){
  let names;
  try{names=readdirSync(join(root,'backups'));}catch{return null;}
  const name=names.filter(n=>pattern.test(n)&&Number(n.slice(10,23))<=now+60000).sort().at(-1);
  return name?{at:Number(name.slice(10,23)),name}:null;
}
function verify(file){
  const copy=new DatabaseSync(file,{readOnly:true});
  try {
    if(copy.prepare('PRAGMA integrity_check').get().integrity_check!=='ok'||copy.prepare('PRAGMA foreign_key_check').get())
      throw Error('SQLite integrity check failed');
    if(databaseState(copy)!=='current')throw Error('Snapshot has another database schema; restore it with the release that created it');
    copy.prepare('SELECT payload FROM rollout_workspace LIMIT 1').get();
    copy.prepare('SELECT id FROM schedule_plan LIMIT 1').get();
  }finally{copy.close();}
}
export async function snapshot(db,root,keep){
  const folder=join(root,'backups');
  mkdirSync(folder,{recursive:true,mode:0o700});
  const name='patchplan-'+Date.now()+'-'+randomUUID()+'.sqlite';
  const file=join(folder,name);
  active.add(name);
  try{
    cleanUnfinished(folder);
    const disk=statfsSync(folder),size=db.prepare('PRAGMA page_count').get().page_count*db.prepare('PRAGMA page_size').get().page_size;
    if(disk.bavail*disk.bsize<size+spare)throw Object.assign(Error('Not enough free space for a backup'),{code:'ENOSPC'});
    await backup(db,file+'.tmp');
    const copy=new DatabaseSync(file+'.tmp');
    try{copy.exec('PRAGMA journal_mode=DELETE');}finally{copy.close();}
    verify(file+'.tmp');
    renameSync(file+'.tmp',file);
    // Only now, with a new verified backup in place, may an old one go. A failure here does not undo the backup.
    for(const old of readdirSync(folder).filter(n=>pattern.test(n)&&n!==name).sort().reverse().slice(keep-1))
      try{rmSync(join(folder,old));}catch(e){console.warn('PPH_BACKUP: could not remove the old backup '+old+': '+(e.code||'error'));}
    return name;
  }finally{active.delete(name);removeCopy(file);}
}
// Restore to a new file only. Never replace a live database or its WAL.
// H-13 (3.3.0): the operator must decide about agent tokens. A snapshot contains the tokens that
// were valid when it was taken, including tokens revoked since then.
//   revoke  every agent token is replaced by an unusable random value; each host enrolls again
//           with a fresh code (recommended after a compromise or when tokens were revoked).
//   keep    a snapshot token stays valid only if the current database still holds the same token
//           for the same host and channel. Tokens revoked or rotated after the snapshot, and
//           registrations removed since, are replaced, so a restore never re-enables a revoked
//           token. Without a readable current database there is nothing to reconcile against,
//           so keep is refused and revoke is the only choice.
// Sessions live only in memory and end with the restart that activates the restored file.
export async function restore(root,name,{tokens,live=join(root,'patchplan-home.sqlite')}={}){
  if(!pattern.test(name))throw Error('Invalid snapshot name');
  if(tokens!=='revoke'&&tokens!=='keep')throw Error('Choose --tokens=revoke or --tokens=keep');
  const source=join(root,'backups',name),target=join(root,'restored.sqlite');
  if(['','-wal','-shm','-journal'].some(s=>existsSync(target+s)))throw Error('Restore destination already exists');
  verify(source);
  let current=null;
  if(tokens==='keep'){
    if(!existsSync(live))throw Error('--tokens=keep needs the current database to carry over revocations; use --tokens=revoke');
    const db=new DatabaseSync(live,{readOnly:true});
    try{current=new Map(db.prepare('SELECT host,channel,token_hash FROM schedule_runner').all()
      .map(r=>[JSON.stringify([r.host,r.channel]),Buffer.from(r.token_hash)]));}
    catch{throw Error('--tokens=keep could not read agent tokens from the current database; use --tokens=revoke');}
    finally{db.close();}
  }
  const old=new DatabaseSync(source,{readOnly:true});
  try{await backup(old,target);}finally{old.close();}
  const db=new DatabaseSync(target);
  let replaced=0;
  try{
    db.exec(`BEGIN;
      UPDATE schedule_plan SET cancelled=1,next_due=NULL;
      UPDATE schedule_result SET state='cancelled',finished=unixepoch()*1000,reservation=NULL WHERE state='waiting';
      UPDATE schedule_result SET state='unknown',finished=unixepoch()*1000,reservation=NULL WHERE state='running';
      UPDATE report_definition SET enabled=0,next_due=NULL;
      DELETE FROM agent_enrollment;
      ${tokens==='revoke'?'UPDATE schedule_runner SET token_hash=randomblob(32),last_seen=NULL;':''}
      COMMIT;`);
    if(current){
      const replace=db.prepare('UPDATE schedule_runner SET token_hash=randomblob(32),last_seen=NULL WHERE host=? AND channel=?');
      db.exec('BEGIN');
      try{
        for(const r of db.prepare('SELECT host,channel,token_hash FROM schedule_runner').all()){
          const now=current.get(JSON.stringify([r.host,r.channel]));
          if(!now||!Buffer.from(r.token_hash).equals(now)){replace.run(r.host,r.channel);replaced++;}
        }
        db.exec('COMMIT');
      }catch(error){db.exec('ROLLBACK');throw error;}
    }
    db.prepare("INSERT INTO security_audit(at,actor,role,method,path,status,subject) VALUES (?,?,?,?,?,?,?)")
      .run(Date.now(),'local-restore','operator','RESTORE','/data/restored.sqlite',200,'snapshot '+name+', agent tokens '+(tokens==='revoke'?'revoked':'kept ('+replaced+' revoked or changed since the snapshot were replaced)'));
  }finally{db.close();}
  verify(target);
  return target;
}
if(import.meta.main){
  process.umask(0o077);
  const args=process.argv.slice(2);
  const mode=args.find(a=>a.startsWith('--tokens='))?.slice('--tokens='.length);
  const name=args.find(a=>!a.startsWith('--'));
  if(args.length!==2||!name||!['revoke','keep'].includes(mode)){
    console.error('Usage: node backup.mjs <snapshot> --tokens=revoke|keep\n  revoke: every agent enrolls again (recommended after a compromise)\n  keep:   snapshot tokens that are still valid in the current database stay valid; tokens revoked or changed since the snapshot are replaced');
    process.exit(2);
  }
  const target=await restore(process.env.PATCHPLAN_DATA_DIR||'/data',name,{tokens:mode});
  console.log(target);
  if(mode==='keep'){
    const db=new DatabaseSync(target,{readOnly:true});
    try{console.warn('Restore: agent '+db.prepare("SELECT subject FROM security_audit WHERE method='RESTORE' ORDER BY id DESC").get().subject.replace(/^snapshot [^,]+, agent /,''));}finally{db.close();}
  }
  else console.warn('All agent tokens were revoked. Enroll each host again with a fresh code.');
}
export function service(db,root,schedule,reporting){
  const read=k=>JSON.parse(db.prepare('SELECT value FROM ops_state WHERE key=?').get(k)?.value||'null');
  const save=(k,v)=>db.prepare('INSERT OR REPLACE INTO ops_state VALUES(?,?)').run(k,JSON.stringify(v));
  let copying,sending,next=0,failure;
  // 3.3.0 kept one record for both results, so a failure hid the last success. "backup" is still written after a
  // success, for a rollback; the failure has its own record. "since" is the first failure of an unbroken series.
  function backupFailure(){
    if(failure)return failure;
    const old=read('backup');
    return read('backupFailure')??(old?.error?{at:old.at,since:old.at}:null);
  }
  function saveFailure(value){
    failure=value; // also when the full disk refuses the record
    try{save('backupFailure',value);}catch(e){console.error('PPH_BACKUP: the backup status could not be saved: '+(e.code||'error'));}
  }
  function backupStatus(now=Date.now()){
    const success=newestBackup(root,now),failed=backupFailure(),hours=schedule.ops.settings().backupHours;
    const open=failed&&!failed.resolved;
    // A failure from the future (the clock was set back) must not stop the backups until then.
    return {success,failed,next:!hours?null:open?(failed.at>now?now:failed.at+300000):success?success.at+hours*3600000:now};
  }
  try{cleanUnfinished(join(root,'backups'));}catch{} // no backup folder yet
  function run(){
    if(!copying)copying=snapshot(db,root,schedule.ops.settings().keep)
      .then(name=>{
        const failed=backupFailure(); // before the record that 3.3.0 may have left is replaced
        try{save('backup',{at:Date.now(),name});}catch(e){console.error('PPH_BACKUP: the backup status could not be saved: '+(e.code||'error'));}
        if(failed&&!failed.resolved)saveFailure({...failed,resolved:true});
        return name;
      })
      .catch(e=>{
        const at=Date.now(),failed=backupFailure();
        saveFailure({at,since:failed&&!failed.resolved?failed.since:at,...(e.code==='ENOSPC'||e.errcode===13)&&{reason:'space'}});
        throw e;
      }).finally(()=>{copying=null;});
    return copying;
  }
  async function alert(to){
    const {valid,invalid}=alertRecipients(to),previous=read('alerts'),active=new Map();
    const restart=new Set(schedule.rebootRequiredHosts());
    for(const h of schedule.ops.health()){
      function add(kind,code){
        active.set(JSON.stringify([h.id,h.channel,code]),[h.name,h.channel,kind].join(' · '));
      }
      if(h.contact==='Offline')add('Offline','offline');
      if(['unknown','failed','action'].includes(h.installation))add('Installation '+h.installation,h.installation+'-'+h.installedAt);
      if(['unknown','failed','action'].includes(h.job)&&h.jobTime!==h.installedAt)add(h.job,h.job+'-'+h.jobTime);
      if(restart.delete(h.id))add('Restart required','restart');
    }
    // One alert for each unbroken series of failures: the key stays the same until a backup has succeeded.
    const {failed}=backupStatus();
    if(failed&&!failed.resolved&&schedule.ops.settings().backupHours)
      active.set(JSON.stringify(['server','backup','failed-'+failed.since]),'Patchplan server · backup · Failed'+(failed.reason==='space'?' · not enough free space':'')+' · earlier backups are kept');
    // Everyone on the previous list has got the previous "keys", except what "missing" names for a recipient.
    // Who is new on the list has got nothing yet.
    const keys=[...active.keys()],earlier=new Set(previous?.to?alertRecipients(previous.to).valid.keys():[]),missing=new Map();
    for(const r of valid.keys()){
      const got=new Set(earlier.has(r)?previous.keys:[]).difference(new Set(previous?.missing?.[r]));
      const ids=keys.filter(id=>!got.has(id));
      if(ids.length)missing.set(r,ids);
    }
    let at=previous?.at;
    function store(delivered){
      const failed=missing.size>0||keys.length>0&&invalid.length>0;
      if(delivered&&!failed)at=Date.now();
      const next={to,keys,at,...missing.size&&{missing:Object.fromEntries(missing)},...failed&&{error:true}};
      if(JSON.stringify(next)!==JSON.stringify(previous))save('alerts',next);
    }
    // One message for all who lack the same alerts. Whoever has got it is saved at once and gets no second copy.
    const groups=Map.groupBy(missing.keys(),r=>JSON.stringify(missing.get(r)));
    for(const [ids,recipients] of groups){
      const text=JSON.parse(ids).map(id=>active.get(id)).join('\n');
      for(const r of await reporting.notify(recipients.map(r=>valid.get(r)),text).catch(()=>[]))missing.delete(r);
      store(true);
    }
    if(!groups.size)store(false);
  }
  return {run,status(){
    const a=read('alerts'),b=backupStatus();
    return {backup:b.success,backupFailure:b.failed,backupNext:b.next,mailError:a?.error,lastMail:a?.at};
  },tick(){
    const now=Date.now();
    if(next>now)return;
    next=now+60000;
    const s=schedule.ops.settings(),due=backupStatus(now).next;
    if(due!==null&&due<=now&&!copying)
      run().catch(e=>console.error('PPH_BACKUP: the database backup failed ('+(e.code||'error')+'). Earlier backups are kept. Next attempt in five minutes.'));
    if(!sending&&s.alerts)sending=alert(s.alerts).catch(()=>save('alerts',{...read('alerts'),error:true})).finally(()=>{sending=null;});
  },stop:()=>Promise.allSettled([copying,sending])};
}
