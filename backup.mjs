import {DatabaseSync,backup} from 'node:sqlite';
import {join} from 'node:path';
import {databaseState} from './database.mjs';
import {mkdirSync,renameSync,rmSync,readdirSync,existsSync,lstatSync,statfsSync} from 'node:fs';
import {randomUUID} from 'node:crypto';
import {alertRecipients} from './operations.mjs';

const pattern=/^patchplan-\d{13}-[a-f0-9-]{36}\.sqlite$/;
const unfinished=/^(patchplan-\d{13}-[a-f0-9-]{36}\.sqlite)\.tmp(?:-journal|-wal|-shm)?$/;
const active=new Set(); // copies that this process is writing now
const spare=16*1024*1024; // to be left free for the live database; a check before the copy, no guarantee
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
// The finished backups that are really in the folder, newest first. A file gets its name only after its
// verification; a folder or link with such a name does not count. A time in the future means that the clock was
// wrong then or is wrong now: these are kept apart, after the others, because their real age is unknown.
function finishedBackups(folder,now){
  let names;
  try{names=readdirSync(folder);}catch{return {dated:[],ahead:[]};}
  const files=names.filter(n=>{
    if(!pattern.test(n))return false;
    try{return lstatSync(join(folder,n)).isFile();}catch{return false;}
  }).sort().reverse().map(name=>({at:Number(name.slice(10,23)),name}));
  return {dated:files.filter(f=>f.at<=now+60000),ahead:files.filter(f=>f.at>now+60000)};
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
    const {dated,ahead}=finishedBackups(folder,Date.now());
    for(const old of [...dated,...ahead].map(f=>f.name).filter(n=>n!==name).slice(keep-1))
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
export function service(db,root,schedule,reporting,{monotonic=()=>performance.now()}={}){
  const read=k=>JSON.parse(db.prepare('SELECT value FROM ops_state WHERE key=?').get(k)?.value||'null');
  const save=(k,v)=>db.prepare('INSERT OR REPLACE INTO ops_state VALUES(?,?)').run(k,JSON.stringify(v));
  // Waiting times inside this process use a clock that nobody sets; the calendar decides only what is due.
  let copying,sending,next=-Infinity,earliest=-Infinity;
  // What the database could not take is kept here and is the truth until it can: "unsaved" is written again at
  // every tick. "last" helps when it cannot even be read.
  const unsaved=new Map(),last=new Map();
  let saveFault=false,alertFault=false;
  function flush(){
    try{for(const [k,v] of unsaved){save(k,v);unsaved.delete(k);}}
    catch(e){
      if(!saveFault)console.error('PPH_STATE: the backup and alert status cannot be saved ('+(e.code||'error')+'). It is kept in memory and saved when the database can be written again.');
      saveFault=true;return;
    }
    if(saveFault)console.warn('PPH_STATE: the backup and alert status is saved again.');
    saveFault=false;
  }
  const put=(k,v)=>{last.set(k,v);unsaved.set(k,v);flush();};
  function get(k){
    if(unsaved.has(k))return unsaved.get(k);
    try{last.set(k,read(k));}catch(e){if(!last.has(k))throw e;}
    return last.get(k);
  }
  // 3.3.0 kept one record for both results, so a failure hid the last success. "backup" is still written after a
  // success, for a rollback; the failure has its own record. "since" is the first failure of an unbroken series.
  function backupFailure(){
    try{
      const old=get('backup');
      return get('backupFailure')??(old?.error?{at:old.at,since:old.at}:null);
    }catch{return null;} // the database cannot be read and nothing is known
  }
  // "next" is a time of the calendar for the GUI and the decision. A backup is due by the newest one with a
  // believable time. After any attempt of this process the next one waits five minutes, measured, so that neither
  // a failure nor a clock that jumps makes a series of attempts.
  function backupStatus(now=Date.now()){
    const {dated,ahead}=finishedBackups(join(root,'backups'),now),failed=backupFailure(),hours=schedule.ops.settings().backupHours;
    const success=dated[0]??null,open=failed&&!failed.resolved,wait=Math.max(0,earliest-monotonic());
    // The time of a failure from an earlier process counts unless it is in the future.
    const due=open?(earliest>-Infinity||failed.at>now?now:failed.at+300000):success?success.at+hours*3600000:now;
    return {success,ahead:ahead[0]??null,failed,next:hours?Math.max(due,now+wait):null};
  }
  try{cleanUnfinished(join(root,'backups'));}catch{} // no backup folder yet
  function run(){
    if(!copying)copying=snapshot(db,root,schedule.ops.settings().keep)
      .then(name=>{
        const failed=backupFailure(); // before the record that 3.3.0 may have left is replaced
        put('backup',{at:Date.now(),name});
        if(failed&&!failed.resolved)put('backupFailure',{...failed,resolved:true});
        return name;
      })
      .catch(e=>{
        const at=Date.now(),failed=backupFailure();
        put('backupFailure',{at,since:failed&&!failed.resolved?failed.since:at,...(e.code==='ENOSPC'||e.errcode===13)&&{reason:'space'}});
        throw e;
      }).finally(()=>{copying=null;earliest=monotonic()+300000;});
    return copying;
  }
  async function alert(to){
    const {valid,invalid}=alertRecipients(to),previous=get('alerts'),active=new Map();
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
      if(JSON.stringify(next)!==JSON.stringify(previous))put('alerts',next);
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
    let a,unreadable=false;
    try{a=get('alerts');}catch{unreadable=true;}
    const b=backupStatus();
    return {backup:b.success,backupAhead:b.ahead,backupFailure:b.failed,backupNext:b.next,mailError:a?.error||alertFault||unreadable||undefined,lastMail:a?.at,stateError:saveFault};
  },tick(){
    const now=Date.now(),t=monotonic();
    if(next>t)return;
    next=t+60000;
    if(unsaved.size)flush();
    const s=schedule.ops.settings(),due=backupStatus(now).next;
    if(due!==null&&due<=now&&!copying)
      run().catch(e=>console.error('PPH_BACKUP: the database backup failed ('+(e.code||'error')+'). Earlier backups are kept. Next attempt in five minutes.'));
    // This path ends here: nothing in it may fail again, and the next tick starts anew.
    if(!sending&&s.alerts)sending=alert(s.alerts).then(()=>{alertFault=false;},e=>{
      if(!alertFault)console.error('PPH_ALERTS: the alerts could not be processed ('+(e.code||'error')+'). They are tried again every minute.');
      alertFault=true;
    }).finally(()=>{sending=null;});
  },stop:()=>Promise.allSettled([copying,sending])};
}
