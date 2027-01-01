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
      UPDATE pilot_gate SET state='cancelled' WHERE state='pending';
      UPDATE schedule_result SET state='cancelled',finished=unixepoch()*1000,reservation=NULL WHERE state='waiting';
      -- A vulnerability scan only reads. Nobody has to verify the host after it, so it must not block the host.
      UPDATE schedule_result SET state='failed',finished=unixepoch()*1000,reservation=NULL,report='{"message":"The database was restored while this scan was running. Start a new scan."}'
        WHERE state='running' AND channel='trivy';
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
  // every tick. "last" helps when it cannot even be read. "blind" names what was made here while the earlier record
  // could not be read: it is joined with that record before it is written.
  const unsaved=new Map(),last=new Map(),blind=new Set();
  let saveFault=false,alertFault=false,succeeded=false; // succeeded: a backup, while "backupFailure" is blind
  // Only the tick reconciles, and only while no alert is being sent: a delivery ends with the record that it began with.
  function flush(reconciling=false){
    try{
      let unread;
      if(reconciling)try{
        if(blind.size)reconcile();
        for(const k of ['backup','backupFailure','alerts'])if(!last.has(k))last.set(k,read(k));
      }catch(e){unread=e;}
      for(const [k,v] of unsaved)if(!blind.has(k)){save(k,v);unsaved.delete(k);}
      if(unread)throw unread;
    }catch(e){
      if(!saveFault)console.error('PPH_STATE: the backup and alert status cannot be read or saved ('+(e.code||'error')+'). It is kept in memory and saved when the database works again.');
      saveFault=true;return;
    }
    if(blind.size)return;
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
  const legacy=old=>old?.error?{at:old.at,since:old.at}:null;
  // What is known is not hidden by what cannot be read. "known" is false when an earlier failure may exist unseen.
  function failureState(){
    try{
      const failed=get('backupFailure')??legacy(get('backup'));
      return {failed:failed?.at?failed:null,known:!blind.has('backupFailure')};
    }catch{return {failed:null,known:false};}
  }
  const failureKey=since=>JSON.stringify(['server','backup','failed-'+since]);
  const isBackup=key=>{const [host,channel]=JSON.parse(key);return host==='server'&&channel==='backup';};
  // The alerts that a recipient has got according to a record: its "keys", except what "missing" names for them.
  const receipts=(record,r)=>record?.to&&alertRecipients(record.to).valid.has(r)?record.keys.filter(k=>!record.missing?.[r]?.includes(k)):[];
  function reconcile(){
    const stored=new Map(['backup','backupFailure','alerts'].map(k=>[k,read(k)])); // all, or nothing is changed
    let same=k=>k;
    if(blind.has('backupFailure')){
      const earlier=stored.get('backupFailure')??legacy(stored.get('backup')),open=earlier&&!earlier.resolved;
      let own=unsaved.get('backupFailure');
      if(!own.at)own=earlier&&{...earlier,resolved:true}; // only a success is known here
      else if(open&&!succeeded){ // no success between them: one series, and its alert keeps the first name
        const from=failureKey(own.since),to=failureKey(earlier.since);
        same=k=>k===from?to:k;
        own={...own,since:earlier.since};
      }
      last.set('backupFailure',own);unsaved.set('backupFailure',own);
    }
    const own=unsaved.get('alerts')??last.get('alerts');
    if(own&&blind.size){
      const earlier=blind.has('alerts')?stored.get('alerts'):null;
      const keys=[...new Set([...earlier?.keys??[],...own.keys].map(same))],missing={},{valid,invalid}=alertRecipients(own.to);
      for(const r of valid.keys()){
        const got=new Set([...receipts(earlier,r),...receipts(own,r)].map(same)),ids=keys.filter(k=>!got.has(k));
        if(ids.length)missing[r]=ids;
      }
      const lacking=Object.keys(missing).length>0;
      // While the earlier record could not be read, no job was read either: its position in them is still true.
      const jobs=earlier?.jobs??own.jobs;
      const joined={to:own.to,keys,at:own.at??earlier?.at,...lacking&&{missing},...(lacking||keys.length>0&&invalid.length>0)&&{error:true},...jobs&&{jobs}};
      last.set('alerts',joined);unsaved.set('alerts',joined);
    }
    blind.clear();succeeded=false;
  }
  flush(true);
  // "next" is a time of the calendar for the GUI and the decision. A backup is due by the newest one with a
  // believable time. After any attempt of this process the next one waits five minutes, measured, so that neither
  // a failure nor a clock that jumps makes a series of attempts.
  function backupStatus(now=Date.now()){
    const {dated,ahead}=finishedBackups(join(root,'backups'),now),{failed}=failureState(),hours=schedule.ops.settings().backupHours;
    const success=dated[0]??null,open=failed&&!failed.resolved,wait=Math.max(0,earliest-monotonic());
    // The time of a failure from an earlier process counts unless it is in the future.
    const due=open?(earliest>-Infinity||failed.at>now?now:failed.at+300000):success?success.at+hours*3600000:now;
    return {success,ahead:ahead[0]??null,failed,next:hours?Math.max(due,now+wait):null};
  }
  try{cleanUnfinished(join(root,'backups'));}catch{} // no backup folder yet
  function run(){
    if(!copying)copying=snapshot(db,root,schedule.ops.settings().keep)
      .then(name=>{
        const {failed,known}=failureState(); // before the record that 3.3.0 may have left is replaced
        if(!known){blind.add('backup').add('backupFailure');succeeded=true;}
        put('backup',{at:Date.now(),name});
        if(failed&&!failed.resolved||!known)put('backupFailure',{...failed,resolved:true});
        return name;
      })
      .catch(e=>{
        const at=Date.now(),{failed,known}=failureState();
        if(!known)blind.add('backupFailure');
        put('backupFailure',{at,since:failed&&!failed.resolved?failed.since:at,...(e.code==='ENOSPC'||e.errcode===13)&&{reason:'space'}});
        throw e;
      }).finally(()=>{copying=null;earliest=monotonic()+300000;});
    return copying;
  }
  // --- Jobs that ended badly (3.5.0) ---
  // Each one is an event with a name of its own, read in the order in which the jobs ended. "jobs" in the record of
  // the alerts says how far that has come ("from"), which events near that time are known ("seen"), and what has to
  // be said about those that somebody still lacks ("open"). It is saved together with the receipts, so what was read
  // is either delivered or kept, whatever else the host does later.
  const overlap=5*60000,most=200; // events that are open at once; the others stay in the history until there is room
  const jobEnd=key=>{const [host,channel,code,run]=JSON.parse(key),m=/^(failed|action|unknown)-(\d+)$/.exec(code);
    return m&&!isBackup(key)?{host,channel,state:m[1],finished:Number(m[2]),run}:null;};
  /** The record of 3.4.3 in the names of 3.5.0. It knew only the newest job of a channel, by host and time. */
  function adopt(record){
    const open={},names=new Map(),{events}=schedule.ops;
    for(const key of record?.keys??[]){
      const end=jobEnd(key);
      if(!end||end.run!==undefined)continue;
      const found=events.of(end.host,end.channel,end.state,end.finished),lacking=Object.values(record.missing??{}).some(ids=>ids.includes(key));
      names.set(key,found.length||!lacking?found.map(e=>e.id):[key]);
      if(lacking)for(const e of found.length?found:[{id:key,line:[end.host,end.channel,'A job ended as '+end.state+' before the upgrade. Its result has changed since.'].join(' · ')}])open[e.id]=e.line;
    }
    const now=keys=>keys.flatMap(k=>names.get(k)??[k]),keys=now(record?.keys??[]);
    return {...record??{to:'',keys:[]},keys,...record?.missing&&{missing:Object.fromEntries(Object.entries(record.missing).map(([r,ids])=>[r,now(ids)]))},
      // Its last look may have been before the upgrade began, so the last hour is read again.
      jobs:{from:record?events.now()-3600000:null,seen:keys.filter(jobEnd),open}};
  }
  /** Reads on. What ended earlier than five minutes before the alerts were switched on becomes no message. */
  function readJobs({from,seen,open}){
    const now=schedule.ops.events.now(),start=from===null?now:Math.min(from,now); // the clock may have been set back
    const room=most-Object.keys(open).length,found=room>0?schedule.ops.events.since(start-overlap,seen,room):[];
    open={...open};for(const e of found)open[e.id]=e.line;
    // The position moves with the events, and otherwise once an hour: no write a minute for nothing.
    const to=room<=0?start:found.length===room?Math.max(start,found.at(-1).finished):found.length||from===null||now-start>=3600000?now:start;
    return {from:to,seen:[...new Set([...seen,...found.map(e=>e.id)])].filter(id=>jobEnd(id).finished>=to-overlap),open};
  }
  async function alert(to){
    const {valid,invalid}=alertRecipients(to),active=new Map(),failure=failureState();
    // A failed backup is known here and goes out whatever else cannot be read. Alerts about hosts need their state
    // and the earlier alerts; without one of them nothing about hosts is sent or forgotten.
    let previous=null,fault;
    try{previous=get('alerts');}catch(e){fault=e;}
    if(blind.has('alerts'))fault=Object.assign(Error('The earlier alerts are not known'),{code:'PPH_EARLIER_ALERTS'});
    const unknown=Boolean(fault);
    let saved=previous,jobs=previous?.jobs;
    if(!fault)try{
      const known=previous?.jobs?previous:adopt(previous),read=readJobs(known.jobs),hosts=new Map(),restart=new Set(schedule.rebootRequiredHosts());
      for(const h of schedule.ops.health()){
        const add=(kind,code)=>hosts.set(JSON.stringify([h.id,h.channel,code]),[h.name,h.channel,kind].join(' · '));
        if(h.contact==='Offline')add('Offline','offline');
        if(restart.delete(h.id))add('Restart required','restart');
      }
      for(const e of schedule.ops.events.unknown())hosts.set(e.id,e.line);
      for(const [k,v] of [...Object.entries(read.open),...hosts])active.set(k,v);
      previous=known;jobs=read;
    }catch(e){fault=e;}
    // One alert for each unbroken series of failures: the key stays the same until a backup has succeeded.
    const {failed}=failure;
    if(failed&&!failed.resolved&&schedule.ops.settings().backupHours)
      active.set(failureKey(failed.since),'Patchplan server · backup · Failed'+(failed.reason==='space'?' · not enough free space':'')+' · earlier backups are kept');
    // Keys that cannot be judged now stay as they are, with who has got them. "missing" is what a recipient lacks.
    // Who is new on the list has got nothing yet.
    const held=(previous?.keys??[]).filter(k=>!active.has(k)&&(isBackup(k)?!failure.known:fault));
    const all=[...active.keys(),...held],missing=new Map(),groups=new Map();
    for(const r of valid.keys()){
      const got=new Set(receipts(previous,r)),ids=all.filter(id=>!got.has(id)),send=JSON.stringify(ids.filter(id=>active.has(id)));
      if(ids.length)missing.set(r,ids);
      if(send!=='[]')groups.set(send,[...groups.get(send)??[],r]);
    }
    let at=previous?.at;
    function store(delivered){
      // An event is over when everybody has got it. What is still so (offline, restart, unknown, backup) stays a key.
      const lacking=id=>!valid.size||[...missing.values()].some(ids=>ids.includes(id));
      const open=jobs&&Object.fromEntries(Object.entries(jobs.open).filter(([id])=>fault||lacking(id)));
      const keys=all.filter(id=>!jobs||fault||!Object.hasOwn(jobs.open,id)||Object.hasOwn(open,id)||jobEnd(id).state==='unknown');
      const failed=missing.size>0||keys.length>0&&invalid.length>0;
      if(delivered&&!failed)at=Date.now();
      const next={to,keys,at,...missing.size&&{missing:Object.fromEntries(missing)},...failed&&{error:true},...jobs&&{jobs:{...jobs,open}}};
      if(unknown&&!saved&&!keys.length||JSON.stringify(next)===JSON.stringify(saved))return;
      if(unknown)blind.add('alerts');
      put('alerts',next);
    }
    // One message for all who lack the same alerts. Whoever has got it is saved at once and gets no second copy.
    for(const [send,recipients] of groups){
      const ids=JSON.parse(send),text=ids.map(id=>active.get(id)).join('\n');
      for(const r of await reporting.notify(recipients.map(r=>valid.get(r)),text).catch(()=>[])){
        const rest=missing.get(r).filter(id=>!ids.includes(id));
        if(rest.length)missing.set(r,rest);else missing.delete(r);
      }
      store(true);
    }
    if(!groups.size)store(false);
    if(fault)throw fault; // what is known has been sent; the rest is reported as incomplete
  }
  // Without recipients no job is read. The position goes, so that switching the alerts on again mails no history.
  function pauseJobs(){
    try{const a=get('alerts');if(a?.jobs&&a.jobs.from!==null&&!blind.has('alerts'))put('alerts',{...a,jobs:{...a.jobs,from:null,seen:[]}});}catch{} // the next tick tries again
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
    flush(!sending);
    const s=schedule.ops.settings(),due=backupStatus(now).next;
    if(due!==null&&due<=now&&!copying)
      run().catch(e=>console.error('PPH_BACKUP: the database backup failed ('+(e.code||'error')+'). Earlier backups are kept. Next attempt in five minutes.'));
    // This path ends here: nothing in it may fail again, and the next tick starts anew.
    if(!sending&&!s.alerts)pauseJobs();
    if(!sending&&s.alerts)sending=alert(s.alerts).then(()=>{alertFault=false;},e=>{
      if(!alertFault)console.error('PPH_ALERTS: the alerts could not be processed completely ('+(e.code||'error')+'). A known failed backup is reported all the same. The rest is tried again every minute.');
      alertFault=true;
    }).finally(()=>{sending=null;});
  },stop:()=>Promise.allSettled([copying,sending])};
}
