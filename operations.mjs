import {createHash} from 'node:crypto';
import {timeZone} from './timezone.mjs';
import {inventoryMaxAge,inventoryChangingStates} from './inventory.mjs';
import {applicationKey} from './windows-central.mjs';

const day=86400000;
const civil=new Intl.DateTimeFormat('sv-SE',{timeZone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hourCycle:'h23'});
// busyRetries: automatic retries while the package manager of a host is busy. 5 is the most; a lower number or 0 (off) can be set.
export const defaults={interval:6,windows:[],days:30,securityDays:7,alerts:'',backupHours:24,keep:7,busyRetries:5};
export function windowOpen(host,rules,now) {
  const relevant=rules.filter(r=>host[r.key]===r.value);
  if (!relevant.length) return true;
  const [date,time]=civil.format(now).split(' ');
  const weekday=new Date(date+'T00:00Z').getUTCDay();
  // Alternatives within a dimension, intersection across dimensions.
  return [...new Set(relevant.map(r=>r.key))].every(key=>relevant.some(r=>{
    if (r.key!==key) return false;
    const overnight=r.end<r.start;
    const d=overnight && time<r.end?(weekday+6)%7:weekday;
    return r.days.includes(d) && (overnight?time>=r.start||time<r.end:time>=r.start&&time<r.end);
  }));
}
const valid=v=>typeof v==='string' && v===v.trim() && v.length>0 && v.length<=256 && !/[\x00-\x1f]/.test(v);
// Alert recipients, checked by the same rule when they are saved and when they are used: an earlier version
// may have saved what is refused now. A mailbox is known by its local part as written and its domain in lower
// case. The mail library reports some local parts in quotes, which is the same mailbox.
export const mailbox=address=>{const at=address.lastIndexOf('@');return address.slice(0,at).replace(/^"([^"\\]*)"$/,'$1')+address.slice(at).toLowerCase();};
export function alertRecipients(list) {
  const valid=new Map(),invalid=[];
  for(const address of (Array.isArray(list)?list:list.split(',')).map(a=>a.trim())){
    if(!/^(?!\.)[\w.+-]+@[a-z\d.-]+\.[a-z]{2,}$/i.test(address))invalid.push(address);
    else if(!valid.has(mailbox(address)))valid.set(mailbox(address),address);
  }
  return {valid,invalid};
}
const time=v=>typeof v==='string'&&/^([01]\d|2[0-3]):[0-5]\d$/.test(v);
// "restrict" and "teams" limited operator accounts. Home has only an administrator, so they never had an effect.
// Policy files that contain them still start; the shape is checked as before and the values are not used.
export const retiredSettings=['restrict','teams'];
export function validRetired(s) {
  const {restrict=false,teams=[]}=s;
  return typeof restrict==='boolean' && Array.isArray(teams) && teams.length<=2000 && teams.every(t=>valid(t?.user)&&valid(t.team));
}
export function validateSettings(s) {
  return Number.isInteger(s?.interval??6)&&(s.interval??6)>=1&&(s.interval??6)<=12&&
    Number.isInteger(s.busyRetries??5)&&(s.busyRetries??5)>=0&&(s.busyRetries??5)<=5&&
    Array.isArray(s?.windows)&&s.windows.length<=500 && s.windows.every(w=>
      ['team','system','group'].includes(w?.key)&&valid(w.value)&&time(w.start)&&time(w.end)&&w.start!==w.end&&
      Array.isArray(w.days)&&w.days.length>0&&w.days.length<=7&&w.days.every(n=>Number.isInteger(n)&&n>=0&&n<=6)) &&
    ['days','securityDays','keep','backupHours'].every(k=>Number.isInteger(s[k])&&s[k]>=(k==='backupHours'?0:1)&&s[k]<=(k==='keep'?90:k==='backupHours'?168:365)) &&
    typeof s.alerts==='string' && s.alerts.length<=1000 && (!s.alerts||!alertRecipients(s.alerts).invalid.length);
}

export function operations(db,clock,workspace,registered,ErrorType,lockedPolicy=null) {
  const q=sql=>db.prepare(sql);
  const settings=()=>{if(lockedPolicy)return {...structuredClone(lockedPolicy),revision:0,locked:true};const r=q('SELECT * FROM ops_config WHERE id=1').get();const saved=r&&JSON.parse(r.settings);
    return {...defaults,...Object.fromEntries(Object.keys(defaults).filter(k=>saved&&Object.hasOwn(saved,k)).map(k=>[k,saved[k]])),revision:r?.revision??0};};
  // A job goes only to a host that is still in the inventory, whatever the policy says. Then the maintenance
  // windows decide. Asked when a job is offered and again when the agent confirms it.
  function permitted(id,now,scan=false){
    const h=workspace().hosts.find(h=>h.id===id);
    return !!h && (scan || windowOpen(h,settings().windows,now));
  }
  const insert=q('INSERT INTO ops_change(host,channel,at,package,before,after) VALUES(?,?,?,?,?,?)');
  function track(host,channel,section,at){
    if(section?.state!=='ok'||!Array.isArray(section.rows)||section.total>section.rows.length)return;
    const current=new Map();
    for(const row of section.rows){
      if(!row.name||(!row.installed&&channel!=='applications'))return;
      const key=channel==='applications'?applicationKey(row):channel==='windows-update'?row.installed:row.id||row.name;
      if(!current.has(key))current.set(key,{name:row.name,versions:[]});
      current.get(key).versions.push(row.installed||'Unknown version');
    }
    const next=Object.fromEntries([...current].map(([k,v])=>[k,[v.name,[...new Set(v.versions)].sort().join(', ')]]));
    const prior=q('SELECT payload FROM ops_baseline WHERE host=? AND channel=?').get(host,channel);
    if(prior){
      const before=JSON.parse(prior.payload);
      for(const key of new Set([...Object.keys(before),...Object.keys(next)])){
        const a=Object.hasOwn(before,key)?before[key]:null,b=Object.hasOwn(next,key)?next[key]:null;
        if(a?.[1]!==b?.[1])insert.run(host,channel,at,b?.[0]??a[0],a?.[1]??'',b?.[1]??'');
      }
    }
    q('INSERT OR REPLACE INTO ops_baseline VALUES(?,?,?)').run(host,channel,JSON.stringify(next));
    q('DELETE FROM ops_change WHERE host=? AND id IN (SELECT id FROM ops_change WHERE host=? ORDER BY id DESC LIMIT -1 OFFSET 2000)').run(host,host);
  }
  // What identifies one offer. Linux: the version. WinGet: version and catalog source. Windows Update names no
  // version: UpdateID and revision of every update of the KB. Titles are for people; the same KB and title can
  // carry another revision. '' when the report is incomplete or leaves any doubt.
  // WinGet does not distinguish upper and lower case in an ID, and a schedule can contain what somebody typed.
  const spelled=(channel,id)=>channel==='winget'?id.toLowerCase():id;
  const names=(channel,o,id)=>channel==='windows-update'?(o.id||'').split(', ').includes(id):spelled(channel,o.id||o.name)===spelled(channel,id);
  function offered(snap,channel,id){
    const rows=(snap.updates||[]).filter(o=>names(channel,o,id));
    if(!rows.length||snap.updateState!=='ok'||snap.truncated)return '';
    if(channel==='windows-update'){
      const ids=rows.map(o=>o.identity).sort();
      return ids.every(Boolean)&&new Set(ids).size===ids.length?ids.join('\n'):'';
    }
    if(channel==='winget')return rows.length===1&&rows[0].candidate&&rows[0].source?rows[0].candidate+'\n'+rows[0].source:'';
    return new Set(rows.map(o=>o.candidate)).size===1?rows[0].candidate||'':'';
  }
  // The installed packages that a Linux update is about. APT and Zypper name an update without its architecture,
  // the installed list can have it: "libc6" is "libc6:amd64" and also "libc6:i386", "timezone" is "timezone.noarch".
  const rpmArch=/\.(noarch|x86_64|i[3-6]86|aarch64|armv7hl|ppc64le|s390x|riscv64)$/;
  function linuxRows(rows,id){
    const exact=rows.filter(row=>(row.id||row.name)===id);
    return exact.length?exact:rows.filter(row=>{const name=row.id||row.name; return name.startsWith(id+':')||name.replace(rpmArch,'')===id;});
  }
  /** A complete inventory shows exactly this offer as installed. The same KB or another version is no proof.
   *  An id of null stands for a Windows update without a KB number. */
  function installed(snap,channel,id,version){
    const section=snap.installedPackages??snap.repoPackages;
    if(!version||section?.state!=='ok'||section.total>section.rows.length||snap.truncated)return false;
    if(channel==='windows-update')return version.split('\n').every(identity=>section.rows.some(row=>row.identity===identity&&(id===null||names(channel,row,id))));
    if(channel==='winget'){
      const rows=section.rows.filter(row=>spelled(channel,row.id||row.name)===spelled(channel,id));
      return rows.length===1&&rows[0].installed+'\n'+rows[0].latestSource===version;
    }
    const rows=linuxRows(section.rows,id);
    // Of one name several versions can be installed (kernels). Several architectures all have to have it.
    return rows.length>0&&(rows[0].name===id||rows[0].id===id?rows.some(row=>row.installed===version):rows.every(row=>row.installed===version));
  }
  const lastScan=(host,channel)=>JSON.parse(q('SELECT payload FROM runner_inventory WHERE host=? AND channel=?').get(host,channel)?.payload||'{}');
  /** For an order: the offer that it is for, '' when it cannot be identified, null when the agent of the host is
   *  older than 3.4.1 and reports no identities (Windows Update). Such an order names the KB only, as before. */
  function version(host,channel,id){
    const snap=lastScan(host,channel);
    return channel==='windows-update'&&!snap.updateIdentities?null:offered(snap,channel,id);
  }
  const expected=(host,run)=>JSON.parse(q('SELECT payload FROM ops_expected WHERE host=? AND run=?').get(host,run)?.payload||'null');
  // Bound while the agent of the host could install exact versions. (The column kept its name of the first draft.)
  const exact=(host,run)=>q('SELECT ordered FROM ops_expected WHERE host=? AND run=?').get(host,run)?.ordered===1;
  /** The versions that a job of named packages is for, by run and host. They are written once and never change:
   *  by the order that chose them, otherwise when the run is offered to the host for the first time. */
  function remember(host,run,values,exact){
    q(`DELETE FROM ops_expected WHERE host=?1 AND NOT EXISTS(SELECT 1 FROM schedule_result r
       WHERE r.host=?1 AND r.run_id=ops_expected.run AND (r.state IN ('waiting','running','unknown')
         OR EXISTS(SELECT 1 FROM pilot_gate g WHERE g.run_id=r.run_id AND g.state='pending')))`).run(host);
    q('INSERT OR IGNORE INTO ops_expected(host,run,payload,ordered) VALUES(?,?,?,?)').run(host,run,JSON.stringify(values),Number(exact));
  }
  /** Binds a run that only names packages to what the host offers now. A run that has its versions keeps them,
   *  also when the offer was never claimed. All packages or none: a part of them is no order. Returns the
   *  packages that stood in the way: "missing" are not offered, "unclear" have no single version. */
  function bind(runner,job,exact){
    const open={missing:[],unclear:[]};
    if(!job.packages.length||expected(runner.host,job.id))return open;
    const snap=lastScan(runner.host,runner.channel), values=Object.create(null);
    for(const id of job.packages){
      const value=offered(snap,runner.channel,id);
      if(value)values[id]=value;
      else open[snap.updateState==='ok'&&!snap.truncated&&!(snap.updates||[]).some(o=>names(runner.channel,o,id))?'missing':'unclear'].push(id);
    }
    if(!open.missing.length&&!open.unclear.length)remember(runner.host,job.id,values,exact);
    return open;
  }
  /** What one offer in the list of a host is, for an order from that list: a fingerprint of the host, the channel,
   *  the package and everything that identifies the offer. The page sends it back and never reads it. Any other
   *  offer, also with the same version, KB and title, has another one. '' when the offer cannot be identified. */
  function candidate(host,channel,id,shown){
    const value=version(host,channel,id);
    return value===''?'':createHash('sha256').update(JSON.stringify([host,channel,id,value,shown.version,shown.source])).digest('hex');
  }
  // The offers that a job for everything leaves alone, by the same rule as the agent: one KB of an update is enough.
  const excepted=(channel,o,excluded)=>channel==='windows-update'?(o.id||'').split(', ').some(kb=>excluded.includes(kb)):
    excluded.some(e=>spelled(channel,e)===spelled(channel,o.id||o.name));
  /** A pilot with a job for everything: when it starts, that is these offers, as [id, what identifies it]. Written
   *  again at every claim, because such a job takes what is offered then. Nothing is written when an offer cannot be
   *  identified, and then the pilot can never be verified. */
  function intend(runner,run,excluded){
    const snap=lastScan(runner.host,runner.channel);
    q('DELETE FROM ops_expected WHERE host=? AND run=?').run(runner.host,run);
    const list=(snap.updates||[]).filter(o=>!excepted(runner.channel,o,excluded)).map(o=>{
      const id=o.id||(runner.channel==='windows-update'?null:o.name);
      return [id,runner.channel==='windows-update'?o.identity:offered(snap,runner.channel,id)];
    });
    if(snap.updateState==='ok'&&!snap.truncated&&list.every(([,value])=>value))remember(runner.host,run,list,false);
  }
  /** Why the last inventory does not prove that a pilot has what its job was for. '' when it does. That nothing is
   *  offered any more is no proof: an update can be withdrawn. "report": what the agent said about this job. */
  function doubt(pilot,packages,excluded,report){
    const {host,channel}=pilot, snap=lastScan(host,channel), intent=expected(host,pilot.run_id);
    const some=list=>list.slice(0,3).join(', ')+(list.length>3?' and '+(list.length-3)+' more':'');
    if(!intent||packages.some(id=>!intent[id]))return 'what its job was for is not known exactly';
    const left=(snap.updates||[]).filter(o=>packages.length?packages.some(id=>names(channel,o,id)):!excepted(channel,o,excluded));
    if(left.length)return 'it still offers '+some(left.map(o=>o.id||o.name));
    // A job for everything can meet a later version than the inventory before it. Then two sources have to agree:
    // the agent says that this job installed it, and the inventory from afterwards shows it.
    const reported=(id,value)=>{
      if(packages.length||channel==='windows-update')return false;
      for(const line of String(report?.installed??'').split('\n')){
        const [,name,to]=/^(\S+) .*(?:→|->) (\S+)$/.exec(line)??[];
        if(name&&(channel==='winget'?spelled(channel,name)===spelled(channel,id):linuxRows([{name}],id).length)&&
          installed(snap,channel,id,channel==='winget'?to+'\n'+value.split('\n')[1]:to))return true;
      }
      return false;
    };
    const missing=(packages.length?packages.map(id=>[id,intent[id]]):intent).filter(([id,value])=>!installed(snap,channel,id,value)&&!reported(id,value));
    return missing.length?'its inventory does not show '+some(missing.map(([id,value])=>[id,value.replaceAll('\n',', ')].filter(Boolean).join(' ')))+' as installed':'';
  }
  /** Named packages against the last inventory: 'same' when every offer of the job is still there, 'installed'
   *  when a complete inventory shows all of them installed, 'unclear' when the job or the inventory does not
   *  identify one of them, otherwise 'changed'. Only 'same' lets anything be installed. */
  function compare(runner,run,packages){
    const versions=expected(runner.host,run), snap=lastScan(runner.host,runner.channel);
    if(!versions||packages.some(id=>!versions[id]))return 'unclear';
    const states=packages.map(id=>{
      const now=offered(snap,runner.channel,id);
      if(now===versions[id])return 'same';
      if((snap.updates||[]).some(o=>names(runner.channel,o,id)))return now?'changed':'unclear';
      return installed(snap,runner.channel,id,versions[id])?'installed':'changed';
    });
    return states.includes('unclear')?'unclear':states.every(s=>s===states[0])?states[0]:'changed';
  }
  function observe(runner,snap,now){
    const section=snap.installedPackages??snap.repoPackages;
    if(snap.updateState!=='ok'||snap.truncated)return;
    track(runner.host,runner.channel,section,now);
    const boot=snap.system?.boot;
    if(!boot||boot>now||section&&section.state!=='ok')return;
    const job=q(`SELECT r.action,r.packages,q.started,q.run_id,q.report FROM schedule_result q JOIN schedule_run r ON r.id=q.run_id
      WHERE q.host=? AND q.channel=? AND q.state='unknown' AND q.finished<? AND q.started<? AND q.started>0`).get(runner.host,runner.channel,now,boot-60000);
    if(!job)return;
    const restart=job.action==='reboot';
    if(!restart){
      const packages=JSON.parse(job.packages);
      // A new boot alone settles nothing: exactly what the job was for has to be installed.
      const versions=expected(runner.host,job.run_id);
      if(!packages.length||snap.total!==0||!versions||!packages.every(id=>installed(snap,runner.channel,id,versions[id])))return;
    }
    const message=restart?'Restart verified by a later boot and fresh inventory.':'New boot and complete inventory confirm the requested packages. Installation origin unknown.';
    q(`UPDATE schedule_result SET state=?,reservation=NULL,reservation_expires=NULL,
       report=json_set(coalesce(report,'{}'),'$.originalMessage',json_extract(report,'$.message'),'$.message',?,'$.recoveredAt',?)
       WHERE run_id=? AND host=? AND state='unknown'`).run(restart?'verified':'noop',message,now,job.run_id,runner.host);
    q("INSERT INTO host_agent_event(host,channel,recorded,kind,message) VALUES(?,?,?,'recovery',?)").run(runner.host,runner.channel,now,message);
  }
  function health(now=clock()){
    const data=workspace(), config=settings(), byId=new Map(data.hosts.map(h=>[h.id,h]));
    const active=q(registered).all();
    const seen=new Set(active.map(r=>r.host+'|'+r.channel));
    for(const h of data.hosts){
      const channel=h.os==='Linux'?'linux':'windows-update';
      if(!seen.has(h.id+'|'+channel))active.push({host:h.id,channel,missing:true});
    }
    const inventory=q(`SELECT i.host,i.channel,i.received,i.update_state,i.total,i.scan_requested,i.scan_started_at,i.scan_error_at,
      i.payload->>'$.truncated' truncated,json_array_length(i.payload,'$.updates') offers,
      coalesce(json_array_length(i.payload,'$.installedPackages.rows'),json_array_length(i.payload,'$.repoPackages.rows')) collected,
      coalesce(i.payload->>'$.installedPackages.total',i.payload->>'$.repoPackages.total') expected,
      coalesce(i.payload->>'$.installedPackages.state',i.payload->>'$.repoPackages.state') coverage,
      EXISTS(SELECT 1 FROM schedule_result q WHERE q.host=i.host AND q.channel=i.channel
        AND q.finished>i.received AND q.state IN (${inventoryChangingStates})) outdated
      FROM runner_inventory i`).all();
    const key=r=>r.host+'|'+r.channel;
    const scans=new Map(inventory.map(r=>[key(r),r]));
    const jobs=new Map(q(`SELECT host,channel,state,finished,started FROM (SELECT *,row_number() OVER(PARTITION BY host,channel
      ORDER BY state IN ('unknown','running') DESC,coalesce(finished,started,0) DESC,rowid DESC) pos FROM schedule_result WHERE state<>'waiting') WHERE pos=1`).all().map(r=>[key(r),r]));
    const installs=new Map(q(`SELECT host,channel,state,finished FROM (
      SELECT q.host,q.channel,q.state,q.finished,row_number() OVER(PARTITION BY q.host,q.channel ORDER BY q.finished DESC,q.rowid DESC) pos
      FROM schedule_result q JOIN schedule_run r ON r.id=q.run_id
      WHERE r.action IN ('linux','winget','windows-update') AND q.started IS NOT NULL AND q.finished IS NOT NULL) WHERE pos=1`).all().map(r=>[key(r),r]));
    const age=new Map(q(`SELECT host,channel,min(first_seen) oldest,count(*) outstanding,
      sum(first_seen<=? - (CASE WHEN security THEN ? ELSE ? END)*86400000) overdue FROM offer_history WHERE resolved IS NULL GROUP BY host,channel`)
      .all(now,config.securityDays,config.days).map(r=>[key(r),r]));
    return active.filter(r=>byId.has(r.host)).map(r=>{
      const h=byId.get(r.host),row=scans.get(key(r)),job=jobs.get(key(r)),a=age.get(key(r));
      const contact=r.missing?'Missing':!r.last_seen?'Never':now-r.last_seen>(data.threshold||48)*3600000?'Offline':'Reporting';
      const scan=row?.scan_started_at?'Scanning':row?.scan_requested?'Queued':row?.scan_error_at?'Failed':!row?.received?'Missing':row.outdated?'Rescan needed':
        now-row.received>inventoryMaxAge?'Stale':row.update_state!=='ok'?row.update_state:row.truncated||row.coverage==='partial'?'Limited':'Current';
      return {id:h.id,name:h.name,team:h.team,system:h.system,group:h.group,channel:r.channel,contact,seen:r.last_seen,scan,truncated:row?.truncated===1,
        received:row?.received,packages:row?.collected,total:row?.expected,coverage:row?.coverage,offers:row?.offers,reported:row?.total,
        installation:installs.get(key(r))?.state,installedAt:installs.get(key(r))?.finished,job:job?.state||'None',jobTime:job?.finished||job?.started,overdue:a?.overdue||0,oldest:a?Math.floor((now-a.oldest)/day):null,
        window:windowOpen(h,config.windows,now)};
    });
  }
  function history(id,search){
    return q(`SELECT * FROM ops_change WHERE (?='' OR host=?) AND instr(lower(package),lower(?)) ORDER BY id DESC LIMIT 200`).all(id,id,search);
  }
  function overdue(){
    const s=settings();
    return q(`WITH due AS (
      SELECT host,channel,package,installed,version,security,first_seen,last_seen,
        first_seen+(CASE WHEN security THEN ? ELSE ? END)*86400000 AS deadline
      FROM offer_history WHERE resolved IS NULL)
      SELECT *,count(*) OVER() AS total FROM due WHERE deadline<=? ORDER BY deadline,host,package LIMIT 500`)
      .all(s.securityDays,s.days,clock());
  }
  return {overdue,bind,candidate,compare,intend,doubt,expected,exact,remember,version,settings,permitted,track,observe,health,history,save(s){
    if(lockedPolicy)throw new ErrorType('Server policy is deployment-managed. Recreate the container to change it.',403);
    if(!validateSettings(s))throw new ErrorType('Check the policy values, recipients and maintenance days.');
    const current=settings();
    s={...s,busyRetries:s.busyRetries??current.busyRetries}; // a page from before 3.4.1 does not know it
    if(s.revision!==current.revision)throw new ErrorType('Settings changed. Reload first.',409);
    q('INSERT OR REPLACE INTO ops_config VALUES(1,?,?)').run(current.revision+1,JSON.stringify(Object.fromEntries(Object.keys(defaults).map(k=>[k,s[k]]))));
  }};
}
