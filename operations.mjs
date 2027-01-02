import {createHash} from 'node:crypto';
import {timeZone} from './timezone.mjs';
import {completeInventory,inventoryMaxAge,inventoryChangingStates,updateIdentity} from './inventory.mjs';
import {applicationKey} from './windows-central.mjs';
import {deviationCodes,jobKind,jobStatus,refusalCodes,reviewableCodes} from './public/model.js';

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

/** What an agent of 3.4.1 lists as changed by a job: the packages of the package manager before and after it, or
 *  the updates that Windows installed. Undefined from an older agent, which has only text for people. A list that is
 *  cut off, too long, or has one row that identifies nothing is not complete, and then nothing of it is kept. */
export const changeLimit=500;
export function changeList(channel,raw){
  if(raw===undefined||raw===null)return undefined;
  const words=(value,limit=360)=>typeof value==='string'&&value.length<=limit&&value===value.trim()&&!/[\x00-\x1f\x7f]/.test(value);
  const rows=[], seen=new Set();
  if(raw.complete!==true||!Array.isArray(raw.rows)||raw.rows.length>changeLimit)return {complete:false};
  for(const item of raw.rows){
    const {id='',to='',source='',identity=''}=item??{};
    if(![id,to,source,identity].every(value=>words(value)))return {complete:false};
    const good=channel==='windows-update'?updateIdentity.test(identity)&&(!id||id.split(', ').every(kb=>/^KB[0-9]{1,10}$/.test(kb))):
      channel==='winget'?/^[A-Za-z0-9][\w.+-]*$/.test(id)&&source&&to:/^[A-Za-z0-9][\w.+:~-]*$/.test(id);
    const key=channel==='windows-update'?identity:channel==='winget'?id.toLowerCase():id;
    if(!good||seen.has(key))return {complete:false};
    seen.add(key);
    rows.push(channel==='windows-update'?{id,identity}:channel==='winget'?{id,to,source}:{id,to});
  }
  return {complete:true,rows};
}

/** What became of each named package, as the agent of 3.4.1 says it. Only packages of the job, each once. */
export const outcomeStates=['updated','current','unchanged','other','offered','missing','held','source','unknown'];
export function outcomeList(raw,packages){
  if(!Array.isArray(raw)||raw.length>50)return undefined;
  const words=value=>typeof value==='string'&&value.length<=360&&!/[\x00-\x1f\x7f]/.test(value)?value.trim():'', rows=[];
  for(const item of raw){
    const id=packages.find(p=>p.toLowerCase()===words(item?.id).toLowerCase());
    if(!id||!outcomeStates.includes(item.state)||rows.some(row=>row.id===id))return undefined;
    rows.push({id,state:item.state,...(words(item.from)?{from:words(item.from)}:{}),...(words(item.to)?{to:words(item.to)}:{})});
  }
  return rows;
}

/** SQL for a table "step" with every host that has results, one step in the index schedule_ready (host, state,
 *  channel) for each. No index begins with the state, so that is how open jobs are found without the whole history. */
export const hostSteps=`step(id) AS (SELECT min(host) FROM schedule_result UNION ALL
  SELECT (SELECT min(q.host) FROM schedule_result q WHERE q.host>step.id) FROM step WHERE step.id IS NOT NULL)`;
/** SQL for the rowid of every result in one of these states. */
export const resultsIn=(...states)=>`WITH RECURSIVE ${hostSteps}
  SELECT q.rowid FROM step CROSS JOIN schedule_result q ON q.host=step.id AND q.state IN (${states.map(s=>"'"+s+"'").join(',')})`;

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
  // What a job of named packages is bound to. Linux: also where every offer comes from, one line for each
  // architecture: its name with the architecture, the repository as the package manager names it, and the agent's
  // fingerprint of the address of that repository. The same version from elsewhere is another offer.
  function bound(snap,channel,id){
    const value=offered(snap,channel,id);
    return channel!=='linux'||!value?value:[value,...new Set((snap.updates||[]).filter(o=>names(channel,o,id))
      .map(o=>[o.name,o.source,o.origin??''].join('\t')).sort())].join('\n');
  }
  const sourced=value=>value.split('\n').slice(1).every(line=>line.split('\t')[1]);
  // The installed packages that a Linux update is about. APT and Zypper name an update without its architecture,
  // the installed list can have it: "libc6" is "libc6:amd64" and also "libc6:i386", "timezone" is "timezone.noarch".
  const rpmArch=/\.(noarch|x86_64|i[3-6]86|aarch64|armv7hl|ppc64le|s390x|riscv64)$/;
  function linuxRows(rows,id){
    const exact=rows.filter(row=>(row.id||row.name)===id);
    return exact.length?exact:rows.filter(row=>{const name=row.id||row.name; return name.startsWith(id+':')||name.replace(rpmArch,'')===id;});
  }
  /** The installed packages of an inventory, null when their list is not complete. */
  function installedRows(snap){
    const section=snap.installedPackages??snap.repoPackages;
    return section?.state==='ok'&&section.total<=section.rows.length&&!snap.truncated?section.rows:null;
  }
  /** A complete inventory shows exactly this offer as installed. The same KB or another version is no proof.
   *  An id of null stands for a Windows update by its identity alone. */
  function installed(snap,channel,id,version){
    const section=installedRows(snap);
    if(!version||!section)return false;
    if(channel==='windows-update')return version.split('\n').every(identity=>section.some(row=>row.identity===identity&&(id===null||names(channel,row,id))));
    if(channel==='winget'){
      const rows=section.filter(row=>spelled(channel,row.id||row.name)===spelled(channel,id));
      return rows.length===1&&rows[0].installed+'\n'+rows[0].latestSource===version;
    }
    const rows=linuxRows(section,id);
    version=version.split('\n')[0]; // no list of installed packages says where they came from
    // Of one name several versions can be installed (kernels). Several architectures all have to have it.
    return rows.length>0&&(rows[0].name===id||rows[0].id===id?rows.some(row=>row.installed===version):rows.every(row=>row.installed===version));
  }
  const lastScan=(host,channel)=>JSON.parse(q('SELECT payload FROM runner_inventory WHERE host=? AND channel=?').get(host,channel)?.payload||'{}');
  // --- The latest allowed version ---
  // Such a job may install another version than the page showed, and nothing else may differ: the package, its
  // architectures, and where it comes from. These are its terms. They are fixed like the versions of an exact job:
  // by the order from the page, otherwise when the run first reaches the host. The host finds the version itself.
  /** Linux: one line for each architecture as in bound(), WinGet: the catalog source, Windows Update: the UpdateIDs
   *  without their revisions. '' when the last inventory does not say it clearly. */
  function terms(snap,channel,id){
    const rows=(snap.updates||[]).filter(o=>names(channel,o,id));
    if(!rows.length||snap.updateState!=='ok'||snap.truncated)return '';
    if(channel==='windows-update'){const ids=rows.map(o=>(o.identity||'').split('.')[0]);return ids.every(Boolean)?[...new Set(ids)].sort().join('\n'):'';}
    if(channel==='winget')return rows.length===1&&rows[0].candidate&&rows[0].source||'';
    const value=bound(snap,channel,id);
    return value&&sourced(value)?value.split('\n').slice(1).join('\n'):'';
  }
  const listOf=text=>text.split(/[, ]+/).filter(Boolean);
  function within(snap,channel,approved,now){
    if(channel==='winget')return approved===now;
    if(channel==='windows-update'){
      const old=approved.split('\n'), offers=now.split('\n'), rows=installedRows(snap)??[];
      return offers.every(id=>old.includes(id))&&old.every(id=>offers.includes(id)||rows.some(row=>(row.identity||'').split('.')[0]===id));
    }
    // One approved repository among those that have the version is enough here. The host knows its package manager and
    // is stricter where that could take the version from any of them (agents/go: approvedSource).
    const old=approved.split('\n').map(line=>line.split('\t'));
    return now.split('\n').every(line=>{
      const [name,source,origin]=line.split('\t'), mine=old.filter(row=>row[0]===name), addresses=mine.flatMap(row=>listOf(row[2]??''));
      return origin||addresses.length?listOf(origin??'').some(o=>addresses.includes(o)):listOf(source).some(s=>mine.some(row=>listOf(row[1]).includes(s)));
    });
  }
  /** What the last inventory says about one package of such a job: 'offered', 'current' (proven by the package manager
   *  of the host), 'source' (offered, but not under the approved terms), 'held', 'missing' or 'unknown'. That nothing
   *  is offered proves nothing. "approved" undefined: the terms are still to be fixed. */
  function latest(snap,channel,id,approved){
    const rows=installedRows(snap), offers=(snap.updates||[]).filter(o=>names(channel,o,id));
    if(snap.updateState!=='ok'||snap.truncated||!rows)return {state:'unknown'};
    const mine=channel==='linux'?linuxRows(rows,id):rows.filter(row=>names(channel,row,id));
    const from=[...new Set(mine.map(row=>row.installed))].join(', '), to=[...new Set(offers.map(o=>o.candidate))].filter(Boolean).join(', ');
    const say=state=>({state,...(channel!=='windows-update'?{from,to:state==='current'?from:to}:{})});
    if(mine.some(row=>row.held))return say('held');
    if(offers.length){
      const now=terms(snap,channel,id);
      return say(!now?'unknown':approved===undefined||approved!==''&&within(snap,channel,approved,now)?'offered':'source');
    }
    if(!mine.length)return say('missing');
    if(channel==='windows-update')return say((approved||'').split('\n').filter(Boolean).every(u=>mine.some(row=>(row.identity||'').split('.')[0]===u))&&mine.every(row=>row.identity)?'current':'unknown');
    if(channel==='winget')return say(mine.length===1&&(mine[0].current||mine[0].comparison==='current')&&(!approved||mine[0].latestSource===approved)?'current':'unknown');
    return say(mine.every(row=>row.current)?'current':'unknown');
  }
  const latestStates=(runner,packages,values)=>{const snap=lastScan(runner.host,runner.channel);return packages.map(id=>({id,...latest(snap,runner.channel,id,values?.[id])}));};
  /** Fixes the terms of every package that has none yet and is offered now. A current one has none until then. All
   *  packages or none. Returns what is known about each of them. */
  function bindLatest(runner,job){
    const old=expected(runner.host,job.id)??{}, snap=lastScan(runner.host,runner.channel);
    const states=latestStates(runner,job.packages,Object.fromEntries(Object.entries(old).filter(([,value])=>value)));
    if(states.every(({state})=>state==='offered'||state==='current')){
      const values=Object.fromEntries(states.map(({id,state})=>[id,old[id]||(state==='offered'?terms(snap,runner.channel,id):'')]));
      remember(runner.host,job.id,values,true);
      q('UPDATE ops_expected SET payload=? WHERE host=? AND run=?').run(JSON.stringify(values),runner.host,job.id);
    }
    return states;
  }
  /** For the page and an order from it: {id, state}. The fingerprint names the host, the package and the terms, not
   *  the version: a newer one from the same source is the same order. */
  function latestOffer(host,channel,id){
    const snap=lastScan(host,channel), {state}=latest(snap,channel,id), value=state==='offered'?terms(snap,channel,id):'';
    return {state,terms:value,id:value?createHash('sha256').update(JSON.stringify(['latest',host,channel,id,value])).digest('hex'):''};
  }
  /** What the agent gets with a job: the versions, and for Linux where each of them has to come from. A job for the
   *  latest version has its terms only. */
  function order(host,run,channel,intent){
    const values=expected(host,run);
    if(intent==='latest')return {sources:values};
    if(channel!=='linux')return {versions:values};
    const part=pick=>Object.fromEntries(Object.entries(values).map(([id,value])=>[id,pick(value.split('\n'))]));
    return {versions:part(([version])=>version),sources:part(([,...lines])=>lines.join('\n'))};
  }
  /** For an order: the offer that it is for, '' when it cannot be identified, null when the agent of the host is
   *  older than 3.4.1 and reports no identities (Windows Update). Such an order names the KB only, as before.
   *  "exact": the agent installs exactly this or nothing, and so has to know the source as well. */
  function version(host,channel,id,exact){
    const snap=lastScan(host,channel);
    if(channel==='windows-update'&&!snap.updateIdentities)return null;
    const value=bound(snap,channel,id);
    return exact&&channel==='linux'&&!sourced(value)?'':value;
  }
  const expected=(host,run)=>JSON.parse(q('SELECT payload FROM ops_expected WHERE host=? AND run=?').get(host,run)?.payload||'null');
  // Bound while the agent of the host could install exact versions. (The column kept its name of the first draft.)
  const ofExact=(host,run)=>q('SELECT ordered FROM ops_expected WHERE host=? AND run=?').get(host,run)?.ordered===1;
  const unsourced=(runner,run,packages)=>{const values=expected(runner.host,run);return runner.channel==='linux'&&packages.some(id=>values[id]&&!values[id].includes('\n'));};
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
    if(!job.packages.length)return open;
    // A version without its source is from before this release. Written for an older agent it says only what was
    // offered then: an agent that installs exact versions gets this run bound anew, before its first attempt.
    const kept=expected(runner.host,job.id);
    if(kept){
      if(!exact||ofExact(runner.host,job.id)||job.packages.some(id=>!kept[id])||!unsourced(runner,job.id,job.packages))return open;
      q('DELETE FROM ops_expected WHERE host=? AND run=?').run(runner.host,job.id);
    }
    const snap=lastScan(runner.host,runner.channel), values=Object.create(null);
    for(const id of job.packages){
      const value=bound(snap,runner.channel,id);
      if(value&&(!exact||runner.channel!=='linux'||sourced(value)))values[id]=value;
      else open[snap.updateState==='ok'&&!snap.truncated&&!(snap.updates||[]).some(o=>names(runner.channel,o,id))?'missing':'unclear'].push(id);
    }
    if(!open.missing.length&&!open.unclear.length)remember(runner.host,job.id,values,exact);
    return open;
  }
  /** What one offer in the list of a host is, for an order from that list: a fingerprint of the host, the channel,
   *  the package and everything that identifies the offer. The page sends it back and never reads it. Any other
   *  offer, also with the same version, KB and title, has another one. '' when the offer cannot be identified. */
  function candidate(host,channel,id,shown,exact){
    const value=version(host,channel,id,exact);
    return value===''?'':createHash('sha256').update(JSON.stringify([host,channel,id,value,shown.version,shown.source])).digest('hex');
  }
  // The offers that a job for everything leaves alone, by the same rule as the agent: one KB of an update is enough.
  const numbers=id=>(id||'').split(', ').filter(Boolean).sort().join(', ');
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
  // The installed update with this identity. UpdateID and revision decide. The KB numbers have to be the same ones,
  // in any order: two reports that name one identity with other numbers contradict each other.
  const sameUpdate=(snap,id,identity)=>installed(snap,'windows-update',null,identity)&&
    installedRows(snap).some(row=>row.identity===identity&&numbers(row.id)===numbers(id));
  /** Why the last inventory does not prove that a pilot has what its job was for and what its job did. '' when it
   *  does. That nothing is offered any more is no proof: an update can be withdrawn. "report": the agent's result.
   *  A job for everything takes what is offered when it starts, and what that brings along. So three things have to
   *  agree: what was offered when it was claimed, the complete list of changes of the agent, and the inventory. */
  function doubt(pilot,packages,excluded,report){
    const {host,channel}=pilot, snap=lastScan(host,channel), intent=expected(host,pilot.run_id), changes=report?.changes;
    const some=list=>list.slice(0,3).join(', ')+(list.length>3?' and '+(list.length-3)+' more':'');
    const label=(id,value)=>[id,value.replaceAll('\n',', ')].filter(Boolean).join(' ');
    const latest=pilot.intent==='latest';
    if(!intent||packages.some(id=>latest?intent[id]===undefined:!intent[id]))return 'what its job was for is not known exactly';
    const left=(snap.updates||[]).filter(o=>packages.length?packages.some(id=>names(channel,o,id)):!excepted(channel,o,excluded));
    if(left.length)return 'it still offers '+some(left.map(o=>o.id||o.name));
    if((latest||!packages.length)&&!changes)return 'its agent did not list what the job changed';
    if(changes&&!changes.complete)return 'its agent could not list everything that the job changed';
    if((latest||!packages.length)&&!installedRows(snap))return 'its inventory does not list all installed packages';
    if((latest||!packages.length)&&(pilot.state==='installed')!==changes.rows.length>0)return 'its result and its list of changes contradict each other';
    const rows=changes?.rows??[], value=row=>channel==='windows-update'?row.identity:channel==='winget'?row.to+'\n'+row.source:row.to;
    const removed=rows.filter(row=>channel!=='windows-update'&&!row.to);
    if(removed.length)return 'its job removed '+some(removed.map(row=>row.id));
    const unwanted=rows.filter(row=>channel==='linux'?excluded.some(e=>linuxRows([{name:row.id}],e).length):excepted(channel,row,excluded));
    if(unwanted.length)return 'its job changed '+some(unwanted.map(row=>row.id))+' in spite of an exception';
    const shown=row=>channel==='windows-update'?sameUpdate(snap,row.id,row.identity):channel==='winget'?installed(snap,channel,row.id,value(row)):
      Boolean(installedRows(snap)?.some(found=>(found.id||found.name)===row.id&&found.installed===row.to));
    const every=id=>{const found=linuxRows(installedRows(snap)??[],id);return found.length>0&&found.every(row=>rows.some(change=>change.id===(row.id||row.name)));};
    // The job can meet a later version than the inventory before it. Then the list of the agent says which one.
    const replaced=(id,wanted)=>!packages.length&&(channel==='linux'?every(id):channel==='winget'&&rows.some(row=>spelled(channel,row.id)===spelled(channel,id)&&row.source===wanted.split('\n')[1]));
    // The latest allowed version is what the host has found. So the agent says for each package which one that was.
    if(latest){
      const said=id=>(report.outcomes??[]).find(o=>o.id===id&&['updated','current'].includes(o.state));
      const silent=channel==='windows-update'?[]:packages.filter(id=>!said(id)?.to);
      if(silent.length)return 'its agent did not confirm '+some(silent);
      const open=packages.filter(id=>channel==='windows-update'?!(intent[id]?intent[id].split('\n').every(u=>installedRows(snap).some(row=>names(channel,row,id)&&(row.identity||'').split('.')[0]===u)):
          installedRows(snap).some(row=>names(channel,row,id)&&row.identity)):
        !installed(snap,channel,id,said(id).to+(channel==='winget'?'\n'+(intent[id]||installedRows(snap).find(row=>names(channel,row,id))?.latestSource):''))).map(id=>label(id,said(id)?.to??''));
      const all=[...new Set([...open,...rows.filter(row=>!shown(row)).map(row=>label(row.id,value(row)))])];
      return all.length?'its inventory does not show '+some(all)+' as installed':'';
    }
    const missing=(packages.length?packages.map(id=>[id,intent[id]]).filter(([id,wanted])=>!installed(snap,channel,id,wanted)):
      intent.filter(([id,wanted])=>!(channel==='windows-update'?sameUpdate(snap,id,wanted):installed(snap,channel,id,wanted))&&!replaced(id,wanted)))
      .map(([id,wanted])=>label(id,channel==='linux'?wanted.split('\n')[0]:wanted));
    const unseen=rows.filter(row=>!shown(row)).map(row=>label(row.id,value(row)));
    const open=[...new Set([...missing,...unseen])];
    return open.length?'its inventory does not show '+some(open)+' as installed':'';
  }
  /** Named packages against the last inventory: 'same' when every offer of the job is still there, 'installed'
   *  when a complete inventory shows all of them installed, 'unclear' when the job or the inventory does not
   *  identify one of them, otherwise 'changed'. Only 'same' lets anything be installed. */
  function compare(runner,run,packages,intent){
    const versions=expected(runner.host,run), snap=lastScan(runner.host,runner.channel);
    if(intent==='latest'){
      if(!versions||packages.some(id=>versions[id]===undefined))return 'unclear';
      const states=latestStates(runner,packages,versions).map(({state})=>state);
      return states.every(s=>s==='offered'||s==='current')?'same':states.includes('source')?'changed':'unclear';
    }
    if(!versions||packages.some(id=>!versions[id]))return 'unclear';
    // An exact order from a test build without the source: nobody can say any more what was approved.
    const old=unsourced(runner,run,packages);
    if(old&&ofExact(runner.host,run))return 'unclear';
    const states=packages.map(id=>{
      const now=(old?offered:bound)(snap,runner.channel,id);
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
  // --- Jobs and matters to verify -----------------------------------------------------------------------
  //
  // Three things are kept apart (docs/MAINTENANCE.md, "Jobs, updates and verification"). A job keeps its own result
  // for ever: no later job and no inventory changes or settles it. Which updates a host offers now comes from its
  // latest complete inventory alone. A matter to verify stays until somebody has done what it asks for.
  //
  // Equal times are decided by the due time of the run and then by the order in which the runs were made.
  // The queries start at the newest rows, in the index ops_jobs, and read only as far back as the answer needs.
  const newest='ORDER BY q.finished DESC,r.due DESC,r.rowid DESC';
  const prepared=new Map(); // the few texts below, compiled once. Only the statements are kept, never what they answer.
  const fixed=sql=>prepared.get(sql) ?? prepared.set(sql,db.prepare(sql)).get(sql);
  const lanes="WITH lane AS MATERIALIZED (SELECT value->>0 AS host,value->>1 AS channel FROM json_each(?))";
  const laneList=rows=>JSON.stringify(rows.map(r=>[r.host,r.channel]));
  const key=r=>r.host+'|'+r.channel;
  const codeOf=q=>`CASE WHEN json_valid(${q}.report) THEN ${q}.report->>'$.code' END`;
  /** Only the rows of hosts that have ever had a job. The queries below need not ask for the others. */
  const withJobs=rows=>{const hosts=new Set(fixed(`WITH RECURSIVE ${hostSteps} SELECT id FROM step`).all().map(r=>r.id));return rows.filter(r=>hosts.has(r.host));};
  /** The newest job of each lane whatever became of it. One that runs or is not verified comes first. */
  function latestJobs(rows){
    if(!rows.length)return new Map();
    const pick=(states,order)=>`(SELECT q.rowid FROM schedule_result q JOIN schedule_run r ON r.id=q.run_id
      WHERE q.host=lane.host AND q.channel=lane.channel AND q.state ${states} ${order} LIMIT 1)`;
    return new Map(fixed(`${lanes} SELECT q.host,q.channel,q.state,q.started,q.finished,q.run_id,r.action,${codeOf('q')} AS code FROM lane
      JOIN schedule_result q ON q.rowid=coalesce(${pick("IN ('unknown','running')",newest.replace('q.finished','coalesce(q.finished,q.started,0)'))},${pick("NOT IN ('waiting','unknown','running')",newest)})
      JOIN schedule_run r ON r.id=q.run_id`).all(laneList(rows)).map(r=>[key(r),r]));
  }
  /** The newest package job of each lane that has started and ended. */
  function latestInstallations(rows){
    if(!rows.length)return new Map();
    return new Map(fixed(`${lanes} SELECT q.host,q.channel,q.state,q.finished,q.run_id,${codeOf('q')} AS code FROM lane
      JOIN schedule_result q ON q.rowid=(SELECT q.rowid FROM schedule_result q JOIN schedule_run r ON r.id=q.run_id
        WHERE q.host=lane.host AND q.channel=lane.channel AND q.finished IS NOT NULL AND q.started IS NOT NULL
          AND r.action IN ('linux','winget','windows-update') ${newest} LIMIT 1)`).all(laneList(rows)).map(r=>[key(r),r]));
  }
  /** When a job of each lane failed last, if that was in the last seven days, whatever came after it. The index of the
   *  times is read from the newest one back to the first that failed, and never further than those seven days. */
  function lastFailures(rows,now){
    if(!rows.length)return new Map();
    return new Map(fixed(`${lanes} SELECT lane.host,lane.channel,(SELECT q.finished FROM schedule_result q INDEXED BY ops_jobs
      WHERE q.host=lane.host AND q.channel=lane.channel AND q.finished>=? AND q.state='failed' ORDER BY q.finished DESC,q.rowid DESC LIMIT 1) AS at FROM lane`).all(laneList(rows),now-7*day).filter(r=>r.at!==null).map(r=>[key(r),r.at]));
  }
  const inList=list=>list.map(s=>"'"+s+"'").join(',');
  // Deviations are few and stay for ever, among any number of other jobs. This index holds only them, so that no page
  // reads old reports. It is no data of its own: the schema stays 3, and 3.4.3 keeps it up to date without using it.
  const deviates=q=>`${q}.state='action' AND ${codeOf(q)} IN (${inList(deviationCodes)})`;
  if(!q("SELECT 1 FROM sqlite_master WHERE type='index' AND name='schedule_verify'").get())
    db.exec(`CREATE INDEX schedule_verify ON schedule_result(host) WHERE ${deviates('schedule_result')}`.replaceAll('schedule_result.',''));
  // --- Reviews: an administrator states that one deviation has been checked on the host ---
  // A review is one row of ops_state for the one result with this run and host, and only for that as it was: with another
  // channel, state, code or end it is about something else. It is written once and never replaced. The result itself, holds
  // and jobs know nothing of it. What cannot be read counts for nothing: the deviation stays open and says so.
  const reviewKey=q=>`'review:v1:'||json_array(${q}.run_id,${q}.host)`;
  const isReview=q=>`json_type(s.value)='object' AND json_type(s.value,'$.version')='integer' AND s.value->>'$.version'=1
    AND json_type(s.value,'$.run')='text' AND s.value->>'$.run'=${q}.run_id AND json_type(s.value,'$.host')='text' AND s.value->>'$.host'=${q}.host
    AND s.value->>'$.channel' IS ${q}.channel AND s.value->>'$.code' IS ${codeOf(q)} AND ${q}.state='action'
    AND json_type(s.value,'$.finished')='integer' AND s.value->>'$.finished'=${q}.finished AND json_type(s.value,'$.confirmed')='true'
    AND json_type(s.value,'$.reviewedAt')='integer' AND s.value->>'$.reviewedAt'>0 AND json_type(s.value,'$.reviewedBy')='text' AND s.value->>'$.reviewedBy'<>''
    AND coalesce(json_type(s.value,'$.comment'),'text')='text'`;
  const reviewOf=(q,found,fault)=>`(SELECT CASE WHEN typeof(s.value)<>'text' OR NOT json_valid(s.value) THEN ${fault} WHEN ${isReview(q)} THEN ${found} ELSE ${fault} END FROM ops_state s WHERE s.key=${reviewKey(q)})`;
  /** SQL for 1: reviewed, 2: a review that cannot be used, null: none. */
  const reviewed=q=>reviewOf(q,1,2);
  /** SQL for who reviewed the deviation and when, as JSON, or null. Only the details of a single result have the comment. */
  const reviewText=(q,comment=false)=>`CASE WHEN ${deviates(q)} THEN ${reviewOf(q,`json_object('at',s.value->'$.reviewedAt','by',s.value->>'$.reviewedBy'${comment?",'comment',s.value->>'$.comment'":''})`,`'{"unreadable":true}'`)} END`;
  const reviewFrom=text=>{if(text===null||text===undefined)return undefined;const {comment,...r}=JSON.parse(text);return comment?{...r,comment}:r;};
  const id=(v,max=200)=>typeof v==='string'&&v.trim()!==''&&[...v].length<=max&&v.isWellFormed()&&!/\p{Cc}/u.test(v);
  function reviewComment(raw){
    if(raw===undefined)return undefined;
    const v=typeof raw==='string'?raw.replace(/\r\n?/g,'\n').trim():null;
    // No control characters but line breaks and tabs, and none that turn the direction of the text around it.
    if(v===null||[...v].length>500||!v.isWellFormed()||/[\u202a-\u202e\u2066-\u2069]|(?![\n\t])\p{Cc}/u.test(v))throw new ErrorType('The comment can have up to 500 characters of plain text.');
    return v||undefined;
  }
  /** Saves one review and its entry in the audit together. "transaction" makes both visible at once or neither. */
  function review(body,principal,transaction,audit){
    if(principal?.role!=='admin'||typeof principal.id!=='string'||!principal.id)throw new ErrorType('Administrator session required',403);
    const fields=['run','host','channel','code','finished','confirmed','comment'];
    if(!body||typeof body!=='object'||Array.isArray(body)||Object.keys(body).some(k=>!fields.includes(k))||![body.run,body.host,body.channel,body.code].every(v=>id(v))||
      !Number.isSafeInteger(body.finished)||body.finished<=0||body.confirmed!==true)throw new ErrorType('Select one result and confirm that you have checked it on the host.');
    const {run,host,channel,code,finished}=body,comment=reviewComment(body.comment);
    try{return transaction(()=>{
      if(!workspace().hosts.some(h=>h.id===host))throw new ErrorType('Host not found.',404);
      const row=fixed(`SELECT q.channel,q.state,q.finished,${codeOf('q')} AS code,${reviewed('q')} AS reviewed,${reviewText('q')} AS review FROM schedule_result q WHERE q.run_id=? AND q.host=?`).get(run,host);
      if(!row)throw new ErrorType('Job result not found.',404);
      if(row.state!=='action'||row.channel!==channel||row.code!==code||row.finished!==finished)throw new ErrorType('This result has changed since the page was loaded. Nothing was saved. Reload the list.',409);
      if(!reviewableCodes.includes(code))throw new ErrorType('A result like this one cannot be marked as reviewed.',409);
      const done=(status,{at,by})=>({status,reviewedAt:at,reviewedBy:by});
      if(row.reviewed===1)return done('already_reviewed',reviewFrom(row.review));
      if(row.reviewed!==null)throw new ErrorType('The saved review of this result cannot be read. It is kept as it is, and the result stays open.',409);
      const now=clock(),value=JSON.stringify({version:1,run,host,channel,code,finished,confirmed:true,reviewedAt:now,reviewedBy:principal.id,comment});
      q(`INSERT INTO ops_state(key,value) SELECT ${reviewKey('q')},? FROM schedule_result q WHERE q.run_id=? AND q.host=?`).run(value,run,host);
      if(q(`SELECT ${reviewed('q')} AS r FROM schedule_result q WHERE q.run_id=? AND q.host=?`).get(run,host).r!==1)throw Error('the review was not stored');
      audit(principal,'REVIEW','/api/schedule/review-deviation',200,JSON.stringify({run,host,channel,code,finished}),now);
      return done('reviewed',{at:now,by:principal.id});
    });}catch(error){
      if(error instanceof ErrorType)throw error;
      console.error('PPH_REVIEW: a review could not be saved ('+(error.code||'error')+').');
      throw new ErrorType('The review could not be saved. Reload the list before you try again.',503);
    }
  }
  /** Map of host to what somebody has to verify there, each with the job that it is about: an unknown outcome, which
   *  stops the host until it is released, and a job that ended with a verification deviation, until an administrator has
   *  reviewed that one. Nothing else takes one away: neither a later job nor an inventory says anything about it. "host": only that one. */
  function matters(host=null){
    const steps=host===null?hostSteps:'step(id) AS (VALUES (?1))', found=new Map();
    for(const row of fixed(`WITH RECURSIVE ${steps}, deviation(id,review) AS MATERIALIZED (
        SELECT q.rowid,coalesce(${reviewed('q')},0) FROM schedule_result q INDEXED BY schedule_verify WHERE ${deviates('q')} ${host===null?'':'AND q.host=?1'}),
      open(id,review) AS MATERIALIZED (SELECT q.rowid,NULL FROM step CROSS JOIN schedule_result q ON q.host=step.id AND q.state='unknown' AND q.channel<>'trivy'
        UNION ALL SELECT id,review FROM deviation WHERE review<>1)
      SELECT q.host,q.channel,q.state,q.finished,q.run_id AS run,r.name,r.action,${codeOf('q')} AS code,CASE WHEN json_valid(q.report) THEN q.report->>'$.message' END AS message,open.review
      FROM open CROSS JOIN schedule_result q ON q.rowid=open.id CROSS JOIN schedule_run r ON r.id=q.run_id
      ORDER BY q.state='unknown' DESC,q.finished DESC,q.rowid DESC`).all(...host===null?[]:[host])){
      const {host:id,message,review,...rest}=row, deviation=row.state!=='unknown';
      if(!found.has(id))found.set(id,[]);
      found.get(id).push({...rest,kind:deviation?'deviation':'unknown',message:message??'',
        ...deviation&&{reviewable:review===0&&reviewableCodes.includes(row.code)&&Number.isSafeInteger(row.finished)&&row.finished>0,...review>0&&{reviewFault:true}}});
    }
    return found;
  }
  /** What a page of 3.4.3 that is still open in a browser asks for. It shows an unknown outcome by itself. */
  const openIssues=list=>(list??[]).filter(m=>m.kind==='deviation').map(({channel,action,state,finished,message})=>({channel,action,state,finished,message}));
  // --- Jobs that ended badly, as events for the alerts ---
  // An event is one job of one host that ended in one way at one time. Later jobs and inventories do not touch it.
  const mailTime=new Intl.DateTimeFormat('en-GB',{timeZone,dateStyle:'short',timeStyle:'short'});
  const named=rows=>{
    const names=rows.length?new Map(workspace().hosts.map(h=>[h.id,h.name])):null;
    return rows.map(({id,finished,...job})=>({id,finished,line:[names.get(job.host)??job.hostname,job.channel,
      jobKind(job)+' '+jobStatus(job.state,job)[0].toLowerCase(),job.name.replace(/[\x00-\x1f\x7f]/g,' '),mailTime.format(finished)].join(' · ')+
      (job.state==='unknown'?' · Verify the host before it is released.':'')}));
  };
  const eventId="json_array(q.host,q.channel,q.state||'-'||q.finished,q.run_id)";
  const eventRows=(from,where)=>`SELECT ${eventId} AS id,q.host,q.hostname,q.channel,q.state,q.started,q.finished,r.name,r.action,${codeOf('q')} AS code
    FROM ${from} JOIN schedule_run r ON r.id=q.run_id WHERE ${where} ORDER BY q.finished,q.rowid`;
  const events={
    /** The oldest that ended at or after "from", without the "known" ones. */
    since:(from,known,limit)=>named(fixed(`WITH RECURSIVE ${hostSteps} ${eventRows(`step CROSS JOIN json_each('["linux","windows-update","winget"]') c CROSS JOIN schedule_result q ON q.host=step.id AND q.channel=c.value AND q.finished>=?`,
      `q.state IN ('failed','action','unknown') AND ${eventId} NOT IN (SELECT value FROM json_each(?))`)} LIMIT ?`).all(from,JSON.stringify(known),limit)),
    /** What an alert of 3.4.3 was about. It did not name the job, so several can fit. */
    of:(host,channel,state,finished)=>named(fixed(eventRows('schedule_result q','q.host=? AND q.channel=? AND q.finished=? AND q.state=?')).all(host,channel,finished,state)),
    /** Every unknown outcome that nobody has verified yet. */
    unknown:()=>named(fixed(eventRows('schedule_result q',`q.channel<>'trivy' AND q.finished IS NOT NULL AND q.rowid IN (${resultsIn('unknown')})`)).all()),
    now:clock
  };
  // --- The history of jobs: every result that ended, page by page ---
  const jobGroups={all:'1',completed:"q.state IN ('installed','verified','noop')",failed:"q.state='failed'",unknown:"q.state='unknown'",cancelled:"q.state='cancelled'",
    blocked:`(q.state='missed' OR q.state='action' AND (q.started IS NULL OR ${codeOf('q')} IN (${inList(refusalCodes)})))`,
    review:`(q.state='action' AND q.started IS NOT NULL AND coalesce(${codeOf('q')},'') NOT IN (${inList(refusalCodes)}))`,
    deviations:`(${deviates('q')})`};
  const jobPage=50;
  /** One page, the newest first. "before" is the position that the page before it gave, so a job that ends meanwhile
   *  moves nothing. Each lane is read only until it has filled the page; a search reads on until it finds enough. */
  function jobs({host='',channel='',group='all',search='',from=0,to=null,before=''}={}){
    const channels=['linux','windows-update','winget'], position=/^(\d{1,15}):(\d{1,15})$/.exec(before);
    if(!Object.hasOwn(jobGroups,group)||channel&&!channels.includes(channel)||before&&!position||![from,to??0].every(Number.isSafeInteger))throw new ErrorType('Select a valid job filter.');
    const [at,row]=position?position.slice(1).map(Number):[to??Number.MAX_SAFE_INTEGER,Number.MAX_SAFE_INTEGER];
    const rows=fixed(`WITH RECURSIVE ${host?'step(id) AS (VALUES (?1))':hostSteps}, lane AS MATERIALIZED (SELECT step.id AS host,c.value AS channel FROM step CROSS JOIN json_each(?2) c WHERE step.id IS NOT NULL),
        page AS MATERIALIZED (SELECT j.value AS id FROM lane CROSS JOIN json_each((SELECT json_group_array(id) FROM (SELECT q.rowid AS id FROM schedule_result q JOIN schedule_run r ON r.id=q.run_id
          WHERE q.host=lane.host AND q.channel=lane.channel AND q.finished BETWEEN ?3 AND ?4 AND (q.finished<?4 OR q.rowid<=?5) AND ${jobGroups[group]}
            AND (?6='' OR instr(lower(q.hostname||' '||r.name||' '||r.packages||' '||coalesce(q.report,'')),lower(?6)))
          ORDER BY q.finished DESC,q.rowid DESC LIMIT ${jobPage+1}))) j)
      SELECT q.rowid AS position,q.run_id AS run,q.host,q.hostname,q.channel,q.state,q.started,q.finished,r.name,r.action,r.packages,r.intent,${codeOf('q')} AS code,
        CASE WHEN json_valid(q.report) THEN q.report->>'$.message' END AS message,${reviewText('q')} AS review
      FROM page JOIN schedule_result q ON q.rowid=page.id JOIN schedule_run r ON r.id=q.run_id ORDER BY q.finished DESC,q.rowid DESC LIMIT ${jobPage+1}`)
      .all(host,JSON.stringify(channel?[channel]:channels),from,at,row,search);
    const more=rows[jobPage];
    return {rows:rows.slice(0,jobPage).map(({position,packages,review,...r})=>({...r,packages:JSON.parse(packages),review:reviewFrom(review)})),next:more?more.finished+':'+more.position:null};
  }
  function health(now=clock()){
    const data=workspace(), config=settings(), byId=new Map(data.hosts.map(h=>[h.id,h]));
    const active=q(registered).all(), open=matters();
    const seen=new Set(active.map(key));
    const absent=({host,channel})=>{if(!seen.has(key({host,channel}))){active.push({host,channel,missing:true});seen.add(key({host,channel}));}};
    for(const h of data.hosts)absent({host:h.id,channel:h.os==='Linux'?'linux':'windows-update'});
    // A job that is open stops the whole host, and what has to be verified stays so, also when the agent of its channel has been
    // removed since. A channel that was removed and left nothing open is not listed: nobody has to do anything about it.
    for(const r of fixed(`SELECT DISTINCT host,channel FROM schedule_result WHERE channel<>'trivy' AND rowid IN (${resultsIn('unknown','running')})`).all())absent(r);
    for(const [host,list] of open)for(const {channel} of list)absent({host,channel});
    const removed=new Map(q('SELECT host,channel,uninstalled_at FROM agent_uninstalled').all().map(r=>[key(r),r.uninstalled_at]));
    const inventory=q(`SELECT i.host,i.channel,i.received,i.update_state,i.total,i.scan_requested,i.scan_started_at,i.scan_error_at,
      i.payload->>'$.truncated' truncated,json_array_length(i.payload,'$.updates') offers,
      coalesce(json_array_length(i.payload,'$.installedPackages.rows'),json_array_length(i.payload,'$.repoPackages.rows')) collected,
      coalesce(i.payload->>'$.installedPackages.total',i.payload->>'$.repoPackages.total') expected,
      coalesce(i.payload->>'$.installedPackages.state',i.payload->>'$.repoPackages.state') coverage,
      EXISTS(SELECT 1 FROM schedule_result q WHERE q.host=i.host AND q.channel=i.channel
        AND q.finished>i.received AND q.state IN (${inventoryChangingStates})) outdated
      FROM runner_inventory i`).all();
    const scans=new Map(inventory.map(r=>[key(r),r]));
    const worked=withJobs(active), jobs=latestJobs(worked), installs=latestInstallations(worked), failures=lastFailures(worked,now);
    const age=new Map(q(`SELECT host,channel,min(first_seen) oldest,count(*) outstanding,
      sum(first_seen<=? - (CASE WHEN security THEN ? ELSE ? END)*86400000) overdue FROM offer_history WHERE resolved IS NULL GROUP BY host,channel`)
      .all(now,config.securityDays,config.days).map(r=>[key(r),r]));
    return active.filter(r=>byId.has(r.host)).map(r=>{
      const h=byId.get(r.host),row=scans.get(key(r)),job=jobs.get(key(r)),last=installs.get(key(r)),a=age.get(key(r)),verify=(open.get(r.host)??[]).filter(m=>m.channel===r.channel);
      const contact=r.missing?removed.has(key(r))?'Uninstalled':'Missing':!r.last_seen?'Never':now-r.last_seen>(data.threshold||48)*3600000?'Offline':'Reporting';
      // Without an agent the last report is only what was so once, however young it is.
      const scan=r.missing?row?.received?'Historical':'Missing':row?.scan_started_at?'Scanning':row?.scan_requested?'Queued':row?.scan_error_at?'Failed':!row?.received?'Missing':row.outdated?'Rescan needed':
        now-row.received>inventoryMaxAge?'Stale':row.update_state!=='ok'?row.update_state:row.truncated||row.coverage==='partial'?'Limited':'Current';
      return {id:h.id,name:h.name,team:h.team,system:h.system,group:h.group,channel:r.channel,contact,uninstalledAt:r.missing?removed.get(key(r)):undefined,seen:r.last_seen,scan,truncated:row?.truncated===1,
        received:row?.received,packages:row?.collected,total:row?.expected,coverage:row?.coverage,offers:row?.offers,reported:row?.total,
        installation:last?.state,installationCode:last?.code??undefined,installedAt:last?.finished,job:job?.state||'None',jobCode:job?.code??undefined,jobStarted:job?.started,jobAction:job?.action,jobTime:job?.finished||job?.started,
        matters:verify.map(({message,...m})=>m),openIssues:openIssues(verify),failedAt:failures.get(key(r)),scanFailedAt:row?.scan_error_at??undefined,
        overdue:a?.overdue||0,oldest:a?Math.floor((now-a.oldest)/day):null,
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
  return {overdue,bind,bindLatest,latestOffer,order,candidate,compare,intend,doubt,expected,exact:ofExact,remember,version,settings,permitted,track,observe,health,matters,review,reviewText,reviewFrom,openIssues,jobs,events,latestInstallations,history,save(s){
    if(lockedPolicy)throw new ErrorType('Server policy is deployment-managed. Recreate the container to change it.',403);
    if(!validateSettings(s))throw new ErrorType('Check the policy values, recipients and maintenance days.');
    const current=settings();
    s={...s,busyRetries:s.busyRetries??current.busyRetries}; // a page from before 3.4.1 does not know it
    if(s.revision!==current.revision)throw new ErrorType('Settings changed. Reload first.',409);
    q('INSERT OR REPLACE INTO ops_config VALUES(1,?,?)').run(current.revision+1,JSON.stringify(Object.fromEntries(Object.keys(defaults).map(k=>[k,s[k]]))));
  }};
}
