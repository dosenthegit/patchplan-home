import {refreshed,change,keepOption,stale} from './workspace.js?v=3.5.1';
import {contactLabel,isDemoMode,jobKind,jobStatus,healthRows,hostCount,intentLabel,inventoryLabel,limitedInventory,matterLabel,matterLink,matterNote,reviewChecks,noOutput,outputTitle,packageLines} from './model.js?v=3.5.1';
const $=id=>document.getElementById(id);
const esc=v=>String(v??'—').replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';');
import {timeZone} from '/workspace-timezone.js';
import {operationsTabs} from './workspace.js?v=3.5.1';
const params=new URLSearchParams(location.search);
const settings=location.pathname==='/settings';
const tab=settings?params.get('tab')||'general':['attention','restart','overdue','jobs'].find(k=>k===params.get('tab'))||'health';
const dt=new Intl.DateTimeFormat('en-GB',{timeZone,dateStyle:'short',timeStyle:'short'});
const stamp=v=>v?dt.format(v):'—';
const ratio=(a,b)=>a==null?'—':a+' / '+(b??'?');
function statusCell(state){
  if(state?.matters)return state.matters.map(m=>'<div><a class="tag amber" href="'+esc(matterLink(state.host,m))+'" title="'+esc(matterNote(m))+'"><i></i>'+esc(matterLabel(m))+'</a><small>'+esc(m.name+' · '+stamp(m.finished))+'</small></div>').join('')||'—';
  const [label,tone]=jobStatus(state?.state||'None',state);
  return !state?.state||state.state==='None'?esc(label):'<span class="tag '+tone+'"><i></i>'+esc(label)+'</span>';
}
const table=(cols,rows,statusColumns=[])=>'<div class="table-wrap"><table><thead><tr>'+cols.map(c=>'<th>'+esc(c)+'</th>').join('')+
  '</tr></thead><tbody>'+rows.map(r=>'<tr>'+r.map((v,i)=>'<td>'+(statusColumns.includes(i)?statusCell(v):esc(v))+'</td>').join('')+'</tr>').join('')+'</tbody></table></div>'+
  (!rows.length?'<p class="empty">No matching records</p>':'');
let data,seq=0,loadedAt=0;
const error=e=>$('notice').textContent=e.message;
const readFailed=e=>$('notice').textContent=stale(settings?'the settings':'the state of the hosts',loadedAt)+' '+e.message;
async function api(body,query=''){
  if(body)return change('/api/schedule/operations'+query,body);
  const r=await fetch('/api/schedule/operations'+query);
  const v=await r.json();
  if(!r.ok)throw Error(v.message||'Operation failed');
  return v;
}
function draw(){
  if(!data)return;
  const scope=$('scope').value,boot=new Set(data.restart);
  history.replaceState({...history.state,op:[...document.querySelectorAll('#health input,#health select')].map(e=>e.value)},'');
  const chosen={term:$('term').value,host:$('health-host')?.value,team:$('team').value,system:$('system').value},rows=healthRows(data,{...chosen,scope});
  // A counter says how many hosts its button shows, with what is chosen now.
  for(const b of $('cards').children){
    b.textContent=b.dataset.scope+' · '+hostCount(healthRows(data,{...chosen,scope:b.dataset.scope}));
    b.classList.toggle('primary',b.dataset.scope===scope);
  }
  $('count').textContent=hostCount(rows)+' hosts · '+rows.length+' channels';
  if(tab==='overdue'&&scope==='Overdue'&&data.due){
    const hosts=new Map(rows.map(h=>[JSON.stringify([h.id,h.channel]),h]));
    const due=data.due.filter(r=>hosts.has(JSON.stringify([r.host,r.channel])));
    $('count').textContent=due.length+' overdue offers'+(data.due[0]?.total>500?' · First 500 before filtering':'');
    $('rows').innerHTML=table(['Host','Channel','Package','Installed','Offered','Security','First seen','Deadline','Last seen','Inventory'],due.map(r=>{
      const h=hosts.get(JSON.stringify([r.host,r.channel]));
      return [h.name,r.channel,r.package,r.installed,r.version,r.security?'Yes':'No',stamp(r.first_seen),stamp(r.deadline),stamp(r.last_seen),h.scan];
    }));
    $('rows').querySelectorAll('tbody tr').forEach((tr,i)=>{
      const r=due[i],a=document.createElement('a'),b=document.createElement('a');
      a.href='/?host='+encodeURIComponent(r.host)+'#hosts';a.textContent=tr.cells[0].textContent;tr.cells[0].replaceChildren(a);
      b.href='/patches?'+new URLSearchParams({target:r.host,channel:r.channel,q:r.package});b.textContent=r.package;tr.cells[2].replaceChildren(b);
    });
    return;
  }
  if(scope==='To verify'&&data.health.every(r=>r.matters)){drawMatters(rows);return;}
  $('rows').innerHTML=table(['Host','Channel','Contact','Last contact','Inventory','Last report','Packages / total','Offers / total','To verify','Latest job','Job time','Latest finished installation','Finished','Restart','Oldest offer','Overdue','Window'],
    rows.map(r=>[r.name,r.channel,contactLabel(r)+(r.uninstalledAt?' · '+stamp(r.uninstalledAt):''),stamp(r.seen),inventoryLabel(r),stamp(r.received),ratio(r.packages,r.total)+' · '+(r.coverage||'unknown'),
    ratio(r.offers,r.reported),{host:r.id,matters:r.matters??[]},{state:r.job,code:r.jobCode,started:r.jobStarted},stamp(r.jobTime),{state:r.installation,code:r.installationCode},stamp(r.installedAt),boot.has(r.id)?'Required':'—',r.oldest==null?'—':r.oldest+' d',r.oldest==null?'—':r.overdue,r.window?'Open':'Closed']),[8,9,11]);
  $('rows').querySelectorAll('tbody tr').forEach((tr,i)=>{
    const a=document.createElement('a');a.textContent=rows[i].name;a.href='/?host='+encodeURIComponent(rows[i].id)+'#hosts';
    if(limitedInventory(rows[i])){
      const cell=tr.cells[4];
      cell.title='The update check is current. All reported rows were received, but WinGet may not list every installed application.';
      cell.tabIndex=0;
      cell.setAttribute('aria-label',cell.textContent+'. '+cell.title);
    }
    tr.cells[0].replaceChildren(a);
  });
}
const field=(label,name,value,type='text',extra='')=>'<label class="field">'+label+'<input type="'+type+'" name="'+name+'" value="'+esc(value)+'" '+extra+'></label>';
function addRule(key,r={}){
  const line=document.createElement('div');
  line.className='actions';
  line.innerHTML='<label class="field">Scope<select name="key">'+['team','system','group'].map(k=>'<option '+(r.key===k?'selected':'')+'>'+k+'</option>').join('')+'</select></label>'+
    field('Exact name','value',r.value||'','text','required')+field('Days (Sun 0 – Sat 6)','days',(r.days||[1,2,3,4,5]).join(','),'text','required pattern="[0-6](,[0-6])*"')+
    field('From','start',r.start||'22:00','time','required')+field('Until','end',r.end||'04:00','time','required')+
    '<button class="button" type="button">Remove</button>';
  line.querySelector('button').onclick=()=>line.remove();
  $(key).append(line);
}
function policy(){
  const s=data.policy,b=data.status.backup,failed=data.status.backupFailure,ahead=data.status.backupAhead;
  $('policy').innerHTML='<h2>Patch deadlines</h2><div class="actions">'+
    field('Security (days)','securityDays',s.securityDays,'number','required min="1" max="365"')+
    field('Other (days)','days',s.days,'number','required min="1" max="365"')+'</div>'+
    '<h2>Maintenance windows · '+esc(data.timeZone)+'</h2><p>Start restrictions apply to installations and restarts. Multiple scopes must overlap. Hosts without matching rules are unrestricted.</p>'+
    '<div id="windows"></div><button type="button" class="button" id="addWindow">Add window</button>'+
    '<h2>Email alerts</h2>'+field('Failed or interrupted jobs, offline agents, pending restarts and failed backups · comma-separated recipients','alerts',s.alerts,'email','multiple')+
    '<p>'+esc(data.status.mailError?'Incomplete. Check SMTP and the server log.':'Last delivery · '+stamp(data.status.lastMail))+'</p>'+
    '<h2>SQLite backups</h2><div class="actions">'+field('Interval in hours (0 disables)','backupHours',s.backupHours,'number','required min="0" max="168"')+
    field('Copies to retain','keep',s.keep,'number','required min="1" max="90"')+'</div><p>Last successful backup · '+esc(b?stamp(b.at)+' · '+b.name:ahead?'its time is uncertain, see below':'none')+'</p>'+
    (ahead?'<p>Verified backup with a time in the future · '+esc(stamp(ahead.at)+' · '+ahead.name)+' · The clock of the server was wrong when it was made, or is wrong now. It does not count for the plan.</p>':'')+
    '<p>Last failed backup · '+esc(failed?stamp(failed.at)+(failed.reason==='space'?' · not enough free space':'')+(failed.resolved?' · resolved by a later backup':' · earlier backups are kept, new attempt every five minutes'):'none')+'</p>'+
    '<p>Next planned backup · '+esc(data.status.backupNext==null?'automatic backups are off':data.status.backupNext<=Date.now()?'within a minute':stamp(data.status.backupNext))+'</p>'+
    '<p class="muted">Backups are kept on the same volume as the database. They do not replace an external backup: copy them, the deployment configuration and the secret files to other storage.</p>'+
    '<div class="actions"><button type="button" class="button" id="backup">Back up now</button><button class="button primary">Save policies</button></div>';
  const names=['patch','windows','notifications','backup'];
  const form=$('policy');
  const sections=[...form.querySelectorAll('h2')];
  for(const [i,h] of sections.entries()){
    const section=document.createElement('section');section.dataset.section=names[i];
    h.before(section);
    while(section.nextElementSibling&&section.nextElementSibling!==sections[i+1])section.append(section.nextElementSibling);
  }
  const save=form.querySelector('button.primary');
  form.append(save);
  form.insertAdjacentHTML('afterbegin','<section data-section="agents"><h2>Agent settings</h2>'+field('Inventory interval (hours)','interval',s.interval,'number','min="1" max="12" required')+
    field('Automatic retries while the package manager of a host is busy (0 disables)','busyRetries',s.busyRetries,'number','min="0" max="5" required')+
    '<p>Only when the agent (3.4.1 or later) reports that nothing was started. At most 30 minutes, never after the start window, and never for restarts.</p>'+
    '<p>Failed or partial update scans retry after one hour. Deploy verified agent releases through your external management system.</p>'+(s.locked?'<p>Contact threshold · '+esc(data.serverLock.contactThreshold)+' hours</p>':'<a class="button" href="/?threshold=1#agents">Change contact threshold</a>')+'</section>');
  const smtp=data.smtpInfo;
  const section=form.querySelector('[data-section=notifications]');
  section.insertAdjacentHTML('afterbegin','<div id="smtp-test"><h2>SMTP delivery</h2>'+
    (smtp.configured?'<p>'+esc(smtp.name+' <'+smtp.from+'>')+' · Port '+esc(smtp.port)+' · '+esc(smtp.mode.toUpperCase())+'</p>'+
      '<div class="actions"><label class="field">Test recipient<input type="email" form="smtp-standalone" id="smtp-to" maxlength="254" placeholder="you@example.com" required></label>'+
      '<button class="button" type="button" id="smtp-send">Send test email</button></div>'+
      '<p id="smtp-result" role="status">Sends one message without saving or changing alert recipients.</p>':
      '<p role="status">SMTP unavailable · '+esc(smtp.error)+'</p><p>Update the container environment and recreate the workspace service.</p>')+'</div>');
  if(smtp.configured){
    const button=$('smtp-send'),recipient=$('smtp-to'),status=$('smtp-result');
    $('smtp-standalone').onsubmit=event=>{event.preventDefault();button.click();};
    button.onclick=async()=>{
      if(!recipient.reportValidity())return;
      button.disabled=recipient.disabled=true;
      status.textContent='Submitting test email…';
      try{
        const response=await fetch('/api/reports/test-email',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({to:recipient.value})});
        const result=await response.json();
        status.textContent=result.message||'SMTP result unavailable.';
      }catch{status.textContent='Connection interrupted. Check delivery before retrying.';}
      finally{button.disabled=recipient.disabled=false;}
    };
  }
  form.querySelector('[data-section=patch]').insertAdjacentHTML('beforeend','<div id="exceptions"></div>');
  exceptions().catch(error);
  s.windows.forEach(r=>addRule('windows',r));
  $('addWindow').onclick=()=>addRule('windows');
  if(s.locked){
    for(const input of form.querySelectorAll('input[name],select[name],textarea[name],#addWindow'))if(!input.closest('#exceptions'))input.disabled=true;
    for(const button of form.querySelectorAll('#windows button'))button.disabled=true;
    save.hidden=true;
    const notice=document.createElement('p');notice.className='muted';notice.textContent='Deployment-managed policy. Edit the read-only policy source and recreate the workspace to change settings.';form.prepend(notice);
  }
  $('backup').onclick=async()=>{
    const button=$('backup');
    button.disabled=true;$('notice').textContent='Backup in progress…';
    try{await api({backup:true});$('notice').textContent='Backup verified. Refresh to see the timestamp.';}catch(e){error(e);}
    finally{button.disabled=false;}
  };
  // Enter in the fields of an exception is for the exception. It must not save the policies.
  $('exceptions').onkeydown=e=>{if(e.key==='Enter'&&e.target.matches('input')){e.preventDefault();$('ex-add')?.click();}};
}
$('policy').onsubmit=e=>{
  e.preventDefault();
  if(data.policy.locked)return;
  const f=new FormData(e.target),s={revision:data.policy.revision,alerts:f.get('alerts')};
  for(const k of ['interval','days','securityDays','keep','backupHours','busyRetries'])s[k]=Number(f.get(k));
  for(const k of ['windows'])s[k]=Array.from($(k).children,line=>{
    const r=Object.fromEntries(Array.from(line.querySelectorAll('[name]'),el=>[el.name,el.value.trim()]));
    if(r.days)r.days=r.days.split(',').map(Number);
    return r;
  });
  const form=e.target;
  form.inert=true;
  load(s,'Policies saved.').catch(error).finally(()=>{form.inert=false;});
};
// Visible on Operations and Settings as long as nobody would be told about a problem.
function deliveryWarning(){
  if(!data.status)return '';
  const missing=[!data.smtpInfo?.configured&&'SMTP is not configured',!data.policy.alerts&&'no alert recipients are set in the server policy file'].filter(Boolean);
  const failed=data.status.backupFailure;
  return [missing.length?'Email alerts are off: '+missing.join(' and ')+'. Failed jobs, offline agents and failed backups are only shown here.':'',
    failed&&!failed.resolved?'The latest database backup failed '+stamp(failed.at)+'. See Settings, Backup.':'',
    data.status.stateError?'The server cannot read or save its backup and alert status. Check the free space and the log. After a restart an alert may be sent twice.':'',
    data.status.mailError&&data.policy.alerts?'An email alert has not reached every recipient, or the state of the hosts could not be read. See Settings, Notifications.':'',
    data.policy.backupHours===0?'Automatic backups are switched off.':''].filter(Boolean).join(' ');
}
async function load(body,done=''){
  const mine=++seq;
  let next;
  try{next=await api(body);}catch(e){if(mine===seq)throw e;return;}
  if(mine!==seq)return; // an answer from before a later request or a review
  data=next;
  $('warnings').textContent=deliveryWarning();
  loadedAt=Date.now();refreshed(loadedAt);
  $('notice').textContent=done;
  $('subtitle').textContent='Overdue from first offer · Security '+data.policy.securityDays+' days · Other '+data.policy.days+' days. Check inventory freshness before acting.';
  if(settings){dirty=false;setupSettings();return;}
  $('tabs').innerHTML=operationsTabs(tab);
  if(tab==='jobs'){await jobHistory([...new Map(data.health.map(h=>[h.id,h.name]))]);return;}
  $('scope').value=params.get('scope')||({attention:'Needs attention',restart:'Restart required',overdue:'Overdue'})[tab]||$('scope').value;
  for(const k of ['team','system']){
    const select=$(k),previous=select.value;
    select.length=1;
    for(const v of [...new Set(data.health.map(r=>r[k]).filter(Boolean))].sort())select.add(new Option(v,v));
    keepOption(select,previous);
    select.onchange=draw;
  }
  let picker=$('health-host');
  if(!picker){
    picker=document.createElement('select');picker.id='health-host';picker.setAttribute('aria-label','Host');
    $('system').after(picker);
    picker.onchange=()=>{
      const u=new URL(location.href);
      if(picker.value)u.searchParams.set('host',picker.value);else u.searchParams.delete('host');
      history.replaceState(history.state,'',u);draw();
    };
  }
  const hostId=new URL(location.href).searchParams.get('host')||'';
  const names=new Map(data.health.map(h=>[h.id,h.name]));
  picker.replaceChildren(new Option('All hosts',''));
  if(hostId&&!names.has(hostId))names.set(hostId,'Unavailable host');
  for(const [id,name] of names)picker.add(new Option(name,id));
  picker.value=hostId;
  if(history.state?.op)document.querySelectorAll('#health input,#health select').forEach((el,i)=>el.tagName==='SELECT'&&el.id!=='scope'?keepOption(el,history.state.op[i]||'',el.id==='health-host'?'Unavailable host':''):el.value=history.state.op[i]||'');
  if(tab==='overdue')data.due=(await api(null,'?overdue=1')).rows;
  $('cards').replaceChildren();
  for(const name of ['Healthy','Needs attention','To verify','Failed','Restart required','Overdue','Not reporting']){
    const button=document.createElement('button');button.className='button';
    button.dataset.scope=name;button.onclick=()=>{$('scope').value=name;draw();};
    $('cards').append(button);
  }
  draw();
}
// --- Every job that ended, the newest first. A later job or inventory changes none of these rows. ---
const jobFilters=[['','All results'],['completed','Completed'],['blocked','Blocked before the start'],['failed','Failed'],['review','Action required or to review'],['unknown','Unknown'],['deviations','Verification deviations'],['cancelled','Cancelled']];
const jobChannels={linux:'Linux','windows-update':'Windows Update',winget:'WinGet'};
const midnight=(day,after)=>{ // the start of a day in the time zone of the server
  let at=Date.parse(day+'T00:00Z')+after*86400000;
  for(let i=0;i<2;i++){
    const p=Object.fromEntries(new Intl.DateTimeFormat('en-GB',{timeZone,dateStyle:'short',timeStyle:'medium'}).formatToParts(at).map(x=>[x.type,x.value]));
    at-=Date.parse(p.year+'-'+p.month+'-'+p.day+'T'+p.hour+':'+p.minute+':'+p.second+'Z')-Date.parse(day+'T00:00Z')-after*86400000;
  }
  return at;
};
// --- To verify: one entry for each matter, with all that identifies it ---
const matterZone=new Intl.DateTimeFormat('en-GB',{timeZone,dateStyle:'medium',timeStyle:'long'});
const channelText=c=>({linux:'Linux','windows-update':'Windows Update',winget:'WinGet'})[c]||c;
let shownMatters=50,wanted=params.get('run');
function drawMatters(rows){
  const all=rows.flatMap(r=>r.matters.map(m=>({...m,host:r.id,hostname:r.name}))),box=$('rows');
  const stopped=new Set(data.health.filter(r=>r.matters.some(m=>m.kind==='unknown')).map(r=>r.id));
  $('count').textContent=all.length+(all.length===1?' result':' results')+' to verify · '+hostCount(rows)+(hostCount(rows)===1?' host':' hosts');
  const wantedHost=new URL(location.href).searchParams.get('host'), asked=m=>m.run===wanted&&(!wantedHost||m.host===wantedHost);
  const at=all.findIndex(asked);
  if(at>=shownMatters)shownMatters=at+1;
  box.replaceChildren(...all.slice(0,shownMatters).map(m=>matterEntry(m,stopped.has(m.host))));
  if(!all.length)box.innerHTML='<p class="empty">Nothing to verify'+(data.health.some(r=>r.matters.length)?' with these filters':'')+'. This says nothing about updates, restarts or contact: see the other views.</p>';
  if(all.length>shownMatters){
    const more=document.createElement('button');more.type='button';more.className='button';more.textContent='Show more';
    more.onclick=()=>{shownMatters+=50;draw();};box.append(more);
  }
  if(wanted){ // opened from a link to one result: only once, and then the list is like any other
    const entry=[...box.children].find(e=>asked({run:e.dataset.run,host:e.dataset.host})),run=wanted,host=wantedHost;
    const open=data.health.flatMap(r=>r.matters.map(m=>({...m,host:r.id}))).find(asked);wanted=null;
    const u=new URL(location.href);u.searchParams.delete('run');history.replaceState(history.state,'',u);
    if(entry){entry.classList.add('wanted');entry.scrollIntoView({block:'center'});entry.focus();}
    else if(open){
      const a=document.createElement('a');a.href=matterLink(open.host,open);a.textContent='Clear the filters';
      $('notice').replaceChildren('That result is open, and the current filters do not show it. ',a,' to see it.');$('notice').dataset.run=run;
    }else{
      const a=document.createElement('a');a.href='/operations?'+new URLSearchParams({tab:'jobs',state:'deviations',...host&&{host}});a.textContent='Job history';
      const fate=document.createElement('span');
      $('notice').replaceChildren('That result is not on the list any more. ',fate,' See also ',a,'.');$('notice').dataset.run=run;
      whatBecame(run,host).then(parts=>fate.replaceChildren(...parts));
    }
  }
}
const resultLink=(host,run)=>'/schedules?'+new URLSearchParams({host,run});
/** What the server knows about a result that is not open: who reviewed it, or that nothing is known. Never a guess. */
async function whatBecame(run,host){
  try{
    const r=await fetch('/api/schedule/result?'+new URLSearchParams({id:run,...host&&{host}})),v=await r.json(),found=v.rows?.[0];
    if(!r.ok)throw Error();
    if(!found)return ['It was not found. It may have been removed with its history.'];
    const a=document.createElement('a');a.href=resultLink(found.host,run);a.textContent='Open the result';
    return [found.review&&!found.review.unreadable?reviewLine(found.review)+'. ':'It does not have to be verified now. ',a,'.'];
  }catch{return ['Its state could not be loaded.'];}
}
function matterEntry(m,stopped){
  const entry=document.createElement('article'),unknown=m.kind==='unknown',zone=m.finished?matterZone.format(m.finished)+' ('+timeZone+')':'not recorded';
  entry.className='matter';entry.tabIndex=-1;entry.dataset.run=m.run;entry.dataset.host=m.host;
  entry.innerHTML='<h3><span class="tag amber"><i></i>'+esc(matterLabel(m))+'</span> <a href="/?host='+encodeURIComponent(m.host)+'#hosts">'+esc(m.hostname)+'</a> · '+esc(channelText(m.channel))+' · '+esc(m.name)+'</h3>'+
    '<dl><div><dt>Ended</dt><dd>'+esc(zone)+'</dd></div><div><dt>Code</dt><dd>'+esc(m.code||'None')+'</dd></div><div><dt>Host ID</dt><dd>'+esc(m.host)+'</dd></div><div><dt>Run ID</dt><dd>'+esc(m.run)+'</dd></div></dl>'+
    '<p>'+esc(unknown||m.reviewable!==true?matterNote(m):reviewChecks[m.code])+'</p>'+
    (stopped&&!unknown?'<p class="muted">Another job of this host has an unknown outcome. The host takes no new job until that one is released. A review of this result does not change that.</p>':'');
  const details=document.createElement('details'),actions=document.createElement('div');actions.className='actions';
  details.innerHTML='<summary>Result of the job</summary><div>Loading…</div>';resultDetails(details,{run:m.run,host:m.host,action:m.action,started:1});
  if(unknown){const a=document.createElement('a');a.className='button';a.href=resultLink(m.host,m.run);a.textContent='View host results in Schedules';actions.append(a);}
  else if(data.canReview===true&&m.reviewable===true){
    const b=document.createElement('button');b.type='button';b.className='button';b.textContent='Mark as reviewed';b.setAttribute('aria-label','Mark as reviewed: '+m.hostname+', '+channelText(m.channel)+', '+m.name);
    b.onclick=()=>reviewDialog(m,stopped);actions.append(b);
  }
  entry.append(details,actions);
  return entry;
}
// Nothing leaves the list before the server has said so and the list has been read again.
function reviewDialog(m,stopped){
  const dialog=$('review-dialog'),{run,host,channel,code,finished}=m;
  let busy=false,unsure=false,closed=false;
  dialog.innerHTML='<form novalidate><header class="dialog-head"><div><h2 id="review-title" tabindex="-1">Mark deviation as reviewed?</h2><p>'+esc(m.hostname+' · '+channelText(channel)+' · '+m.name+' · '+stamp(finished)+' · '+code)+'</p></div></header>'+
    '<div class="dialog-body"><p>'+esc(reviewChecks[code])+'</p><p>I have checked this specific deviation on the host. This records my review only. The original result and any holds remain unchanged.</p>'+
    (stopped?'<p>Another job of this host has an unknown outcome and still stops new jobs.</p>':'')+'<p><b>Leave this open if further investigation is needed.</b></p>'+
    '<p class="muted">Host ID '+esc(host)+' · Run ID '+esc(run)+'</p>'+
    '<label class="check-inline"><input type="checkbox" name="confirmed" required> I have checked this on the host</label>'+
    '<label class="field">Comment (optional)<textarea name="comment" rows="3" aria-describedby="review-hint"></textarea></label><p class="muted" id="review-hint">Up to 500 characters. Do not include secrets.</p>'+
    '<p class="form-error" id="review-error" role="alert"></p></div><footer><button type="button" class="button" data-cancel>Cancel</button><button class="button primary">Mark as reviewed</button></footer></form>';
  const form=dialog.querySelector('form'),submit=form.querySelector('.primary'),cancel=form.querySelector('[data-cancel]'),{confirmed,comment}=form.elements,say=text=>{(closed?$('notice'):$('review-error')).textContent=text;};
  const opener=()=>[...document.querySelectorAll('.matter')].find(e=>e.dataset.run===run&&e.dataset.host===host);
  const open=()=>data?.health.flatMap(r=>r.id===host?r.matters??[]:[]).some(x=>x.run===run);
  const lock=on=>{busy=on;if(on&&!closed)$('review-title').focus();submit.disabled=cancel.disabled=confirmed.disabled=comment.disabled=on;submit.textContent=on?'Saving…':unsure?'Check again':'Mark as reviewed';};
  const finish=text=>{busy=false;if(!closed)dialog.close();$('notice').textContent=text;$('notice').removeAttribute('data-run');};
  const stop=text=>{lock(false);submit.hidden=true;cancel.textContent='Close';say(text);cancel.focus();};
  cancel.onclick=()=>dialog.close();
  // A browser can close a dialog although "cancel" was refused, so the key is stopped too, and what comes later is said on the page.
  dialog.oncancel=e=>{if(busy)e.preventDefault();};dialog.onkeydown=e=>{if(busy&&e.key==='Escape')e.preventDefault();};
  dialog.onclose=()=>{if(closed||dialog.open)return;closed=true;if(!busy)dialog.replaceChildren();(opener()?.querySelector('.actions button')??opener()??$('count')).focus();};
  // After an answer that did not come nobody knows whether the review was saved. The server is asked before anything is sent again.
  async function look(reason){
    try{await load();}catch{unsure=true;lock(false);say(reason+' It is not known whether the review was saved. Nothing is sent again before that is clear.');return;}
    unsure=false;
    if(open()){lock(false);say(reason+' The result is still open. You can try again.');return;}
    finish('The result is not open any more. See Job history for who reviewed it.');
  }
  form.onsubmit=async e=>{
    e.preventDefault();
    if(busy)return;
    if(!unsure){
      if(!confirmed.checked){say('Confirm that you have checked the deviation on the host.');confirmed.focus();return;}
      if([...comment.value.replace(/\r\n?/g,'\n').trim()].length>500){say('The comment can have up to 500 characters.');comment.focus();return;}
    }
    say('');lock(true);
    if(unsure)return look('');
    let r,v;
    try{
      r=await fetch('/api/schedule/review-deviation',{method:'POST',headers:{'Content-Type':'application/json'},signal:AbortSignal.timeout(30000),
        body:JSON.stringify({run,host,channel,code,finished,confirmed:true,...comment.value.trim()&&{comment:comment.value}})});
      v=await r.json();
    }catch{return look('The connection was interrupted.');}
    if(r.status>=500)return look(v.message||'The server reported an error.');
    if(r.status===400){lock(false);say(v.message);return;}
    if(r.status===401)return stop('Your session has ended. Nothing was saved. Sign in again and reload the page.');
    if(!r.ok){await load().catch(()=>unknownList());return stop(v.message||'Nothing was saved.');}
    const done=v.status==='already_reviewed'?'This result was already reviewed by '+v.reviewedBy+', '+stamp(v.reviewedAt)+'. That review stands.':'Reviewed. The result stays in Job history as it was.';
    seq++; // whatever was asked before this is out of date
    try{await load();finish(done);}catch{unknownList();finish(done+' The list could not be loaded again. Refresh before you go on.');}
  };
  dialog.showModal();$('review-title').focus();
}
/** What was on the page is not known to be true any more, so none of it is left: no count and no healthy host. */
function unknownList(){
  data=undefined;$('cards').replaceChildren();$('count').textContent='';
  $('rows').innerHTML='<p class="empty" role="alert">The state of the hosts could not be loaded. It is unknown until Refresh succeeds.</p>';
}
let jobSeq=0;
async function jobHistory(hosts){
  const box=$('jobs');
  $('health').hidden=true;$('cards').hidden=true;box.hidden=false;
  $('subtitle').textContent='What became of every job. Which updates a host offers now is on Health and in Patches.';
  const choice=(name,label,list,value)=>'<select name="'+name+'" aria-label="'+label+'">'+[...list,...value&&!list.some(([v])=>v===value)?[[value,'Unavailable '+label.toLowerCase()]]:[]].map(([v,t])=>'<option value="'+esc(v)+'"'+(v===value?' selected':'')+'>'+esc(t)+'</option>').join('')+'</select>';
  const query=new URLSearchParams(location.search);
  if(!box.querySelector('form')){
    const wanted=k=>query.get(k)||'';
    box.innerHTML='<form class="filter-bar"><input type="search" name="q" maxlength="200" placeholder="Job, package, host or message" aria-label="Search jobs" value="'+esc(wanted('q'))+'">'+
      choice('host','Host',[['','All hosts'],...hosts],wanted('host'))+choice('channel','Channel',[['','All channels'],...Object.entries(jobChannels)],wanted('channel'))+
      choice('state','Result',jobFilters,wanted('state'))+'<label class="field">From<input type="date" name="from" value="'+esc(wanted('from'))+'"></label><label class="field">Until<input type="date" name="to" value="'+esc(wanted('to'))+'"></label>'+
      '<button class="button primary">Apply filters</button></form><p id="job-note" role="status"></p><div id="job-rows"></div><div class="actions"><button type="button" class="button" id="job-more" hidden>Show older jobs</button></div>';
    box.querySelector('form').onsubmit=e=>{e.preventDefault();page('').catch(error);};
  }
  const form=box.querySelector('form'),list=$('job-rows'),more=$('job-more');
  async function page(before){
    const mine=++jobSeq,values=Object.fromEntries([...new FormData(form)].filter(([,v])=>v)),ask=new URLSearchParams(values);
    history.replaceState(history.state,'','?'+new URLSearchParams({tab:'jobs',...values}));
    if(values.from)ask.set('from',midnight(values.from,0));
    if(values.to)ask.set('to',midnight(values.to,1)-1);
    if(before)ask.set('before',before);
    let r,v;
    try{r=await fetch('/api/schedule/jobs?'+ask);v=await r.json();if(!r.ok)throw Error(v.message||'The server did not accept the request.');}
    catch(e){
      if(mine!==jobSeq)return;
      // The rows of an earlier question would answer this one wrongly. Older rows that did not come leave the rest as it is.
      if(!before){list.replaceChildren();more.hidden=true;$('job-note').textContent='The job history could not be loaded.';}
      throw e;
    }
    if(mine!==jobSeq)return;
    if(!before)list.replaceChildren();
    for(const job of v.rows)list.append(jobRow(job));
    $('job-note').textContent=list.children.length?list.children.length+(list.children.length===1?' job':' jobs')+(v.next?' · older ones follow':''):'No jobs match.';
    more.hidden=!v.next;more.onclick=()=>page(v.next).catch(error);
  }
  await page('');
}
function jobRow(job){
  const row=document.createElement('details'),[label,tone]=jobStatus(job.state,job);
  row.className='job-row';
  row.innerHTML='<summary><span class="tag '+tone+'"><i></i>'+esc(label)+'</span> '+(job.review?'<span class="tag neutral"><i></i>'+(job.review.unreadable?'Review not readable':'Reviewed')+'</span> ':'')+'<b>'+esc(job.hostname)+'</b> · '+esc(jobChannels[job.channel]||job.channel)+' · '+esc(jobKind(job))+' · '+esc(job.name)+
    '<small>'+esc([stamp(job.finished),job.action==='reboot'?'':job.packages.length?(job.packages.length>6?job.packages.slice(0,5).join(', ')+' and '+(job.packages.length-5)+' more':job.packages.join(', '))+(intentLabel(job.intent)?' ('+intentLabel(job.intent)+')':''):'All updates',reviewLine(job.review)].filter(Boolean).join(' · '))+'</small></summary><div>Loading…</div>';
  return resultDetails(row,job);
}
const reviewLine=r=>!r?'':r.unreadable?'The saved review cannot be read, so the result is still open in To verify':'Reviewed by '+r.by+', '+stamp(r.at);
/** Loads the result of one host when it is opened. Everything that came from a host or a person is shown as text. */
function resultDetails(row,job){
  row.ontoggle=async()=>{
    if(!row.open||row.dataset.loaded)return;
    row.dataset.loaded='1';
    try{
      const r=await fetch('/api/schedule/result?'+new URLSearchParams({id:job.run,host:job.host})),v=await r.json(),found=v.rows?.[0];
      if(!r.ok||!found)throw Error('The result could not be loaded.');
      const report=found.report??{},part=(title,text)=>text?'<b>'+esc(title)+'</b><pre>'+esc(text)+'</pre>':'';
      row.lastElementChild.innerHTML='<p>'+esc((found.started?'Started '+stamp(found.started):'Not started')+' · Ended '+stamp(found.finished))+' · <a href="'+esc(resultLink(job.host,job.run))+'">Open in Schedules</a></p>'+part(report.code||'Result',report.message||'No details were recorded.')+
        part('Released by an administrator',report.operatorNote&&(report.operatorNote+' '+(report.operatorAttestation?.note??'')))+
        part('Review by an administrator. It says nothing about the packages and changes nothing above',found.review&&[reviewLine(found.review),found.review.comment].filter(Boolean).join('\n'))+part('Selected packages',packageLines(report).join('\n'))+part('Package changes',report.installed)+
        (job.action==='reboot'||!job.started?'':report.packageOutput?part(outputTitle(report),report.packageOutput):'<p>'+esc(noOutput(report))+'</p>');
    }catch(e){row.lastElementChild.textContent=e.message;delete row.dataset.loaded;}
  };
  return row;
}
async function exceptions(){
  const url='/api/schedule/exceptions';
  const r=await fetch(url),v=await r.json();
  if(!r.ok)throw Error('Could not load exceptions');
  const box=$('exceptions');
  box.innerHTML='<h2>Package exceptions</h2><p>Choose a package in <a href="/patches">Patches</a> or enter its exact ID below. Exceptions are saved separately.</p>'+
    '<div class="actions"><select id="ex-channel" aria-label="Channel"><option value="linux">Linux</option><option value="windows-update">Windows Update</option><option value="winget">WinGet</option></select>'+
    '<select aria-label="Host group" id="ex-group">'+[...new Set(data.health.map(h=>h.group).filter(Boolean))].sort().map(g=>'<option>'+esc(g)+'</option>').join('')+'</select>'+
    '<input id="ex-id" placeholder="Package ID or KB" aria-label="Package ID or KB"><input id="ex-reason" placeholder="Reason" maxlength="500" aria-label="Reason">'+
    '<label>Days <input id="ex-days" type="number" value="7" min="1" max="365"></label><button class="button" type="button" id="ex-add">Save exception</button></div>';
  $('ex-add').onclick=async()=>{
    const days=Number($('ex-days').value),pkg=$('ex-id').value.trim(),group=$('ex-group').value,channel=$('ex-channel').value,reason=$('ex-reason').value.trim();
    if(!Number.isInteger(days)||days<1||days>365||!pkg||!group||!reason){$('notice').textContent='Enter the package ID, group, reason and duration.';return;}
    if(!confirm('Defer '+pkg+' for '+group+' for '+days+' days? This replaces any matching exception.'))return;
    try{
      $('ex-add').disabled=true;
      await change(url,{channel,package:pkg,group,reason,expires:Date.now()+days*86400000});
      $('notice').textContent='Exception saved.';await exceptions().catch(()=>{$('notice').textContent='Exception saved. The list could not be loaded again.';});
    }catch(e){error(e);}
    finally{$('ex-add').disabled=false;}
  };
  for(const item of v.rows){
    const row=document.createElement('p');
    row.textContent=[item.package,item.channel,item.host_group,stamp(item.expires),item.reason].join(' · ')+' ';
    const b=document.createElement('button');b.type='button';b.className='button';b.textContent='End exception';
    b.onclick=async()=>{
      if(!confirm('End this package exception?'))return;
      try{
        b.disabled=true;
        await change(url,{channel:item.channel,group:item.host_group,package:item.package,remove:true});
        $('notice').textContent='Exception ended.';await exceptions().catch(()=>{$('notice').textContent='Exception ended. The list could not be loaded again.';});
      }catch(e){b.disabled=false;error(e);}
    };
    row.append(b);box.append(row);
  }
}
let selected=tab,dirty=false;
$('policy').addEventListener('invalid',e=>{const key=e.target.closest('section[data-section]')?.dataset.section;if(key)$('policy').choose(key);},true);
$('policy').addEventListener('input',e=>{if(!e.target.closest('#exceptions,#smtp-test'))dirty=true;});
$('policy').addEventListener('click',e=>{if(e.target.type==='button'&&e.target.id!=='backup'&&!e.target.closest('#exceptions,#smtp-test'))dirty=true;});
window.addEventListener('beforeunload',event=>{if(dirty){event.preventDefault();event.returnValue=true;}});
const integrationDone={suspend:'Integration suspended.',resume:'Exports enabled.',test:'Test event queued. Its delivery shows in the counters after Refresh.',retry:'Failed deliveries queued again.'};
function drawIntegrations(){
  const hidden=$('integrations')?.hidden;
  $('integrations')?.remove();
  const panel=document.createElement('section');
  panel.id='integrations';$('general').after(panel);if(hidden!==undefined)panel.hidden=hidden;
  const x=data.integrations||{},on=x.state==='Enabled';
  panel.innerHTML='<h2>Integrations</h2><p>'+esc(x.state)+'</p>';
  if(x.state==='Disabled')panel.innerHTML+='<p>Enable the optional Compose integration service and configure an approved host list first.</p>';
  else{
    panel.innerHTML+='<p>Destinations and access are restricted by the deployment policy. Resuming starts a new session and discards prior pending deliveries.</p>';
    if(on)panel.innerHTML+=x.connected?
      '<p>'+x.channels+' channels · '+x.queued+' queued · '+x.sent+' delivered · '+x.failed+' failed · '+x.dropped+' dropped</p><p>Last success · '+stamp(x.lastSuccess)+' · Last failure · '+stamp(x.lastFailure)+'</p><p>API reads · '+x.apiReads+' · Denied · '+x.apiDenied+'</p>':
      '<p>Waiting for worker. Refresh to check connectivity.</p>';
    for(const [action,label] of on?[['suspend','Suspend all'],['test','Send test event'],['retry','Retry failed']]:[['resume','Enable exports']]){
      if(!x.push&&['test','retry'].includes(action))continue;
      const btn=document.createElement('button');btn.className='button';btn.type='button';btn.textContent=label;
      btn.onclick=async()=>{
        if(action!=='suspend'&&!confirm(label+' for the configured integration?'))return;
        panel.inert=true;
        // Only this panel is drawn anew. What is typed and not saved in the policies stays, with the revision that it was read with.
        try{const next=await api({integrationAction:action});data.integrations=next.integrations;drawIntegrations();$('notice').textContent=integrationDone[action];}
        catch(e){panel.inert=false;error(e);}
      };
      panel.append(btn,document.createTextNode(" "));
    }
  }
  if(data.status){
    const details=document.createElement('details');
    const ids=new Map(data.health.map(h=>[h.id,h.name]));
    details.innerHTML='<summary>Host IDs for policy.json</summary><pre></pre>';
    details.querySelector('pre').textContent=Array.from(ids,([id,name])=>name+'   '+id).join('\n');
    panel.append(details);
  }
}
function setupSettings(){
  $('health').hidden=true;
  $('subtitle').textContent='Workspace configuration · '+data.timeZone;
  $('general').innerHTML='<h2>General</h2><p>Patchplan '+esc(data.version)+' · '+esc(data.mode)+' mode</p><p>Time zone · '+esc(data.timeZone)+' · PATCHPLAN_TIMEZONE in Docker Compose</p><p>Date format · DD/MM/YYYY · 24-hour clock</p>';
  const lock=data.serverLock;
  if(lock){
    $('general').insertAdjacentHTML('beforeend','<h2>Server protection</h2><p>Server policy · Read-only deployment configuration</p><p>Sign-in · '+(lock.secondFactor?'Password and authentication code':'Password only')+'</p><p>Container startup checks · '+(lock.container?'Passed':'Outside verified container')+'</p><p>Contact threshold · '+esc(lock.contactThreshold)+' hours</p><p>DNS certificate enrollment · '+(lock.dnsEnrollment?'Enabled':'Disabled')+'</p><p class="muted">Policy SHA-256 · '+esc(lock.policySHA256)+'</p><p>Changes require deployment access and a container recreation. This view is diagnostic and cannot attest a compromised process.</p>');
  }
  const items={general:'General',agents:'Agents',patch:'Patch policies',windows:'Maintenance windows',notifications:'Notifications',integrations:'Integrations',backup:'Backup'};
  drawIntegrations();
  if(data.status){
    policy();
  }
  else {$('notice').textContent='Administrator access is required to change settings.';selected='general';}
  $('tabs').replaceChildren();
  for(const [k,label] of Object.entries(items)){
    if(!data.status&&k!=='general')continue;
    const b=document.createElement('button');b.className='button';b.textContent=label;b.dataset.section=k;
    b.onclick=()=>choose(k);$('tabs').append(b);
  }
  function choose(k){
    selected=k;
    $('general').hidden=k!=='general';$('policy').hidden=k==='general'||k==='integrations';$('integrations').hidden=k!=='integrations';
    for(const node of $('policy').querySelectorAll('section[data-section]'))node.hidden=node.dataset.section!==k;
    for(const b of $('tabs').children){b.classList.toggle('primary',b.dataset.section===k);b.setAttribute('aria-pressed',String(b.dataset.section===k));}
    history.replaceState(null,'','?tab='+k);
  }
  $('policy').choose=choose;
  choose(Object.hasOwn(items,selected)?selected:'general');
}
if(settings)document.querySelector('h1').textContent='Settings';
if(isDemoMode()){
  $('notice').textContent='Switch to live mode for policies and actual agent health.';
  $('tabs').innerHTML=settings?'':operationsTabs(tab);
  $('ops').hidden=$('refresh').hidden=true;
}else{
  $('term').oninput=$('scope').onchange=draw;
  $('refresh').onclick=()=>{if(!settings||!dirty||confirm('Discard unsaved policy changes?'))load().catch(readFailed);};
  load().catch(readFailed);
}
