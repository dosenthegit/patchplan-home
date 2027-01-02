import {refreshed,change,keepOption,stale} from './workspace.js?v=3.5.1';
import { timeZone } from '/workspace-timezone.js';
import { canRefreshInBackground, startAutoRefresh, refreshMarkup } from './auto-refresh.js';
import { runStatus, intentLabel, intentTexts, isDemoMode, jobAttempts, jobStates as states, jobStatus, jobWait, noOutput, outputTitle, packageLines } from './model.js?v=3.5.1';
const demo = isDemoMode();
const $ = q => document.querySelector(q);
const e = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const actions = {linux:'Linux · package updates','windows-update':'Windows Update',winget:'WinGet',reboot:'Restart',trivy:'Trivy vulnerability scan'};
const recurrence = {once:'One time',daily:'Daily',weekly:'Weekly'};
const planStates = {
  paused:['Pilot rollout paused','amber'], pilot:['Awaiting pilot verification','amber'], active:['Active','green'], waiting:['Waiting','amber'], running:['Running','blue'],
  issues:['Completed with issues','amber'], finished:['Completed','neutral'], cancelled:['Cancelled','neutral']
};
const runStates = {...planStates, skipped:['Skipped · no eligible hosts','amber'], retrying:['Waiting for package manager','amber']};
const channel = h => h.os === 'Linux' ? ['linux'] : ['windows-update','winget'];
const dialog = $('#schedule-dialog');
let hostsById, registeredChannels, info, submit, focused, currentRun = '', resultPage = 0, messageTimer;
let resultGroup='all', resultSearch='', resultRequest=0, loadedAt=0, outdated=false, picked=new Set();
const resultFilters=[['all','All results'],['issues','Issues'],['waiting','Waiting'],['running','Running'],['successful','Successful'],['cancelled','Cancelled']];
const time = value => value ? new Intl.DateTimeFormat('en-GB',{
  dateStyle:'short',timeStyle:'short',timeZone
}).format(value) : '—';
const hostsLabel = count => count === 1 ? '1 host' : count + ' hosts';
const unique = items => [...new Set(items)].filter(Boolean).sort((a,b)=>a.localeCompare(b,'en'));
const options = (rows, selected) => rows.map(([v,label])=>'<option value="'+e(v)+'"'+(v===selected?' selected':'')+'>'+e(label)+'</option>').join('');
const combo = (name, rows, selected) => '<select name="'+name+'" required>'+options(rows,selected)+'</select>';
const field = (label,control,wide = false) => '<label class="field'+(wide?' full':'')+'"><span>'+label+'</span>'+control+'</label>';
const tag = (label, tone) => '<span class="tag '+tone+'"><i></i>'+e(label)+'</span>';

async function api(path, body) {
  if (demo && body) throw new Error('Sample schedules are read-only.');
  if (body) return change('/api/schedule'+path,body);
  const response = await fetch((demo?'/api/demo/schedules':'/api/schedule')+path);
  const result = await response.json();
  if (!response.ok) throw new Error(result.message || 'The request failed.');
  return result;
}
function notify(text, keep = false) {
  $('#message').textContent = text;
  outdated = keep;
  clearTimeout(messageTimer);
  if (text && !keep) messageTimer = setTimeout(()=>{$('#message').textContent='';},9000);
}
/** Reading again failed. That stays on the page until it works, and what was done before it is said first. */
const readFailed = (error, done = '') => notify([done,stale('the schedules',loadedAt),error.message].filter(Boolean).join(' '),true);
async function finish(message) {
  dialog.close();
  try { await refresh(); notify(message); } catch(error) { readFailed(error,message); }
}
function panel(title, note, content, space = true) {
  return '<section class="panel'+(space?' space-top':'')+'"><div class="panel-head"><div><h2>'+title+'</h2><p>'+note+'</p></div></div>'+content+'</section>';
}
function table(headers, rows) {
  return '<div class="table-wrap"><table><thead><tr>'+headers.map(h=>'<th scope="col">'+h+'</th>').join('')+
    '</tr></thead><tbody>'+rows+'</tbody></table></div>';
}
const empty = text => '<div class="empty">'+e(text)+'</div>';
function button(label, type, value, kind = 'subtle') {
  return '<button type="button" class="button '+kind+'" data-'+type+'="'+e(value)+'">'+e(label)+'</button>';
}

const scheduleFilters = document.createElement('div');
scheduleFilters.className='filter-bar schedule-filters';
scheduleFilters.innerHTML='<input name="q" type="search" aria-label="Search schedules" placeholder="Search schedules…">'+
  [['status','All statuses',Object.entries(planStates).map(([key,[label]])=>[key,label])],
   ['host','All hosts',[]],['team','All teams',[]],['system','All systems',[]],['repeat','All recurrences',Object.entries(recurrence)],['action','All actions',Object.entries(actions)]]
    .map(([name,label,rows])=>'<select name="'+name+'" aria-label="'+label+'">'+options([['',label],...rows],'')+'</select>').join('')+
  '<button class="button" type="button">Clear filters</button><span role="status"></span>';
$('#schedule-content').before(scheduleFilters);

function selectedPlans() {
  const values=Object.fromEntries([...scheduleFilters.querySelectorAll('input,select')].map(control=>[control.name,control.value.trim()]));
  history.replaceState({...history.state,schedule:values},'');
  const search=values.q.toLowerCase();
  const plans=info.plans.filter(plan=>
    (!(values.host||values.team||values.system)||(plan.targetIds||[]).some(id=>{
      const h=hostsById.get(id);
      return h&&(!values.host||id===values.host)&&(!values.team||h.team===values.team)&&(!values.system||h.system===values.system);
    })) &&
    (!values.status || plan.status===values.status) &&
    (!values.repeat || plan.repeat===values.repeat) &&
    (!values.action || plan.action===values.action) &&
    (!search || [plan.name,...plan.packages,...(plan.targetNames??[])].some(value=>String(value??'').toLowerCase().includes(search))));
  const ids=new Set(plans.map(plan=>plan.id));
  const filtered=Object.values(values).some(Boolean);
  return {plans,runs:Object.entries(values).some(([k,v])=>k!=="host"&&v)?info.runs.filter(run=>ids.has(run.plan_id)):info.runs,filtered};
}

const hostScope=scheduleFilters.querySelector('[name=host]');
let scopedHost=history.state?.schedule?.host??new URLSearchParams(location.search).get('host')??'';
function applyScheduleFilters() {
  if(hostScope.value!==scopedHost){
    scopedHost=hostScope.value;
    currentRun=''; resultRequest++;
    const url=new URL(location.href);
    if(scopedHost)url.searchParams.set('host',scopedHost);else url.searchParams.delete('host');
    history.replaceState({...history.state,schedule:null},'',url);
    $('#schedule-content').textContent='Loading…';
    showRun('');
    refresh().catch(error=>readFailed(error));return;
  }
  if (!info) return;
  const detail=$('#run-results');
  render();
  if (currentRun && detail) $('#run-results').replaceWith(detail);
}
scheduleFilters.addEventListener('input',applyScheduleFilters);
scheduleFilters.querySelector('button').onclick=()=>{
  for (const control of scheduleFilters.querySelectorAll('input,select')) control.value='';
  applyScheduleFilters();
};

/** The address names the run whose results are open, so a reload, Back and a link show the same one, however old it is. */
function showRun(run) {
  const url=new URL(location.href);
  if (run) url.searchParams.set('run',run); else url.searchParams.delete('run');
  if (url.href!==location.href) history.replaceState(history.state,'',url);
}
let scheduleRefresh = 0;
async function refresh(background = false) {
  const sequence = ++scheduleRefresh;
  const data = await api(scopedHost?'?host='+encodeURIComponent(scopedHost):'');
  if (sequence!==scheduleRefresh || background && !canRefreshInBackground()) return;
  if(background && info && JSON.stringify({...info,serverTime:0})===JSON.stringify({...data,serverTime:0})) {
    loadedAt=Date.now();refreshed(loadedAt);if(outdated)notify('');
    if(currentRun) await results(currentRun,resultPage,true);
    return;
  }
  info = data;
  $('#create').hidden=!info.canSchedule;
  $('#clear-completed').hidden=!info.canSchedule;
  hostsById = new Map(info.inventory.map(host=>[host.id,host]));
  for(const key of ['team','system']){
    const el=scheduleFilters.querySelector('[name='+key+']'),prev=el.value;
    el.length=1;
    for(const v of unique(info.inventory.map(h=>h[key])))el.add(new Option(v,v));
    keepOption(el,prev);
  }
  hostScope.length=1;
  for(const h of info.inventory)hostScope.add(new Option(info.inventory.some(o=>o!==h&&o.name===h.name)?[h.name,h.site,h.env].filter(Boolean).join(' · '):h.name,h.id));
  keepOption(hostScope,scopedHost,'Unavailable host');
  registeredChannels = new Map();
  for (const runner of info.runners) {
    if (!registeredChannels.has(runner.host)) registeredChannels.set(runner.host,new Map());
    registeredChannels.get(runner.host).set(runner.channel,runner);
  }
  if(!scheduleFilters.dataset.restored){
    for(const c of scheduleFilters.querySelectorAll('[name]'))if(c!==hostScope){const v=history.state?.schedule?.[c.name]||'';if(c.tagName==='SELECT')keepOption(c,v);else c.value=v;}
    scheduleFilters.dataset.restored='yes';
  }
  const previousResults = background && currentRun && $('#run-results');
  loadedAt=Date.now();refreshed(loadedAt);if(outdated)notify('');
  render();
  if (previousResults) $('#run-results').replaceWith(previousResults);
  if (currentRun) await results(currentRun,resultPage,background);
}
function render() {
  const out = $('#schedule-content');
  const selection=selectedPlans();
  scheduleFilters.querySelector('[role="status"]').textContent=selection.plans.length+' of '+info.plans.length+' schedules';
  const plans = selection.plans.map(p=>{
    const status = tag(...planStates[p.status]);
    const cancellable = !p.cancelled && (p.next_due || p.waiting);
    const controls = !info.canSchedule?'':button('Edit','edit',p.id)+(cancellable?button('Cancel','cancel',p.id):'')+button('Delete','delete',p.id);
    return '<tr><td><b>'+e(p.name)+'</b><small>'+e(actions[p.action])+'</small></td><td>'+(p.action==='trivy'?'OS packages':p.action==='reboot'?'Restart':e(p.packages.join(', ') || 'All updates')+(p.packages.length?'<small>'+e(intentLabel(p.intent))+'</small>':''))+
      '</td><td>'+button(hostsLabel(p.targetCount),'targets',p.id)+'</td><td>'+e(recurrence[p.repeat])+'</td><td>'+time(p.next_due)+'</td><td>'+p.window_minutes+' min · '+p.parallel+' concurrent · '+(p.host_delay_minutes||0)+' min between hosts</td><td>'+status+
      '</td><td><div class="actions">'+controls+'</div></td></tr>';
  }).join('');
  const runs = selection.runs.map(r=>{
    const state = runStatus(r);
    return '<tr><td><b>'+e(r.name)+'</b><small>'+e(actions[r.action])+(r.pilotCount?' · Pilot verification required':'')+(r.hostDelayMinutes?' · '+r.hostDelayMinutes+' min between host starts':'')+'</small></td><td>'+time(r.due)+'</td><td>'+time(r.deadline)+
    '</td><td>'+r.done+' / '+r.total+'</td><td>'+r.waiting+'</td><td>'+r.running+'</td><td>'+r.issues+
    '</td><td>'+tag(...runStates[state])+'</td><td>'+button('View host results','run',r.id)+'</td></tr>';
  }).join('');
  out.innerHTML = panel('Schedules','Start times use '+timeZone+'. Fixed lists are saved at creation. Dynamic groups resolve at each run.',
    plans?table(['Job','Package / KB','Hosts','Recurrence','Next start','Start window / limit','Status',''],plans):empty(selection.filtered?'No schedules match the filters.':'Create a schedule for patching or restarting hosts.'),false)+
    panel('Run history',scopedHost?'Runs involving this host. Counts cover each full run. View host results to see the selected host.':'The latest 80 runs with results and installed packages for each host. Every job is in Operations, Job history.',
    runs?table(['Job','Start time','Latest start','Successful','Waiting','Running','Issues','Status',''],runs):empty(selection.filtered?'No runs for the selected schedules.':'No runs yet.'))+
    '<div id="run-results"></div>';
}

async function results(run, requestedPage, background = false) {
  if (currentRun!==run) { resultGroup='all'; resultSearch=''; }
  currentRun=run;
  showRun(run);
  const sequence=++resultRequest;
  const params=new URLSearchParams({id:run,page:requestedPage,state:resultGroup,q:resultSearch});
  if(scopedHost)params.set("host",scopedHost);
  const {rows,total,name,page,deadline} = await api('/result?'+params).catch(error=>{
    if (sequence===resultRequest && !$('#run-results').childElementCount) $('#run-results').innerHTML=panel('Host results','',empty(error.message+' Use Refresh to try again.'));
    throw error;
  });
  if (sequence!==resultRequest || background && !canRefreshInBackground()) return;
  resultPage=page;
  const filters='<form id="result-filter" class="filter-bar schedule-filters"><input type="search" name="query" maxlength="200" aria-label="Search host results" placeholder="Search hostname" value="'+e(resultSearch)+'">'+
    '<select name="state" aria-label="Result status">'+options(resultFilters,resultGroup)+'</select><button class="button" type="submit">Apply filters</button></form>';
  const lines = rows.map(r=>{
    const [label,tone] = jobStatus(r.state,r);
    const wait = jobWait(r,time), attempts = jobAttempts(r,deadline,time);
    const waiting = (wait?'<p class="inventory-notes">'+e(wait.text)+'</p>':'')+
      (attempts?'<p class="inventory-notes">'+e(attempts.summary)+'</p><details><summary>View attempts</summary><ul class="job-attempts">'+attempts.lines.map(line=>'<li>'+e(line)+'</li>').join('')+'</ul></details>':'');
    const evidence = (r.lateReport?'<p class="inventory-notes">'+e('Late agent result kept as evidence only: '+r.lateReport.state+' · '+time(r.lateReport.received)+'. It does not release the host or change this result.')+'</p>':'')+
      (r.review?'<p class="inventory-notes">'+e(r.review.unreadable?'The saved review of this result cannot be read. The result stays open.':'Reviewed by '+r.review.by+' · '+time(r.review.at)+(r.review.comment?' · '+r.review.comment:''))+'</p>':'');
    const verification = ['unknown','running'].includes(r.state) ? '<p class="inventory-notes">'+e(r.verification==='fresh'?
      'Fresh complete inventory received · '+time(r.inventory_received)+' · '+r.inventory_total+' updates reported. Review this evidence before releasing the host.':
      r.verification==='failed'?'The latest inventory scan failed · '+time(r.inventory_scan_error_at)+' · '+(r.inventory_scan_error || 'No scan details reported')+'. Queue another inventory scan.':
      r.verification==='scanning'?'Scan requested · awaiting report · '+time(r.inventory_scan_started_at)+' · waiting for its report. Queue another scan if this request times out.':
      r.verification==='incomplete'?'The latest status scan is incomplete. Do not release or retry from partial evidence.':
      r.verification==='requested'?'Inventory scan queued · waiting for the agent to report inventory.':
      'No fresh status scan is available after this interruption.')+'</p>' : '';
    const detail = (r.report ? '<details><summary>View job result</summary><pre>'+e((r.report.code?r.report.code+'\n':'')+r.report.message)+
      (r.report.operatorNote?' '+e(r.report.operatorNote):'')+'</pre>'+
      (r.report.outcomes?'<b>Selected packages</b><ul class="job-attempts">'+packageLines(r.report).map(line=>'<li>'+e(line)+'</li>').join('')+'</ul>':'')+
      (r.report.installed?'<b>Package changes</b><pre>'+e(r.report.installed)+'</pre>':'')+
      (['linux','windows-update','winget'].includes(r.channel) && r.action!=='reboot' && r.action!=='trivy'?
        '<b>'+e(outputTitle(r.report))+'</b>'+(r.report.packageOutput?'<pre>'+e(r.report.packageOutput)+'</pre>':
          '<p>'+e(noOutput(r.report))+'</p>'):'')+'</details>' : wait || attempts ? '' : '—')+waiting+evidence+verification;
    return '<tr><td><a href="/?host='+encodeURIComponent(r.host)+'#hosts">'+e(r.hostname)+'</a></td><td>'+tag(wait?.label ?? label,tone)+(r.report?.reboot?' '+tag('Restart required','amber'):'')+
      '</td><td>'+(r.started||!r.finished?time(r.started):'Not started')+'</td><td>'+time(r.finished)+'</td><td class="schedule-results">'+detail+
      (r.blocking_id?'<div class="schedule-action"><small>Blocked by '+e(r.blocking_name)+' · '+e(states[r.blocking_state][0])+'</small>'+
      button('View blocking run','run',r.blocking_id)+'</div>':'')+
      (info.canSchedule && ['unknown','running'].includes(r.state) && r.canRescan && r.verification!=='fresh'?'<div class="schedule-action">'+
      '<button class="text-btn" type="button" data-rescan-host="'+e(r.host)+'" data-rescan-channel="'+e(r.channel)+'">'+
      (['requested','scanning'].includes(r.verification)?'Queue inventory scan again':'Queue inventory scan')+'</button></div>':'')+
      (info.canSchedule && ((r.state==='running' || r.state==='unknown') && r.verification==='fresh')?'<div class="schedule-action">'+
      '<button class="text-btn" type="button" data-run-id="'+e(r.run_id)+'" data-release="'+e(r.host)+'" data-expected-state="'+r.state+'">Release after verification</button></div>':'')+'</td></tr>';
  }).join('');
  refreshMarkup($('#run-results'),panel('Host results',e(name || 'Unknown run')+(name&&info&&!selectedPlans().runs.some(r=>r.id===run)?' · Not among the runs listed above'+(info.runs.some(r=>r.id===run)?' with the current filters.':'.'):''),
    '<div class="filter-bar">'+button('Close results','close-run','yes','')+'</div>'+(name?filters:'')+(lines
    ? table(['Host','Status','Started','Finished','Result and log'],lines)+
      '<div class="table-foot"><span>'+ (page*50+1)+'–'+Math.min(total,(page+1)*50)+' of '+total+'</span><div class="actions">'+
      (page>0?button('Previous','page',page-1):'')+((page+1)*50<total?button('Next','page',page+1):'')+'</div></div>'
    : empty(!name?'This run was not found. It may have been removed from the history. Patchplan makes no statement about its result.':resultGroup!=='all'||resultSearch?'No host results match the filters.':'This host has no result in this run.'))));
}

function open(title, intro, html, label, handler) {
  submit=handler;
  focused=document.activeElement;
  dialog.innerHTML = '<form><header class="dialog-head"><div><h2 id="schedule-dialog-title">'+e(title)+'</h2><p>'+e(intro)+'</p></div></header>'+
    '<div class="dialog-body">'+html+'<p class="form-error" id="form-error" role="alert"></p></div>'+
    '<footer><button type="button" class="button" data-close>Close</button>'+(label?'<button type="submit" class="button primary">'+e(label)+'</button>':'')+'</footer></form>';
  if (!dialog.open) dialog.showModal();
}
const matches = (h, action) => !h.removing && (action==='reboot'||channel(h).includes(action==='trivy'?'linux':action));
const val = (form, key) => String(form.get(key)??'').trim();
// What each choice means for a schedule, before it is saved.
const scheduleTexts = {
  latest:intentTexts.latest[1]+' Every selected package has to be installed and either offered or confirmed as current, otherwise the host starts nothing. Needs an agent of 3.4.1.',
  exact:'Each run is for the versions that the host offers when the run first reaches it. They do not change during the run. If one of them is not offered any more, the host installs nothing. '+
    'Alpine Linux cannot do that. An agent older than 3.4.1 installs what is offered at that moment.',
  all:'All updates: whatever the host offers when it starts, within its local rights and exceptions. New packages can come along when an update needs them.'
};
function planForm(plan, rebootHost = null, presetAction = 'reboot') {
  if (!info?.inventory.length) return notify('Add hosts to your inventory first.');
  const available = info.inventory;
  const optionalStart = Boolean(plan && plan.next_due === null);
  const title = plan ? 'Edit schedule' : 'New schedule';
  const description = plan ? 'Changes apply to future runs. Existing host jobs and results are preserved.' :
    'Choose the action, target hosts and start time.';
  open(title,description,
    '<div class="form-grid">'+
    field('Job name','<input name="name" maxlength="160" value="'+e(plan?.name ?? (rebootHost ? actions[presetAction]+' · '+rebootHost.name : ''))+'" required>')+
    field('Action',combo('action',Object.entries(actions),plan?.action ?? (rebootHost ? presetAction : undefined)))+
    (optionalStart?'<label class="field full"><span><input type="checkbox" name="reschedule"> Set a new start time</span></label>':'')+
    field('Start time ('+timeZone+')','<input type="datetime-local" name="wall" value="'+e(plan?.nextWall)+'" '+(optionalStart?'disabled':'required')+'>')+
    field('Recurrence',combo('repeat',Object.entries(recurrence),plan?.repeat))+
    field('Start window (minutes)','<input type="number" name="window" min="5" max="720" value="'+(plan?.window_minutes??60)+'" required>')+
    field('Maximum concurrent hosts','<input type="number" name="parallel" min="1" max="100" value="'+(plan?.parallel??1)+'" required>')+
    field('Delay between host starts (minutes)','<input type="number" name="hostDelay" min="0" max="1440" value="'+(plan?.host_delay_minutes??0)+'" required>')+
    '<div id="schedule-distribution">'+field('Distribution',combo('distribution',[
      ['','All distributions'],...unique(available.map(h=>h.distribution).filter(Boolean)).map(value=>[value,value])
    ]))+'<p class="muted" id="distribution-note" role="status"></p>'+'</div>'+
    field('Targets',combo('scope',[['selected','Selected hosts'],['group','Host group']]),true)+'</div>'+
    '<div id="group-picker" class="schedule-selects" hidden>'+
    field('Group membership',combo('membership',[['fixed','Fixed host list'],['dynamic','Current members at run time']],plan?.membership?'dynamic':'fixed'))+
    field('Host group',combo('group',[['','Select group'],...unique(available.map(h=>h.group)).map(v=>[v,v])]))+
    field('Site',combo('site',[['','All sites'],...unique(available.map(h=>h.site)).map(v=>[v,v])]))+
    field('Environment',combo('env',[['','All environments'],...unique(available.map(h=>h.env)).map(v=>[v,v])]))+
    '</div><div id="host-picker"><div class="picker-search schedule-host-search"><input type="search" id="schedule-search" placeholder="Search by host, group, site or environment" aria-label="Search hosts">'+
    button('Select visible','pick','yes','')+button('Clear visible','pick','no','')+'</div><div id="target-hosts" class="picker-items"></div></div>'+
    '<label class="field" id="pilot-picker">Pilot hosts (optional)<select multiple name="pilots" aria-label="Pilot hosts"></select></label><p class="muted" id="target-count"></p><div id="package-fields" class="form-grid schedule-filters">'+
    field('Install',combo('intent',[['latest','Selected packages · '+intentTexts.latest[0].toLowerCase()],['exact','Selected packages · '+intentTexts.exact[0].toLowerCase()],['all',intentTexts.all[0]]],
      plan&&intentTexts[plan.intent]?plan.intent:'latest'),true)+
    field('Package IDs or KB numbers','<textarea rows="2" name="packages" maxlength="4000">'+e(plan?.packages.join('\n'))+'</textarea>',true)+
    '<p class="muted full" id="package-versions"></p></div>'+
    '<label id="reboot-confirm" class="field schedule-warning" hidden><span><input type="checkbox" name="confirmReboot"> Allow the selected hosts to restart</span></label>',
    'Save schedule',async form=>{
      const saved=await api(plan?'/edit':'/plans',{id:plan?.id,revision:plan?.revision,reschedule:form.has('reschedule'),name:val(form,'name'),action:val(form,'action'),wall:val(form,'wall'),repeat:val(form,'repeat'),window:Number(val(form,'window')),
        pilots:form.getAll('pilots'),dynamic:val(form,'scope')==='group' && val(form,'membership')==='dynamic',parallel:Number(val(form,'parallel')),hostDelay:Number(val(form,'hostDelay')),scope:val(form,'scope'),distribution:val(form,'distribution'),group:val(form,'group'),site:val(form,'site'),env:val(form,'env'),
        packages:['reboot','trivy'].includes(val(form,'action'))?'':val(form,'packages'),...(['reboot','trivy'].includes(val(form,'action'))?{}:val(form,'intent')==='all'?{packages:'',all:true,intent:'all'}:{intent:val(form,'intent')}),confirmReboot:form.has('confirmReboot'),targets:form.getAll('target')});
      // N-10: a start time inside a daylight-saving gap moves forward; say so explicitly.
      await finish(saved?.warning ? 'Schedule saved. '+saved.warning : 'Schedule saved.');
    });
  $('#group-picker').querySelectorAll('select').forEach(select=>{select.required=false;});
  dialog.querySelector('[name=pilots]').dataset.initial=JSON.stringify(plan?.pilots ?? []);
  if (plan?.membership) {
    const fields=dialog.querySelector('form').elements;
    fields.scope.value='group';
    for (const key of ['group','site','env','distribution']) keepOption(fields[key],plan.membership[key]);
  }
  buildPicker(rebootHost ? [rebootHost.id] : plan?.targets.map(target=>target.id) ?? []);
}
function updateStartFields(form) {
  const hasStart = !form.elements.reschedule || form.elements.reschedule.checked;
  form.elements.wall.disabled = !hasStart;
  form.elements.wall.required = hasStart;
  $('#reboot-confirm').hidden = form.elements.action.value !== 'reboot' || !hasStart;
}
function buildPicker(initialTargets = null) {
  const form=dialog.querySelector('form');
  if (!form?.elements.action) return;
  const action=form.elements.action.value, groupMode=form.elements.scope.value==='group';
  const search=$('#schedule-search').value.toLowerCase().trim();
  // The choice outlives the search and the other fields. Only its own box, or Select and Clear visible, changes it.
  if (initialTargets) picked=new Set(initialTargets);
  else for (const box of form.querySelectorAll('[name="target"]')) box.checked?picked.add(box.value):picked.delete(box.value);
  const distribution = form.elements.distribution;
  distribution.required = false;
  const previous = distribution.value;
  const choices = unique(info.inventory.filter(host=>matches(host,action)).map(host=>host.distribution).filter(Boolean));
  distribution.innerHTML=options([['','All distributions'],...choices.map(value=>[value,value])],previous);
  keepOption(distribution,previous);
  $('#distribution-note').textContent=previous&&!choices.includes(previous)?'No host for this action reports this distribution now. Choose another one, or all distributions, to get other hosts.':'';
  const eligible=info.inventory.filter(h=>matches(h,action) && (!distribution.value || h.distribution===distribution.value));
  $('#group-picker').hidden=!groupMode;
  $('#host-picker').hidden=groupMode;
  $('#package-fields').hidden=['reboot','trivy'].includes(action);
  updateStartFields(form);
  const intent=form.elements.intent.value;
  form.elements.packages.closest('label').hidden=intent==='all';
  $('#package-versions').textContent=scheduleTexts[intent];
  form.elements.packages.placeholder={linux:'openssl curl',winget:'Microsoft.PowerToys', 'windows-update':'KB5060000'}[action]||'';
  $('#target-hosts').innerHTML=eligible.map(h=>{
    const visible=[h.name,h.group,h.site,h.env,h.os].join(' ').toLowerCase().includes(search);
    return '<label class="picker-row" '+(visible?'':'hidden')+'><input type="checkbox" name="target" value="'+e(h.id)+'" '+(picked.has(h.id)?'checked':'')+
      '><span><b>'+e(h.name)+'</b><small>'+e([h.os,h.site,h.env,h.group].join(' · '))+'</small></span></label>';
  }).join('');
  updateCount();
}
function updateCount() {
  const form=dialog.querySelector('form');
  if (!form?.elements.action) return;
  const action=form.elements.action.value;
  const found=form.elements.scope.value==='group'
    ? info.inventory.filter(h=>matches(h,action)&&(!form.elements.distribution.value||h.distribution===form.elements.distribution.value)&&h.group===form.elements.group.value&&(!form.elements.site.value||h.site===form.elements.site.value)&&(!form.elements.env.value||h.env===form.elements.env.value))
    : [...form.querySelectorAll('[name="target"]:checked')].map(t=>hostsById.get(t.value));
  const pilots=form.elements.pilots, previous=pilots.dataset.ready ? [...pilots.selectedOptions].map(o=>o.value) : JSON.parse(pilots.dataset.initial || '[]');
  pilots.dataset.ready='true';
  const allowPilot=!['trivy','reboot'].includes(action) && found.length>1 && !(form.elements.scope.value==='group' && form.elements.membership.value==='dynamic');
  $('#pilot-picker').hidden=!allowPilot;
  pilots.replaceChildren(...(allowPilot?found:[]).map(h=>new Option(h.name,h.id,false,previous.includes(h.id))));
  let missing=0, neverSeen=0, stale=0;
  for (const host of found) {
    const runner=registeredChannels.get(host.id)?.get(action==='reboot'?channel(host)[0]:action==='trivy'?'linux':action);
    if (!runner) missing++;
    else if (!runner.last_seen) neverSeen++;
    else if (info.serverTime-runner.last_seen>info.contactThresholdHours*3600000) stale++;
  }
  const group=form.elements.scope.value==='group', hints=[hostsLabel(found.length)+(group?' match now':' selected')];
  if (!group) {
    for (const box of form.querySelectorAll('[name="target"]')) box.checked?picked.add(box.value):picked.delete(box.value);
    const hidden=form.querySelectorAll('.picker-row[hidden] [name="target"]:checked').length, left=picked.size-found.length;
    if (hidden) hints.push(hidden+' of them not shown by the search');
    if (left) hints.push(left+' chosen before and left out now: the action or distribution does not fit, or the host was removed');
  } else if (!found.length) hints.push('the schedule cannot be saved until a host does');
  const gone=JSON.parse(pilots.dataset.initial || '[]').filter(id=>!found.some(h=>h.id===id)).length;
  if (gone) hints.push(gone+' saved pilot hosts are not among them');
  if (missing) hints.push(missing+' without a registered agent');
  if (neverSeen) hints.push(neverSeen+' awaiting first contact');
  if (stale) hints.push(stale+' last seen over '+info.contactThresholdHours+' h ago');
  $('#target-count').textContent=hints.join(' · ');
}

function confirmAction(title, desc, label, handler, message) {
  open(title,desc,'',label,async()=>{
    await handler();
    await finish(message);
  });
}

$('#schedule-content').addEventListener('submit',event=>{
  if (event.target.id!=='result-filter') return;
  event.preventDefault();
  const values=new FormData(event.target);
  resultSearch=val(values,'query');
  resultGroup=val(values,'state');
  results(currentRun,0).catch(error=>notify(error.message));
});
$('#refresh').addEventListener('click',()=>refresh().catch(error=>readFailed(error)));
$('#clear-completed').addEventListener('click',()=>{
  open('Clear completed one-time schedules?', 'Completed one-time schedules will be removed from the list. Run history is kept.',
    '', 'Clear schedules', async()=>{
      const {removed}=await api('/clear-completed',{});
      await finish(removed ? 'Schedules cleared: '+removed : 'No completed one-time schedules to clear.');
    });
});
$('#create').addEventListener('click',()=>planForm());
dialog.addEventListener('input',event=>{if(event.target.id==='schedule-search') buildPicker();});
dialog.addEventListener('change',event=>{
  const target=event.target;
  if (['action','scope','distribution','intent'].includes(target.name)) buildPicker();
  if (target.name==='reschedule') updateStartFields(target.form);
  if (['target','group','site','env','membership'].includes(target.name)) updateCount();
});
dialog.addEventListener('close',()=>{if(focused?.isConnected) focused.focus();});
dialog.addEventListener('submit',async event=>{
  event.preventDefault();
  const control=event.submitter;
  if (!control||control.disabled||!submit||event.target.inert) return;
  const form=event.target;
  control.disabled=form.inert=true;
  let sent=true;
  const error=$('#form-error');
  error.textContent='';
  try { await submit(new FormData(event.target)); } catch (failure) {
    // Nobody knows whether it was carried out. The same form could do it twice, so it has to be opened anew.
    sent=!failure.unknown;
    if(error.isConnected)error.textContent=failure.message;else notify(failure.message);
  }
  finally { form.inert=false; control.disabled=!sent; if(form.isConnected&&dialog.open)form.querySelector('[data-close]').focus(); }
});
dialog.addEventListener('cancel',event=>{if(dialog.querySelector('form')?.inert)event.preventDefault();});
document.addEventListener('click',async event=>{
  const control=event.target.closest('button');
  if (!control) return;
  try {
    if ('close' in control.dataset) dialog.close();
    if ('pick' in control.dataset) {
      dialog.querySelectorAll('.picker-row:not([hidden]) input').forEach(t=>{t.checked=control.dataset.pick==='yes';});
      updateCount();
    }
    if ('edit' in control.dataset) {
      const plan = await api('/plan?id='+encodeURIComponent(control.dataset.edit));
      planForm(plan);
    }
    if ('cancel' in control.dataset) {
      const plan = info.plans.find(p=>p.id===control.dataset.cancel);
      confirmAction('Cancel schedule','Future runs and waiting jobs will be cancelled. Jobs already running will continue.',
        'Cancel schedule',()=>api('/cancel',{id:plan.id,revision:plan.revision}),'Schedule cancelled. Jobs that are running continue.');
    }
    if ('delete' in control.dataset) {
      const plan = info.plans.find(p=>p.id===control.dataset.delete);
      confirmAction('Delete '+plan.name+'?','Waiting jobs will be cancelled. Running jobs will continue and run history will be kept.',
        'Delete schedule',()=>api('/delete',{id:plan.id,revision:plan.revision}),'Schedule deleted. Its run history is kept.');
    }
    if ('targets' in control.dataset) {
      const {name,targets} = await api('/targets?id='+encodeURIComponent(control.dataset.targets));
      open('Target hosts · '+name,hostsLabel(targets.length)+' in the saved selection.',
        table(['Hostname','Agent channel'],targets.map(h=>'<tr><td>'+e(h.name)+'</td><td>'+e(actions[h.channel])+'</td></tr>').join('')),'');
    }
    if ('closeRun' in control.dataset) { currentRun=''; resultRequest++; showRun(''); $('#run-results').replaceChildren(); }
    if ('run' in control.dataset) {await results(control.dataset.run,0);$('#run-results').scrollIntoView({block:'start'});}
    if ('page' in control.dataset) await results(currentRun,Number(control.dataset.page));
    if ('rescanHost' in control.dataset) {
      const {requeued}=await api('/inventory/rescan',{host:control.dataset.rescanHost,channel:control.dataset.rescanChannel});
      notify((requeued?.length?'Inventory scan request refreshed.':'Inventory scan queued.')+' The agent will run it on its next contact.');
      await results(currentRun,resultPage);
    }
    if ('release' in control.dataset) {
      const run=control.dataset.runId, host=control.dataset.release, state=control.dataset.expectedState;
      open('Release host',state==='unknown'?'A fresh complete inventory is available. Review it and confirm that the host is idle and has no pending restart.':'Confirm that the agent is idle, no patch process is still running and no maintenance restart is pending.',
        '<p>Inventory comes from the agent and is not independent proof. Check the host locally before releasing. A local mutation hold on the host is released only on the host.</p>'+
        '<label class="check-inline"><input type="checkbox" name="noActiveMutation" required> On the host, no package manager, installer or Patchplan executor is running</label>'+
        '<label class="check-inline"><input type="checkbox" name="packageStateChecked" required> The package database is consistent (for example dpkg --audit, rpm -Va or Windows Update history)</label>'+
        '<label class="field"><span>What did you check?</span><textarea name="note" required minlength="10" maxlength="500"></textarea></label>',
        'Release host',async form=>{
          await api('/release',{id:run,host,state,confirmed:true,attestation:{noActiveMutation:form.has('noActiveMutation'),packageStateChecked:form.has('packageStateChecked'),note:String(form.get('note')||'')}});
          await finish('Host released.');
        });
    }
  } catch(error) { notify(error.message); }
});
if (demo) {
  $('#create').hidden=true;
  $('.page-head p').textContent='Explore sample schedules and run results.';
}
currentRun=new URLSearchParams(location.search).get('run')??'';
refresh().then(async()=>{
  const params=new URLSearchParams(location.search), action=params.has('trivy')?'trivy':'reboot';
  if (params.get('edit') && !demo && info?.canSchedule) {
    planForm(await api('/plan?id='+encodeURIComponent(params.get('edit')))); return;
  }
  const hostId=params.get(action);
  if (!hostId || demo) return;
  if (!info?.canSchedule) return notify('You do not have permission to schedule a restart.');
  const host = hostsById.get(hostId);
  if (!host || !matches(host,action)) return notify('This host is unavailable for scheduling.');
  planForm(undefined,host,action);
}).catch(error=>info?notify(error.message):readFailed(error));

if (!demo) startAutoRefresh(()=>refresh(true),()=>info?.runs?.some(r=>r.running>0||r.waiting>0)?3000:5000);
