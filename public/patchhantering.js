import {refreshed,change,keepOption} from './workspace.js?v=3.5.1';
import { timeZone } from '/workspace-timezone.js';
import { canRefreshInBackground, refreshMarkup } from './auto-refresh.js';
import { id, intentTexts, isDemoMode } from './model.js';

const e = value => String(value ?? '').replace(/[&<>"']/g,char=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
const demo = isDemoMode();
const channels = {linux:'Linux','windows-update':'Windows Update',winget:'WinGet'};
const fields = [['os','Operating system'],['distribution','Distribution'],['host','Host'],['group','Host group'],['team','Team'],['system','System'],['site','Site'],['env','Environment'],['channel','Agent channel']];
const format = new Intl.DateTimeFormat('en-GB',{dateStyle:'short',timeStyle:'short',timeZone});
const display = value => e(value || '—');
const options = rows => rows.map(([value,label])=>'<option value="'+e(value)+'">'+e(label)+'</option>').join('');
const button = (label, action, attrs = '') => '<button class="button" type="button" data-patch-action="'+action+'" '+attrs+'>'+e(label)+'</button>';
const number = new Intl.NumberFormat('en-GB');
const count = n => number.format(n);
const tag = (label, tone) => '<span class="tag '+tone+'"><i></i>'+e(label)+'</span>';
const sortText = (a,b) => a.localeCompare(b,'en');
const title = (header,info) => '<div class="panel-head"><div><h2>'+e(header)+'</h2><p>'+e(info)+'</p></div></div>';
const table = (labels,rows) => '<div class="table-wrap"><table><thead><tr>'+labels.map(label=>'<th scope="col">'+e(label)+'</th>').join('')+
  '</tr></thead><tbody>'+rows+'</tbody></table></div>';

let context, distributionHosts = [], active, readCount = 0, targetRead = 0, searchTimer, request;
let page = 0;
let shown = '', filterNote = '', ordering = false; // the filters of the rows on the page, and whether the user may order
async function exceptionRequest(body) {
  if (body) return change('/api/schedule/exceptions',body);
  const response=await fetch('/api/schedule/exceptions');
  const data=await response.json();
  if (!response.ok) throw new Error(data.message || 'Could not load patch exceptions.');
  return data;
}
async function loadExceptions() {
  const panel=$('#package-exceptions');
  if (!panel) return;
  try {
    const data=await exceptionRequest();
    panel.innerHTML='<summary>Active package exceptions ('+count(data.rows.length)+')</summary>'+
      (data.rows.length?table(['Package','Channel','Host group','Until','Reason',''],data.rows.map((r,i)=>
        '<tr><td>'+display(r.package)+'</td><td>'+display(channels[r.channel])+'</td><td>'+display(r.host_group)+'</td><td>'+format.format(r.expires)+'</td><td>'+display(r.reason)+'</td><td>'+
        (data.canManage?'<button type="button" class="button" data-remove="'+i+'">End exception</button>':'')+'</td></tr>').join('')):'<p>No active exceptions.</p>');
    panel.onclick=async event=>{
      const control=event.target.closest('[data-remove]');
      if (!control) return;
      const r=data.rows[Number(control.dataset.remove)];
      if (!confirm('End the exception for '+r.package+' in '+r.host_group+'?')) return;
      control.disabled=true;
      try { await exceptionRequest({channel:r.channel,package:r.package,group:r.host_group,remove:true}); $('#patch-list-status').textContent='The exception for '+r.package+' in '+r.host_group+' has ended.'; await loadExceptions(); }
      catch(error) { control.disabled=false; $('#patch-list-status').textContent=error.message; }
    };
  } catch(error) {panel.textContent=error.message;}
}
const filter = {q:'',os:'',distribution:'',host:'',team:'',system:'',group:'',site:'',env:'',channel:'',security:'',state:'offered',sort:'package'};
const initial = new URLSearchParams(location.search);
filter.security=initial.get('security')==='1'?'1':'';
filter.q = initial.get('q') ?? '';
filter.host = initial.get('target') ?? '';
filter.channel = initial.get('channel') ?? '';
if (['offered','repository'].includes(initial.get('state'))) filter.state=initial.get('state');
const restored=history.state?.patches;
if(restored){Object.assign(filter,restored.filter);page=restored.page;}
let linkedPackage = initial.get('patch');
const dialog = document.querySelector('#patch-dialog');
const $ = selector => context.querySelector(selector);
const $d = selector => dialog.querySelector(selector);

async function api(suffix, params, body) {
  if (demo && body) throw new Error('Demo data is read-only.');
  const url = (demo?'/api/demo/patches':'/api/schedule/patches')+suffix+(params ? '?'+new URLSearchParams(params) : '');
  if (body) return change(url,body);
  const response = await fetch(url);
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.message || 'Could not load the reported patches.');
  return payload;
}

function filterOptions(key, hosts) {
  if (key==='host') return [...hosts].sort((a,b)=>sortText(a.name,b.name)).map(h=>[h.id,[h.name,h.site,h.env].filter(Boolean).join(' · ')]);
  if (key==='distribution') return [...new Set(hosts.map(host=>host.distribution).filter(Boolean))].sort(sortText).map(value=>[value,value]);
  if (key==='channel') return Object.entries(channels);
  return [...new Set(hosts.map(host=>host[key]).filter(Boolean))].sort(sortText).map(value=>[value,value]);
}

export function showPatchManagement(container, hosts) {
  context=container;
  distributionHosts=hosts;
  container.innerHTML = '<section class="panel space-top">'+title('Reported patches','Browse package-manager update offers and other reported version differences.')+
    '<div class="filter-bar schedule-filters"><label class="search"><input id="patch-list-query" type="search" placeholder="Search by package or KB…" aria-label="Search patches"></label>'+
    '<div class="filter-controls">'+fields.map(([key,label])=>'<select aria-label="'+label+'" data-patch-filter="'+key+'">'+
      options([['',label],...filterOptions(key,hosts)])+'</select>').join('')+
    '<select aria-label="Patch status" data-patch-filter="state">'+options([['','All patch statuses'],
      ['offered','Reported updates'],['repository','Repository version differences']])+'</select>'+
    '<select aria-label="Sort patches" data-patch-filter="sort">'+options([['package','Sort by package'],['os','Operating system'],['host','First host'],['group','First host group'],['hosts','Most hosts'],['security','Security updates first'],['recent','Most recently reported']])+'</select>'+
    '<label class="check-inline"><input type="checkbox" data-patch-filter="security"> Security updates only</label></div></div>'+
    '<p class="scheduler-message inventory-notes" id="patch-list-status" role="status"></p><div id="patch-list-rows"></div></section>';
  import('./saved.js').then(({saved})=>saved(container.querySelector('.schedule-filters'),'patches',()=>filter,values=>{
    for(const key of Object.keys(filter))if(typeof values[key]==='string')filter[key]=values[key];
    page=0;
    linkedPackage=null;
    showPatchManagement(container,hosts);
  }));
  $('#patch-list-query').value=filter.q;
  container.querySelectorAll('[data-patch-filter]').forEach(control=>{
    if (control.type==='checkbox') control.checked=filter[control.dataset.patchFilter]==='1';
    // What a link or a saved filter asks for stays asked for. A deleted host must not become all hosts.
    else keepOption(control,filter[control.dataset.patchFilter],['host','channel'].includes(control.dataset.patchFilter)?'Unavailable '+control.options[0].text.toLowerCase():'');
  });
  if (!demo) {
    container.insertAdjacentHTML('beforeend','<details class="panel space-top" id="package-exceptions"><summary>Active package exceptions</summary></details>');
    loadExceptions();
  }
  syncDistributionFilter();
  loadPatches();
}

function syncDistributionFilter(chosen=false) {
  const control = $('[data-patch-filter="distribution"]');
  const family = filter.os || (filter.channel==='linux' ? 'Linux' : filter.channel ? 'Windows' : '');
  const choices = filterOptions('distribution',distributionHosts.filter(host=>!family || host.os===family));
  // Only a system or channel that the user chooses just now takes the distribution away, and that is said.
  filterNote='';
  if (chosen && filter.distribution && !choices.some(([value])=>value===filter.distribution)) {
    filterNote='The distribution filter ('+filter.distribution+') was cleared, because it does not belong to the chosen system. ';
    filter.distribution='';
  }
  control.innerHTML=options([['','Distribution'],...choices]);
  keepOption(control,filter.distribution);
}

export function refreshPatchRows() {
  if (!context?.querySelector('#patch-list-rows:not([inert])') ||
      context.querySelector('[data-patch-action="targets"]:disabled')) return;
  return loadPatches(true);
}

async function loadPatches(background = false) {
  const attempt = ++readCount;
  if (!background) ++targetRead;
  const targetSequence = targetRead;
  const rows = $('#patch-list-rows'), message = $('#patch-list-status');
  if (!rows || !message) return;
  if (!background) {
    message.textContent='Loading reported patches…';
    rows.inert = true;
  }
  try {
    const asked = JSON.stringify({...filter,page}), data = await api('',{...filter,page});
    if (attempt!==readCount || !rows.isConnected || background &&
        (targetSequence!==targetRead || !canRefreshInBackground())) return;
    page=data.page;ordering=demo||data.canSchedule===true;shown=asked;
    refreshed();history.replaceState({...history.state,patches:{filter,page}},'');
    active=data.rows;
    const max=Math.max(1,Math.ceil(data.total/40));
    message.textContent=filterNote+(data.total ? count(data.total)+' packages match the filters.' : '');
    refreshMarkup(rows,active.length ? table(['Package / KB','OS / agent channel','Hosts','Patch status','Last scanned',''],
      active.map((patch,i)=>'<tr><td><b>'+display(patch.display_name)+'</b>'+
        (patch.package!==patch.display_name?'<small>'+display(patch.package)+'</small>':'')+'</td><td>'+display(patch.os)+'<small>'+display(channels[patch.channel])+'</small>'+
        '</td><td>'+count(patch.host_count)+'</td><td>'+([(patch.current_hosts??patch.offered_hosts)?tag('Update reported · '+(patch.current_hosts??patch.offered_hosts),'green'):'',
          patch.offered_hosts>(patch.current_hosts??patch.offered_hosts)?tag('Earlier report, needs a new scan · '+(patch.offered_hosts-patch.current_hosts),'amber'):'',
          patch.repository_hosts?tag('Version difference · '+patch.repository_hosts,'amber'):'',patch.security?tag('Security','amber'):'',
          patch.reboot?tag('May require a restart','neutral'):''].filter(Boolean).join(' ')||'—')+
        '</td><td>'+format.format(patch.last_report)+'</td><td>'+button(ordering&&patch.offered_hosts?'Select hosts':'View hosts','targets','value="'+i+'"')+'</td></tr>').join(''))+
      '<div class="table-foot"><span>Page '+(page+1)+' of '+max+'</span><div class="actions">'+
      button('Previous','page','value="'+(page-1)+'" '+(page<1?'disabled':''))+
      button('Next','page','value="'+(page+1)+'" '+(page+1>=max?'disabled':''))+'</div></div>' :
      '<div class="empty">'+(filter.host&&!distributionHosts.some(host=>host.id===filter.host)?'This host is not in the workspace. Choose another host, or all of them, to see patches.':Object.entries(filter).some(([key,value])=>key!=='sort'&&value)?
        (initial.has('advisory')?'No update currently offered for this package.':filter.state==='offered'?'No reported updates match the filters. Select All patch statuses to include version differences.':'No reported patches or version differences match the filters.'):'Host reports contain no offered patches or repository version differences.')+'</div>');
    rows.inert=false;
    if (!background && linkedPackage) {
      const index = active.findIndex(patch=>patch.package===linkedPackage && patch.channel===filter.channel);
      const wanted=linkedPackage;
      linkedPackage=null;
      if (index>=0) await openTargets(active[index],rows.querySelector('[data-patch-action="targets"][value="'+index+'"]'));
      else if (data.total>active.length) message.textContent=count(data.total)+' packages match, and '+wanted+' is not on this page. See the other pages, or make the search more exact.';
      else message.textContent='This package is no longer available for the selected host and channel.';
    }

  } catch(error) {
    if(background)throw error;
    if (attempt!==readCount || !rows.isConnected) return;
    rows.inert=false;
    const same=shown===JSON.stringify({...filter,page}); // rows of other filters would answer another question
    if (!same) rows.innerHTML='<div class="empty">Nothing is known here until Refresh succeeds.</div>';
    message.textContent=error.message+(same?' The page still shows what was loaded earlier.':'');
  }
}

async function openTargets(patch, opener) {
  const attempt=++targetRead;
  const currentFilter={...filter};
  const message=$('#patch-list-status');
  message.textContent='Loading hosts for '+patch.package+'…';
  opener.disabled=true;
  try {
    const {hosts,canSchedule:allowed} = await api('/hosts',{...currentFilter,package:patch.package,channel:patch.channel});
    if (attempt!==targetRead || !opener.isConnected) return;
    message.textContent='';
    request={patch,distribution:currentFilter.distribution,hosts:new Map(hosts.map(host=>[host.host,host])),requestId:demo?null:id(),opener,may:demo||allowed===true};
    const newest = hosts.some(host=>host.latestId), canSchedule = request.may && (newest || hosts.some(host=>host.selectable));
    const lines=hosts.map(host=>'<tr><td><input type="checkbox" name="patch-host" value="'+e(host.host)+'" '+
      'aria-label="'+e('Select '+[host.name,host.site,host.env].filter(Boolean).join(' · '))+'" disabled></td>'+
      '<td><a href="/?host='+encodeURIComponent(host.host)+'#hosts">'+display(host.name)+'</a><small>'+e([host.os,host.site,host.env,host.group].filter(Boolean).join(' · '))+'</small></td>'+
      '<td>'+display(host.installed)+'</td><td>'+display(host.version)+(host.source?'<small>'+display(host.source)+'</small>':'')+'</td>'+
      '<td><span data-patch-reason="'+e(host.host)+'"></span>'+(host.category?'<small>'+display(host.category)+'</small>':'')+(host.candidate?'<small>APT candidate: '+display(host.candidate)+'</small>':'')+'</td></tr>').join('');
    dialog.innerHTML = '<form id="patch-job"><header class="dialog-head"><div><h2 id="patch-dialog-heading">'+display(patch.package)+'</h2><p>'+
      e(channels[patch.channel] || patch.channel)+(canSchedule?(demo?' · host selection preview.':' · select hosts and a start time.'):' · details for each host.'+(request.may?'':' Only an administrator can order updates.'))+'</p></div></header><div class="dialog-body">'+
      (canSchedule?'<div class="actions">'+button('Select all eligible','select-all')+button('Clear selection','clear-selection')+'<span id="patch-selected" class="muted" role="status"></span></div>':'')+
      (lines?table(['Select','Host','Installed','Reported version','Information'],lines):'<div class="empty">No hosts match the filters anymore.</div>')+
      (canSchedule&&!demo?'<div class="form-grid schedule-filters"><label class="field"><span>Start</span><select name="when"><option value="now">Now</option>'+
        '<option value="scheduled">Scheduled time</option></select></label>'+
        '<label class="field" id="patch-wall" hidden><span>Start time ('+timeZone+')</span><input type="datetime-local" name="wall" disabled></label>'+
        '<label class="field"><span>Install</span><select name="intent">'+[['latest',newest],['exact',hosts.some(host=>host.selectable)]].map(([key,possible])=>'<option value="'+key+'" '+(possible?'':'disabled')+'>'+e(intentTexts[key][0])+'</option>').join('')+'</select></label>'+
        '<label class="field"><span>Maximum concurrent hosts</span><input type="number" name="parallel" min="1" max="100" value="10" required></label></div>'+
        '<p class="muted" id="patch-latest">'+e(intentTexts.latest[1])+' A host that offers it from another source, has the package locked or cannot confirm its state installs nothing, and the job ends as Blocked. Packages that a selected one needs are updated with it. A package that only came along with another one may have to be updated with that one: select both.</p>'+
        '<p class="muted" id="patch-exact" hidden>This orders exactly the offers shown here, for an immediate or a scheduled start. A host that no longer has the same offer when the job runs installs nothing, and the job ends as Blocked.</p>'+
        '<p class="muted">For an immediate start the agent picks up the job on its next contact within 60 minutes. Jobs of one host run one at a time, the oldest first. Other hosts do not wait for them.</p>'+
        (hosts.some(host=>host.selectable&&!host.exact)?'<p class="muted" id="patch-older" hidden>An older agent cannot check this itself. The server compares its latest report before the start, but the host then installs what is offered at that moment. Upgrade the agent to 3.4.1 to order an exact offer.</p>':''):'')+
      (!demo && canSchedule?'<details><summary>Defer package for a host group</summary><label>Group <select id="exception-group">'+options([...new Set(hosts.map(h=>h.group).filter(Boolean))].map(g=>[g,g]))+'</select></label> <label>Days <input id="exception-days" type="number" min="1" max="365" value="7"></label> <label>Reason <input id="exception-reason" maxlength="500"></label> '+button('Save exception','defer')+'</details>':'')+
      (demo?'<p class="muted">Demo selection is for preview only. Open the live workspace to queue updates.</p>':'')+
      '<p class="form-error" id="patch-error" role="alert"></p></div><footer>'+button('Close','close')+
      (canSchedule&&!demo?'<button class="button primary" type="submit" id="patch-submit">Queue patching</button>':'')+'</footer></form>';
    chooseIntent();
    dialog.showModal();
  } catch(error) {
    if (attempt===targetRead) message.textContent=error.message;
  } finally { opener.disabled=false; }
}

// Which hosts can take the chosen order, and why the others cannot. A host that can take both stays selected.
function chooseIntent() {
  const field=$d('[name="intent"]');
  if (field?.selectedOptions[0]?.disabled) field.value=[...field.options].find(option=>!option.disabled)?.value;
  const latest=field?.value==='latest'; // the sample data has no such choice
  for (const box of dialog.querySelectorAll('[name="patch-host"]')) {
    const host=request.hosts.get(box.value), possible=latest?host.latestId:host.selectable;
    box.disabled=!possible || !request.may;
    if (!possible) box.checked=false;
    box.closest('tr').querySelector('[data-patch-reason]').textContent=!request.may?host.latestId||host.selectable?'An administrator can order this':host.latestReason||host.reason||'':[possible?'':latest?host.latestReason:host.reason,
      possible&&!latest&&!host.exact?'Older agent: the offer is not checked on the host':'', possible&&host.reboot?'May require a restart':''].filter(Boolean).join(' · ');
  }
  for (const [name,shown] of [['latest',latest],['exact',!latest],['older',!latest]]) { const text=$d('#patch-'+name); if (text) text.hidden=!shown; }
  summarizeSelection();
}
const selected = () => [...dialog.querySelectorAll('[name="patch-host"]:checked:not(:disabled)')];
function summarizeSelection() {
  const counter=$d('#patch-selected');
  if (!counter || request?.sent) return;
  const length=selected().length;
  counter.textContent=count(length)+' selected hosts';
  const submit=$d('#patch-submit');
  if (submit) submit.disabled=length===0 || Boolean(request?.pending);
}

document.addEventListener('input',event=>{
  if (event.target.id!=='patch-list-query') return;
  filter.q=event.target.value; page=0;
  $('#patch-list-rows').inert=true;
  clearTimeout(searchTimer);
  ++readCount;
  searchTimer=setTimeout(loadPatches,180);
});
document.addEventListener('change',event=>{
  const input=event.target;
  const key=input.dataset.patchFilter;
  if (key) { filter[key]=input.type==='checkbox'?(input.checked?'1':''):input.value;page=0;syncDistributionFilter(['os','channel'].includes(key));clearTimeout(searchTimer);loadPatches(); }
  if (dialog.contains(input) && input.name==='patch-host') summarizeSelection();
  if (dialog.contains(input) && input.name==='intent') chooseIntent();
  if (dialog.contains(input) && input.name==='when') {
    const scheduled=input.value==='scheduled';
    $d('#patch-wall').hidden=!scheduled;
    $d('[name="wall"]').disabled=!scheduled;
    $d('[name="wall"]').required=scheduled;
    $d('#patch-submit').textContent=scheduled?'Schedule patching':'Queue patching';
  }
});
document.addEventListener('click',event=>{
  const element=event.target.closest('button[data-patch-action]');
  if (!element || element.disabled) return;
  const action=element.dataset.patchAction;
  if (action==='defer' && request && !request.pending) {
    const days=Number($d('#exception-days').value);
    if (!Number.isInteger(days) || days<1 || days>365) { $d('#patch-error').textContent='Enter 1 to 365 days.'; return; }
    const task=request, name=task.patch.package, group=$d('#exception-group').value;
    task.pending=true; dialog.querySelector('form').inert=true;
    exceptionRequest({channel:request.patch.channel,package:request.patch.package,group:$d('#exception-group').value,reason:$d('#exception-reason').value,expires:Date.now()+days*86400000})
      .then(async()=>{
        dialog.close();
        await Promise.all([loadExceptions(),loadPatches()]);
        $('#patch-list-status')?.prepend(name+' is deferred for '+group+' for '+days+' days. ');
      }).catch(error=>{$d('#patch-error').textContent=error.message;}).finally(()=>{task.pending=false;const form=dialog.querySelector('form');if(form)form.inert=false;});
  }
  if (action==='page') { page=Number(element.value);loadPatches(); }
  if (action==='targets' && active?.[Number(element.value)]) openTargets(active[Number(element.value)],element);
  if (action==='close' && !request?.pending) dialog.close();
  if (['select-all','clear-selection'].includes(action) && !request?.pending) {
    for (const field of dialog.querySelectorAll('[name="patch-host"]:not(:disabled)')) field.checked=action==='select-all';
    summarizeSelection();
  }
});
dialog.addEventListener('cancel',event=>{ if (request?.pending) event.preventDefault(); });
dialog.addEventListener('close',()=>{ request?.opener?.focus();request=null; });
dialog.addEventListener('submit',async event=>{
  event.preventDefault();
  const task=request;
  if (demo || !task || task.pending) return;
  const form=new FormData(event.target);
  const targetHosts=selected().map(field=>task.hosts.get(field.value)).filter(Boolean);
  if (!targetHosts.length && !task.sent) return;
  const intent=form.get('intent');
  // An order whose answer was lost is the same order when it is sent again. The server knows it by its ID and its content.
  const body=task.sent??{
    intent,channel:task.patch.channel,distribution:task.distribution,package:task.patch.package,requestId:task.requestId,
    when:form.get('when'),wall:form.get('wall')||'',parallel:Number(form.get('parallel')),
    selected:targetHosts.map(host=>({host:host.host,version:host.version,candidate:intent==='latest'?host.latestId:host.candidateId}))
  };
  task.pending=true; event.target.inert=true; summarizeSelection();
  const error=$d('#patch-error');
  error.textContent='';
  try {
    const answer=await api('',null,body);
    dialog.close();
    const message = $('#patch-list-status');
    message.textContent=(body.when==='now'?'Patch job queued':'Patch job scheduled')+' for '+count(body.selected.length)+' hosts. Nothing is installed yet. '+(answer.warning?answer.warning+' ':'');
    const link=document.createElement('a');
    link.href='/schedules';link.className='text-btn';link.textContent='View schedules and run history';
    message.appendChild(link);
  } catch(failure) {
    error.textContent=failure.message;
    if (failure.unknown) {
      task.sent=body;
      error.textContent+=' You can also send the same order again: it is carried out once.';
      dialog.querySelector('.dialog-body').inert=true;
      $d('#patch-submit').textContent='Send the same order again';
    }
  } finally {
    task.pending=false; event.target.inert=false;
    if (dialog.open) { summarizeSelection(); if (task.sent) $d('#patch-submit').disabled=false; }
  }
});
