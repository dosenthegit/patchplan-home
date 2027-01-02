import {isDemoMode,csvCell} from './model.js';
import {timeZone} from '/workspace-timezone.js';
const demo=isDemoMode();
const el=(tag,text,cls)=>{const n=document.createElement(tag);if(text!=null)n.textContent=text;if(cls)n.className=cls;return n;};
const button=(text,fn)=>{const b=el('button',text,'button');b.type='button';b.onclick=fn;return b;};
const fmt=new Intl.DateTimeFormat('en-GB',{timeZone,dateStyle:'short',timeStyle:'short'});
const get=async url=>{const r=await fetch(url);if(!r.ok)throw Error('Unavailable');return r.json();};
const send=window.fetch.bind(window);
// Without a session nothing on the page can be renewed or done. Say so once, and leave no control that looks usable.
window.fetch=async(...request)=>{
  const response=await send(...request);
  if(response.status===401&&!document.querySelector('#session-ended')){
    const main=document.querySelector('main'),bar=el('p','Your session has ended. What is shown is from before that. ','scheduler-message'),again=el('a','Sign in again');
    bar.id='session-ended';bar.setAttribute('role','alert');again.href=location.href;again.onclick=e=>{e.preventDefault();location.reload();};bar.append(again);
    main.before(bar);main.inert=true;
  }
  return response;
};
/** Sends one change. Without an answer nobody knows whether it was carried out. That is said, and nothing is sent again by itself. */
export async function change(url,body,method='POST'){
  const unknown=()=>Object.assign(Error('No answer from the server, so it is not known whether the request was carried out. Refresh and check the result or the history before you try again.'),{unknown:true});
  let response;
  try{response=await fetch(url,{method,headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});}catch{throw unknown();}
  const result=await response.json().catch(()=>null);
  if(response.ok)return result??{};
  if(response.status>=500&&!result?.message)throw unknown();
  throw Object.assign(Error(result?.message||'The request was refused ('+response.status+').'),{status:response.status});
}
/** What a page says when it could not be renewed and still shows what it had. */
export const stale=(what,at)=>'Could not refresh '+what+'. '+(at?'Last successful refresh '+fmt.format(at)+'; displayed data may be stale.':'Nothing has been loaded yet.');
/** A chosen value that the list no longer holds stays chosen and visible. A filter or a scope never becomes wider by itself. */
export function keepOption(select,value,label){
  if(value&&![...select.options].some(o=>o.value===value))select.add(new Option(label||value+' (not in current list)',value));
  select.value=value??'';
}
const hostUrl=id=>'/?host='+encodeURIComponent(id)+'#hosts';
export function operationsTabs(active){
  return '<div class="actions subnav">'+[['health','Health'],['guide','Rollout status'],['attention','Needs attention'],['restart','Pending restarts'],['overdue','Patch compliance'],['jobs','Job history']].map(([key,label])=>
    '<a class="button '+(key===active?'primary" aria-current="page':'')+'" href="'+(key==='guide'?'/#guide':'/operations?tab='+key)+'">'+label+'</a>').join('')+'</div>';
}
async function search(initial='',critical=false){
  const dialog=el('dialog'),body=el('div',null,'dialog-body'),form=el('form',null,'actions'),input=el('input'),out=el('div');
  input.type='search';input.placeholder='Host, package, KB or CVE';input.value=initial;input.required=!critical;
  const submit=el('button','Search','button primary');
  form.append(input,submit,button('Close',()=>dialog.close()));
  body.append(el('h2',critical?'Critical Linux findings':'Search workspace'),form,out);
  dialog.append(body);document.body.append(dialog);dialog.onclose=()=>dialog.remove();dialog.showModal();input.focus();
  let seq=0;
  async function run(onlyCritical){
    const q=input.value.trim(),n=++seq;
    out.textContent='Searching…';
    const base=demo?'/api/demo/':'/api/schedule/';
    const results=await Promise.allSettled([onlyCritical?null:get(base+'inventory'),onlyCritical?null:get(base+'package-inventory?q='+encodeURIComponent(q)),
      demo?null:get('/api/schedule/findings?'+new URLSearchParams({q,severity:onlyCritical?'CRITICAL':''}))]);
    if(n!==seq)return;
    out.replaceChildren();
    function link(text,url){const a=el('a',text,'search-hit');a.href=url;out.append(a);}
    function section(i,name,rows,url,label){
      if(results[i].status==='rejected'){out.append(el('p',name+' unavailable'));return;}
      if(!rows)return;
      out.append(el('h3',name+' · '+(results[i].value.total??rows.length)));
      if(!rows.length)out.append(el('p',i!==2||results[i].value.reports!==0?'No matches':'No Linux host has reported a usable vulnerability scan, so there is nothing to search. That is not the same as no findings.'));
      for(const row of rows.slice(0,onlyCritical?200:20))link(label(row),url(row));
      if(rows.length>(onlyCritical?200:20)||results[i].value.total>rows.length)out.append(el('small','Showing the first matches. Refine your search.'));
    }
    section(0,'Hosts',results[0].value?.hosts.filter(h=>h.name.toLowerCase().includes(q.toLowerCase())),h=>hostUrl(h.id),h=>h.name);
    section(1,'Packages and KBs',results[1].value?.rows,r=>'/package-inventory?'+new URLSearchParams({host:r.host,q}),r=>[r.hostname,r.name,r.installed].join(' · '));
    if(!onlyCritical)link('All matching packages','/package-inventory?q='+encodeURIComponent(q));
    section(2,'Reported Linux findings',results[2].value?.rows,r=>'/vulnerabilities?'+new URLSearchParams({host:r.host,q:r.cve}),r=>[r.hostname,r.cve,r.package,fmt.format(r.received)].join(' · '));
    if(demo)link('Explore sample scans','/vulnerabilities');
  }
  form.onsubmit=e=>{e.preventDefault();run(critical);};
  if(critical)run(true);
}
document.addEventListener('click',e=>{
  if(e.target.closest('[data-global-search]'))search();
  if(e.target.closest('[data-critical]'))search('',true);
});
const text=c=>c.innerText.trim();
function exportRows(t){
  const csv=[...t.rows].filter(r=>!r.hidden).map(r=>[...r.cells].filter(c=>!c.hidden).map(c=>csvCell(text(c))).join(',')).join('\r\n');
  const a=el('a');a.download='patchplan-visible.csv';a.href=URL.createObjectURL(new Blob(['\ufeff',csv],{type:'text/csv;charset=utf-8'}));a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
}
// A table that is drawn anew keeps the order that the user chose for it.
const sorted=new Map();
const collator=new Intl.Collator('en',{numeric:true,sensitivity:'base'});
function decorate(t){
  if(t.dataset.tools||!t.tHead||!t.tBodies[0]||t.closest('dialog')||t.querySelector('[rowspan],thead input,thead button')||t.classList.contains('os-table'))return;
  const heads=[...t.tHead.rows[0].cells];
  if(heads.length<3)return;
  t.dataset.tools='1';
  const wrap=t.closest('.table-wrap')||t,tools=el('details',null,'view-tools');
  tools.append(el('summary','Table options'),button('Export visible rows (CSV)',()=>exportRows(t)));
  wrap.before(tools);
  const key='pp-columns:'+heads.map(c=>c.textContent).join('|');
  let hidden=[];
  try{hidden=JSON.parse(localStorage.getItem(key)||'[]');if(!Array.isArray(hidden))hidden=[];}catch{}
  const apply=()=>{for(const r of t.rows)if(r.cells.length===heads.length)[...r.cells].forEach((c,i)=>c.hidden=i>0&&hidden.includes(i));};
  const sort=()=>{
    const order=sorted.get(key),body=t.tBodies[0],rows=[...body.rows];
    if(!order||rows.some(r=>r.cells.length!==heads.length))return;
    heads.forEach((h,i)=>i===order.column?h.setAttribute('aria-sort',order.ascending?'ascending':'descending'):h.removeAttribute('aria-sort'));
    const value=r=>r.cells[order.column].textContent.trim().replace(/^(\d\d)\/(\d\d)\/(\d{4})/,'$3-$2-$1');
    const next=rows.toSorted((a,b)=>(order.ascending?1:-1)*collator.compare(value(a),value(b)));
    if(next.some((r,i)=>r!==rows[i]))body.append(...next);
  };
  t.applyColumns=()=>{apply();sort();};
  heads.forEach((h,i)=>{
    const label=h.textContent.trim();
    if(!label||['Actions','Select'].includes(label))return;
    if(i){
      const choice=el('label'),check=el('input');check.type='checkbox';check.checked=!hidden.includes(i);
      check.onchange=()=>{hidden=check.checked?hidden.filter(x=>x!==i):hidden.concat(i);apply();try{localStorage.setItem(key,JSON.stringify(hidden));}catch{}};
      choice.append(check,label);tools.append(choice);
    }
    const b=button(label,()=>{
      sorted.set(key,{column:i,ascending:h.getAttribute('aria-sort')!=='ascending'});sort();
    });
    b.className='column-sort';b.title='Sort visible rows';h.replaceChildren(b);
  });
  apply();sort();
}
function update(){
  filterCounts();showState();
  document.querySelectorAll('table:not([data-tools])').forEach(decorate);
  document.querySelectorAll('.tag:not([title])').forEach(tag=>tag.title=({'Completed · no changes needed':'No further installation was needed. Review the job details for evidence.',Reporting:'Recent agent contact. Check inventory separately.',Installed:'Installation reported. Check verification and restart status.', Completed:'The job did what was ordered. Which updates the host offers now is in its inventory.',Blocked:'Refused before the package manager changed anything.',
    'Result requires review':'The package manager has run, and the result is not quite what was ordered.','Unknown · verification required':'The result is uncertain. Review fresh host evidence.'})[tag.textContent.trim()]||tag.textContent.trim());
}
let pending=false;
new MutationObserver(records=>{
  for(const r of records)if(r.target.tagName==='TBODY')r.target.closest('table')?.applyColumns?.();
  if(!pending){pending=true;requestAnimationFrame(()=>{pending=false;update();});}
}).observe(document.body,{childList:true,subtree:true});
update();

export function refreshed(at=Date.now()){
  const bar=document.querySelector('main .page-head');
  if(!bar)return;
  let label=bar.querySelector('.refresh-time');
  if(!label){
    label=el('small','','refresh-time');
    (bar.querySelector('div')||bar).append(label);
  }
  label.textContent=at?'Last refreshed · '+fmt.format(at)+' · '+timeZone:'Not yet refreshed';
  // A later time than the one shown before is a refresh that succeeded, also one that the user asked for.
  if(at>lastRefresh)refreshState='';
  lastRefresh=at||0;showState();
}
let refreshState='',lastRefresh=0;
document.addEventListener('patchplan-refresh',e=>{
  refreshState={paused:'Auto-refresh is paused while a field, a menu or a dialog is in use. Use Refresh, or leave it, to renew.',
    failed:'Auto-refresh failed. The data shown is from the last refresh and may be out of date. Patchplan tries again.'}[e.detail]||'';
  showState();
});
// A page that is drawn anew loses the line, so it is put back.
function showState(){
  const label=document.querySelector('main .refresh-time');
  let line=document.querySelector('main .refresh-state');
  if(!label)return;
  if(!line){if(!refreshState)return;line=el('small','','refresh-state');label.after(line);}
  line.setAttribute('role',refreshState.startsWith('Auto-refresh failed')?'status':'note');
  if(line.textContent!==refreshState)line.textContent=refreshState;
}
function filterCounts(){
  for(const bar of document.querySelectorAll('main .filter-bar')){
    if(bar.closest('dialog')||bar.hidden)continue;
    const controls=[...bar.querySelectorAll('input[type=search],input[type=checkbox],select:not([data-saved])')];
    if(!controls.length)continue;
    const n=controls.filter(c=>c.type==='checkbox'?c.checked:c.tagName==='SELECT'?c.selectedIndex>0:!!c.value.trim()).length;
    let mark=bar.querySelector('.active-filter-count');
    if(!mark){mark=el('small',null,'active-filter-count');bar.append(mark);}
    const msg=n?n+' active filter'+(n===1?'':'s'):'';
    if(mark.textContent!==msg)mark.textContent=msg;
    mark.hidden=!n;
  }
}
document.addEventListener('input',()=>requestAnimationFrame(filterCounts));
document.addEventListener('change',()=>requestAnimationFrame(filterCounts));
