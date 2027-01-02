import {isDemoMode} from './model.js';
import {timeZone} from '/workspace-timezone.js';
const demo=isDemoMode();
const el=(tag,text,cls)=>{const n=document.createElement(tag);if(text!=null)n.textContent=text;if(cls)n.className=cls;return n;};
const button=(text,fn)=>{const b=el('button',text,'button');b.type='button';b.onclick=fn;return b;};
const fmt=new Intl.DateTimeFormat('en-GB',{timeZone,dateStyle:'short',timeStyle:'short'});
const get=async url=>{const r=await fetch(url);if(!r.ok)throw Error('Unavailable');return r.json();};
const hostUrl=id=>'/?host='+encodeURIComponent(id)+'#hosts';
export function operationsTabs(active){
  return '<div class="actions subnav">'+[['health','Health'],['guide','Rollout status'],['attention','Needs attention'],['restart','Pending restarts'],['overdue','Patch compliance'],['jobs','Job history']].map(([key,label])=>
    '<a class="button '+(key===active?'primary" aria-current="page':'')+'" href="'+(key==='guide'?'/#guide':'/operations?tab='+key)+'">'+label+'</a>').join('')+'</div>';
}
async function search(initial='',critical=false){
  const dialog=el('dialog'),body=el('div',null,'dialog-body'),form=el('form',null,'actions'),input=el('input'),out=el('div');
  input.type='search';input.placeholder='Host, package, KB or CVE';input.value=initial;input.required=true;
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
      for(const row of rows.slice(0,onlyCritical?200:20))link(label(row),url(row));
      if(rows.length>(onlyCritical?200:20)||results[i].value.total>rows.length)out.append(el('small','Showing the first matches. Refine your search.'));
    }
    section(0,'Hosts',results[0].value?.hosts.filter(h=>h.name.toLowerCase().includes(q.toLowerCase())),h=>hostUrl(h.id),h=>h.name);
    section(1,'Packages and KBs',results[1].value?.rows,r=>'/package-inventory?'+new URLSearchParams({host:r.host,q}),r=>[r.hostname,r.name,r.installed].join(' · '));
    if(!onlyCritical)link('All matching packages','/package-inventory?q='+encodeURIComponent(q));
    section(2,'Reported Linux findings',results[2].value?.rows,r=>'/vulnerabilities?'+new URLSearchParams({host:r.host,q:r.cve}),r=>[r.hostname,r.cve,r.package,fmt.format(r.received)].join(' · '));
    if(demo)link('Explore sample scans','/vulnerabilities');
  }
  form.onsubmit=e=>{e.preventDefault();run(false);};
  if(critical)run(true);
}
document.addEventListener('click',e=>{
  if(e.target.closest('[data-global-search]'))search();
  if(e.target.closest('[data-critical]'))search('',true);
});
const text=c=>c.innerText.trim();
function exportRows(t){
  const csv=[...t.rows].filter(r=>!r.hidden).map(r=>[...r.cells].filter(c=>!c.hidden).map(c=>{
    let s=text(c);
    if(/^[=+@-]/.test(s))s="'"+s;
    return '"'+s.replaceAll('"','""')+'"';
  }).join(',')).join('\r\n');
  const a=el('a');a.download='patchplan-visible.csv';a.href=URL.createObjectURL(new Blob(['\ufeff',csv],{type:'text/csv;charset=utf-8'}));a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
}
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
  t.applyColumns=apply;
  heads.forEach((h,i)=>{
    const label=h.textContent.trim();
    if(!label||['Actions','Select'].includes(label))return;
    if(i){
      const choice=el('label'),check=el('input');check.type='checkbox';check.checked=!hidden.includes(i);
      check.onchange=()=>{hidden=check.checked?hidden.filter(x=>x!==i):hidden.concat(i);apply();try{localStorage.setItem(key,JSON.stringify(hidden));}catch{}};
      choice.append(check,label);tools.append(choice);
    }
    const b=button(label,()=>{
      const asc=h.getAttribute('aria-sort')!=='ascending';
      heads.forEach(x=>x.removeAttribute('aria-sort'));h.setAttribute('aria-sort',asc?'ascending':'descending');
      const body=t.tBodies[0],rows=[...body.rows];
      if(rows.some(r=>r.cells.length!==heads.length))return;
      const val=r=>r.cells[i].textContent.trim().replace(/^(\d\d)\/(\d\d)\/(\d{4})/,'$3-$2-$1');
      body.append(...rows.sort((a,b)=>(asc?1:-1)*collator.compare(val(a),val(b))));
    });
    b.className='column-sort';b.title='Sort visible rows';h.replaceChildren(b);
  });
  apply();
}
function update(){
  filterCounts();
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
  label.textContent='Last refreshed · '+fmt.format(at||Date.now())+' · '+timeZone;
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
