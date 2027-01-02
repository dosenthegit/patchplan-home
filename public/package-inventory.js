import {refreshed,keepOption} from './workspace.js?v=3.5.1';
import {isDemoMode} from './model.js';
import {timeZone} from '/workspace-timezone.js';

const $=id=>document.getElementById(id);
const query=new URLSearchParams(location.search);
if (['user','portable'].includes(query.get('scope'))) query.delete('scope');
const filters=$('inventory-filters'), status=$('inventory-status'), list=$('inventory-list');
import {saved} from './saved.js';
saved(filters,'inventory',()=>Object.fromEntries(query),values=>{
  const params=new URLSearchParams(values);
  params.delete('page');
  location.assign(location.pathname+'?'+params);
});
const endpoint=isDemoMode()?'/api/demo/package-inventory':'/api/schedule/package-inventory';
const format=new Intl.DateTimeFormat('en-GB',{timeZone,dateStyle:'short',timeStyle:'short'});
const states={offered:'Update offered',different:'Repository version differs',current:'Matches repository',unknown:'No comparison'};
const scopes={linux:'Linux packages',machine:'Windows machine-wide','windows-update':'Windows Update'};
const labels={os:'Operating system',distribution:'Distribution',site:'Site',env:'Environment',group:'Host group',team:'Team',system:'System',host:'Host',scope:'Scope',state:'Version status'};
const selects={};
let sequence=0, lookupSequence=0, timer, shown=null;
function element(type,text) {
  const node=document.createElement(type);
  if(text!=null) node.textContent=text;
  return node;
}
function set(key,value) {
  if(value) query.set(key,value); else query.delete(key);
}
function submit() {
  set('page','');
  navigate();
}
function navigate() {
  const url=location.pathname+(query.size?'?'+query:'');
  if(new URLSearchParams(location.search).get('host')!==query.get('host')) {location.assign(url);return;}
  history.replaceState(null,'',url);
  load();
}
for(const [key,label] of Object.entries(labels)) {
  const select=element('select');
  select.setAttribute('aria-label',label);
  selects[key]=select;
  filters.append(select);
  select.onchange=()=>{
    set(key,select.value);
    if(key==='scope') query.delete('identity');
    submit();
  };
}
const security=element('input');
security.type='checkbox';
security.checked=query.get('security')==='1';
security.onchange=()=>{set('security',security.checked?'1':'');submit();};
const check=element('label');check.className='check-inline';check.append(security,' Security updates only');filters.append(check);
const clear=element('button','Clear filters');clear.className='button';clear.onclick=()=>location.assign(location.pathname);filters.append(clear);
const search=$('inventory-query');search.value=query.get('q')||'';
search.oninput=()=>{
  set('q',search.value);
  query.delete('identity');
  clearTimeout(timer);
  timer=setTimeout(submit,220);
};
function options(hosts) {
  for(const [key,select] of Object.entries(selects)) {
    const values=key==='scope'?Object.entries(scopes):
      key==='state'?Object.entries(states):key==='host'?hosts.map(h=>[h.host,hosts.some(o=>o!==h&&o.name===h.name)?[h.name,h.site,h.env].filter(Boolean).join(' · '):h.name]):
      [...new Set(hosts.map(h=>h[key]).filter(Boolean))].sort().map(v=>[v,v]);
    select.replaceChildren(new Option(labels[key],''));
    for(const [value,label] of values) select.add(new Option(label,value));
    keepOption(select,query.get(key),key==='host'?'Unavailable host':'');
  }
}
function button(label,click) {
  const b=element('button',label);b.type='button';b.className='button';b.onclick=click;return b;
}
/** The time of the report a row comes from, and that it says nothing about now when it is not current. */
function reportTime(cell,pkg) {
  cell.textContent=pkg.received?format.format(pkg.received):'—';
  if(pkg.current===false)cell.append(element('small','Historical, not a current inventory'));
}
function coverageNote(data) {
  return data.incomplete?' Inventory missing, incomplete or stale on '+data.incomplete+' host(s). Results may omit installations.':'';
}
function showHosts(pkg) {
  const dialog=$('patch-dialog'), results=$('package-hosts-results');
  $('package-hosts-title').textContent=pkg.name+' · Hosts';
  const params=new URLSearchParams({identity:pkg.identity,scope:pkg.scope});
  async function loadHosts(page) {
    const request=++lookupSequence;
    results.textContent='Loading hosts…';
    params.set('page',page);
    try {
      const response=await fetch(endpoint+'?'+params);
      const data=await response.json();
      if (request!==lookupSequence) return;
      if (!response.ok) throw Error(data.message||'Could not load hosts.');
      const table=element('table'), head=table.createTHead().insertRow();
      for (const title of ['Host','Installed','Candidate / latest','Last inventory']) head.append(element('th',title));
      const body=table.createTBody();
      for (const pkg of data.rows) {
        const row=body.insertRow(), link=element('a',pkg.hostname);
        link.href='/?host='+encodeURIComponent(pkg.host)+'#hosts';
        row.insertCell().append(link);
        for (const value of [pkg.installed,pkg.latest]) row.insertCell().textContent=value||'—';
        reportTime(row.insertCell(),pkg);
      }
      const wrap=element('div');
      wrap.className='table-wrap';
      wrap.append(table);
      results.replaceChildren(data.rows.length?wrap:element('p','No matching hosts.'));
      if (data.incomplete) results.prepend(element('p',coverageNote(data)));
      results.prepend(element('p','All hosts that reported this package, whatever the filters of the page are.'));
      if (page) results.append(button('Previous',()=>loadHosts(page-1)));
      if (data.more) results.append(button('Next',()=>loadHosts(page+1)));
    } catch (error) {
      if (request===lookupSequence) results.textContent=error.message;
    }
  }
  dialog.showModal();
  loadHosts(0);
}
async function load() {
  const id=++sequence, asked=query.toString();
  try {
    const response=await fetch(endpoint+'?'+query);
    const data=await response.json();
    if(id!==sequence)return;
    if(!response.ok)throw Error(data.message||'Could not load package inventory.');
    options(data.hosts);
    $("sbom-export").hidden=!data.canExport || isDemoMode();
    refreshed();shown=asked;
    const table=element('table'), head=table.createTHead().insertRow();
    for(const title of ['Package','Scope','Host','Installed','Candidate / latest','Version status','Last inventory',''])head.append(element('th',title));
    const body=table.createTBody();
    for(const pkg of data.rows) {
      const row=body.insertRow(), name=row.insertCell();
      name.textContent=pkg.name;
      if(pkg.publisher)name.append(element('small',pkg.publisher));
      row.insertCell().textContent=scopes[pkg.scope];
      const link=element('a',pkg.hostname);
      link.href='/?host='+encodeURIComponent(pkg.host)+'#hosts';row.insertCell().append(link);
      for(const value of [pkg.installed,pkg.latest,(states[pkg.state]||states.unknown)+(pkg.security?' · Security':'')])row.insertCell().textContent=value||'—';
      reportTime(row.insertCell(),pkg);
      const action=row.insertCell();
      if(pkg.identity) action.append(button('Show hosts',()=>showHosts(pkg)));
    }
    const wrap=element('div');wrap.className='table-wrap';wrap.append(table);
    const controls=element('div');controls.className='filter-bar';
    if(data.page)controls.append(button('Previous',()=>{set('page',String(data.page-1));navigate();}));
    if(data.more)controls.append(button('Next',()=>{set('page',String(data.page+1));navigate();}));
    list.replaceChildren(wrap,controls);
    status.textContent=(query.has('identity')?'Matching installations · ':'')+(data.rows.length?'Showing '+(data.page*50+1)+'–'+(data.page*50+data.rows.length):'No matching inventory rows.')+coverageNote(data);
  } catch(error) {
    if(id!==sequence)return;
    const same=shown===asked; // rows of another search would answer another question
    if(!same)list.replaceChildren();
    status.textContent=error.message+(same?' The page still shows what was loaded earlier.':'');
  }
}
document.addEventListener('inventory-received',load);
$('refresh').addEventListener('click',load);
load();

const exportButton=$('sbom-export');
exportButton.onclick=async()=>{
  const params=new URLSearchParams(), selected=[];
  for(const key of ['host','team','system','group','site','env','os','distribution']){
    const value=query.get(key);
    if(!value)continue;
    params.set(key,value);
    selected.push(labels[key]+' · '+(selects[key].selectedOptions[0]?.textContent||value));
  }
  if(!confirm('Download CycloneDX 1.6 JSON with hostnames and complete reported inventories?\n\n'+
    (selected.join('\n')||'All hosts')+'\n\nPackage search, scope, version, security and page filters do not limit this export.'))return;
  exportButton.disabled=true;
  try{
    const response=await fetch('/api/schedule/sbom?'+params,{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
    const data=await response.json();
    if(!response.ok||data.bomFormat!=='CycloneDX')throw Error(data.message||'SBOM export failed.');
    const coverage=data.metadata.properties.map(p=>JSON.parse(p.value));
    const gaps=coverage.filter(x=>x.status!=='current'||(x.applications&&x.applications!=='current'));
    const link=document.createElement('a');
    link.href=URL.createObjectURL(new Blob([JSON.stringify(data)],{type:'application/vnd.cyclonedx+json'}));
    link.download='patchplan-'+new Date().toISOString().slice(0,10)+'.cdx.json';
    link.click();setTimeout(()=>URL.revokeObjectURL(link.href),30000);
    status.textContent='SBOM · '+coverage.length+' hosts · '+data.components.length+' components · '+gaps.length+' hosts with missing, incomplete or outdated inventory.';
  }catch(e){status.textContent=e.message}
  finally{exportButton.disabled=false}
};
