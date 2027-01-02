import test from 'node:test';
import assert from 'node:assert/strict';
import {startAutoRefresh,refreshMarkup} from '../public/auto-refresh.js';

function setup() {
  let seq=0, listener, editing=false;
  const timers=new Map();
  const doc={hidden:false,querySelector:()=>editing,activeElement:null,
    addEventListener:(type,fn)=>{assert.equal(type,'visibilitychange');listener=fn;},
    removeEventListener:()=>{listener=null;}};
  return {doc,timers,edit:value=>editing=value,visible:value=>{doc.hidden=!value;listener?.();},
    env:{document:doc,setTimeout:(fn,delay)=>{timers.set(++seq,{fn,delay});return seq;},clearTimeout:id=>timers.delete(id)},
    invoke(){assert.equal(timers.size,1);const [id,{fn}]=[...timers][0];timers.delete(id);return fn();},
    delay(){return [...timers.values()][0]?.delay;}};
}

test('polling is single-flight, adaptive, pauses hidden/editing, and resumes immediately',async()=>{
  const f=setup();let calls=0,release,interval=5000;
  const stop=startAutoRefresh(()=>{calls++;return new Promise(resolve=>release=resolve);},()=>interval,f.env);
  assert.equal(f.delay(),5000);
  const pending=f.invoke();assert.equal(calls,1);assert.equal(f.timers.size,0);
  f.visible(false);f.visible(true);assert.equal(f.timers.size,0);
  interval=3000;release();await pending;assert.equal(f.delay(),3000);
  f.edit(true);await f.invoke();assert.equal(calls,1);
  f.visible(false);assert.equal(f.timers.size,0);
  f.edit(false);f.visible(true);assert.equal(f.delay(),0);
  const next=f.invoke();assert.equal(calls,2);release();await next;
  stop();assert.equal(f.timers.size,0);
});

test('a page is told when its refresh is paused, fails and works again',async()=>{
  const f=setup(),states=[];f.doc.dispatchEvent=e=>states.push(e.type+' '+e.detail);
  let fail=false;
  const stop=startAutoRefresh(async()=>{if(fail)throw Error('offline');},()=>5000,f.env);
  f.edit(true);await f.invoke();assert.equal(f.delay(),5000,'it tries again at the usual pace');
  f.edit(false);await f.invoke();fail=true;await f.invoke();fail=false;await f.invoke();stop();
  assert.deepEqual(states,['paused','ok','failed','ok'].map(s=>'patchplan-refresh '+s));
});

test('failures back off to bounded delay and successful request restores normal cadence',async()=>{
  const f=setup();let fail=true;
  const stop=startAutoRefresh(async()=>{if(fail)throw Error('offline');},()=>15000,f.env);
  assert.equal(f.delay(),15000);
  await f.invoke();assert.equal(f.delay(),30000);
  await f.invoke();assert.equal(f.delay(),60000);
  await f.invoke();assert.equal(f.delay(),60000);
  fail=false;await f.invoke();assert.equal(f.delay(),15000);stop();
});

test('unchanged markup is not replaced; externally changed DOM is refreshed',()=>{
  let html='',writes=0;
  const el={childNodes:[],get innerHTML(){return html;},set innerHTML(value){html=value;writes++;el.childNodes=[{parentNode:el}];}};
  refreshMarkup(el,'<p>Ready</p>');refreshMarkup(el,'<p>Ready</p>');
  assert.equal(writes,1);
  el.childNodes[0].parentNode=null;el.childNodes=[{parentNode:el}];html='other';refreshMarkup(el,'<p>Ready</p>');assert.equal(writes,2);
  // The page adds tools to a table and sorts it. That is not a change of the data.
  html='<details>Table options</details><p>Ready</p>';el.childNodes.unshift({parentNode:el});
  refreshMarkup(el,'<p>Ready</p>');assert.equal(writes,2);
  refreshMarkup(el,'<p>Changed</p>');assert.equal(writes,3);
});
