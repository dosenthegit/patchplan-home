import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import assert from 'node:assert/strict';
const src=readFileSync(new URL('../public/operations.js',import.meta.url),'utf8');
const draw=runInNewContext('(data,selected)=>{const $=k=>({value:k==="scope"?selected:""});'+src.slice(src.indexOf('function limitedInventory'),src.indexOf('function addRule'))+';return draw(true)}',{
  jobStatus:s=>[s]
});
// Run health counters with the same scope selector as Operations.
const row={id:1,channel:'winget',scan:'Limited',contact:'Reporting',coverage:'partial',truncated:false,packages:26,total:26,offers:0,reported:0,job:'installed'};
const normal={...row,scan:'Current',coverage:'ok',channel:'windows-update'};
const health=[normal,...[2,3,4,5].map(id=>({...normal,id,channel:'linux'})),row];
function count(scope,change={}){
  return draw({health:[...health.slice(0,-1),{...row,...change}],restart:[]},scope);
}
assert.equal(count('Healthy'),5);
assert.equal(count('Needs attention'),0);
assert.equal(count('Limited inventory'),1);
for(const change of [{packages:25},{packages:0,total:0},{reported:1},{contact:'Offline'},{scan:'Stale'},{scan:'partial'},{truncated:true},{channel:'linux'},{channel:'windows-update'},{job:'failed'},{scan:'Failed'}]){
  assert.equal(count('Needs attention',change),1);
  assert.equal(count('Healthy',change),4);
}
assert.equal(count('Failed',{scan:'Failed'}),1);
// A result that a later clean inventory has settled needs nobody. The server never says so of an unknown outcome.
for(const job of ['failed','action','missed']){
  assert.equal(count('Needs attention',{job}),1);
  assert.equal(count('Needs attention',{job,jobResolved:true}),0);
  assert.equal(count('Healthy',{job,jobResolved:true}),5);
  assert.equal(count('Failed',{job,jobResolved:true}),0);
}
assert.equal(count('Needs attention',{job:'action',jobResolved:true,contact:'Offline'}),1);
console.log('Operations health checks passed');
