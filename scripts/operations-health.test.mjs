import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {healthRows,healthyHosts,hostCount} from '../public/model.js';
// The functions that Operations and the Dashboard use themselves. The page adds nothing but the table.
const page=readFileSync(new URL('../public/operations.js',import.meta.url),'utf8');
assert.match(page,/rows=healthRows\(data,\{\.\.\.chosen,scope\}\);/);
assert.match(page,/hostCount\(healthRows\(data,\{\.\.\.chosen,scope:b\.dataset\.scope\}\)\)/,'a counter uses the filters of the table');
const draw=(data,scope)=>hostCount(healthRows(data,{scope}));
const matter={kind:'deviation',action:'linux',state:'action',finished:1,name:'n'};
// Run health counters with the same scope selector as Operations.
const row={id:1,channel:'winget',scan:'Limited',contact:'Reporting',coverage:'partial',truncated:false,packages:26,total:26,offers:0,reported:0,job:'installed',matters:[]};
const normal={...row,scan:'Current',coverage:'ok',channel:'windows-update'};
const health=[normal,...[2,3,4,5].map(id=>({...normal,id,channel:'linux'})),row];
function count(scope,change={}){
  return draw({health:[...health.slice(0,-1),{...row,...change}],restart:[]},scope);
}
assert.equal(count('Healthy'),5);
assert.equal(count('Needs attention'),0);
assert.equal(count('Limited inventory'),1);
for(const change of [{packages:25},{packages:0,total:0},{reported:1},{contact:'Offline'},{scan:'Stale'},{scan:'partial'},{truncated:true},{channel:'linux'},{channel:'windows-update'},{matters:[matter]},{matters:undefined},{scan:'Failed'}]){
  assert.equal(count('Needs attention',change),1);
  assert.equal(count('Healthy',change),4);
}
assert.equal(count('Failed',{scan:'Failed'}),1);
// H07 H11: what became of a job is history. It is counted for a week, and neither it nor a later success says anything about the host now.
for(const job of ['failed','action','missed','installed','cancelled','None'])for(const failed of [undefined,2]){
  const change={job,failedAt:failed};
  assert.deepEqual(['Healthy','Needs attention','To verify','Failed'].map(s=>count(s,change)),[5,0,0,Number(Boolean(failed))],job+' '+failed);
}
assert.deepEqual(['Healthy','Needs attention','To verify'].map(s=>count(s,{matters:[matter]})),[4,1,1]);
// D11: an answer of an older server has no "matters". That is unknown, never healthy.
assert.deepEqual(['Healthy','Needs attention','To verify'].map(s=>count(s,{matters:undefined,openIssues:[],jobResolved:true})),[4,1,1]);
assert.deepEqual(['Healthy','Needs attention'].map(s=>count(s,{job:'unknown',matters:[{...matter,kind:'unknown'}]})),[4,1]);
assert.deepEqual(['Healthy','Needs attention'].map(s=>count(s,{job:'running'})),[4,0]);

// B02. F01, F05: two healthy channels, hosts of the same name, every order of the rows.
const base={contact:'Reporting',coverage:'ok',scan:'Current',job:'installed',installation:'installed',matters:[],team:'T1',system:'S1',group:'G1'};
const pc=(id,change={},other={})=>[{...base,id,name:'pc',channel:'winget',...change},{...base,id,name:'pc',channel:'windows-update',...other}];
const ids=(rows,filter,restart=[])=>[...new Set(healthRows({health:rows,restart},filter).map(r=>r.id))].sort();
const sick=[{...pc('b')[0]},{...pc('b')[1],failedAt:1,matters:[{...matter,kind:'unknown',action:'reboot'}]}];
const fleet=[...pc('a'),...sick,...pc('c',{team:'T2',system:'S2',name:'pc-c'},{team:'T2',system:'S2',name:'pc-c'})];
for(const rows of [fleet,fleet.toReversed(),[fleet[3],fleet[0],fleet[5],fleet[2],fleet[4],fleet[1]]]){
  for(const term of ['','winget',' WinGet ','windows-update','Windows Update','pc','T','installed'])
    assert.deepEqual(ids(rows,{scope:'Healthy',term}),['a','c'],'Healthy '+term); // F02: the healthy channel of b does not make b healthy
  assert.deepEqual(ids(rows,{scope:'Healthy',term:'nothing like this'}),[]);
  assert.equal(healthRows({health:rows,restart:[]},{scope:'Healthy',term:'winget'}).length,2,'one row for each host');
  assert.deepEqual(ids(rows,{term:'winget'}),['a','b','c']);
  assert.deepEqual([ids(rows,{scope:'Failed'}),ids(rows,{scope:'Needs attention'}),ids(rows,{term:'restart · outcome unknown'})],[['b'],['b'],['b']]);
  // F03: the filters narrow together, and none of them changes what a host is.
  assert.deepEqual([{team:'T1'},{system:'S2'},{host:'b'},{host:'a',term:'winget'},{team:'T1',system:'S2'},{team:'T2',term:'pc-c'}].map(f=>ids(rows,{scope:'Healthy',...f})),[['a'],['c'],[],['a'],[],['c']]);
  assert.deepEqual([...healthyHosts(rows,new Set(['c']))],['a'],'a pending restart of the host');
  assert.equal(rows.length,6,'the list itself is left alone');
}
// F04: one at a time and together.
const limited={scan:'Limited',coverage:'partial',truncated:false,packages:3,total:3,offers:0,reported:0};
for(const [change,shown] of [[limited,['Healthy','Limited inventory','Incomplete']],[{contact:'Offline'},['Needs attention','Not reporting','Offline']],[{overdue:2},['Overdue']],[{reported:1},[]],
  [{...limited,contact:'Offline',overdue:1},['Needs attention','Not reporting','Overdue','Offline','Limited inventory','Incomplete']],[{scan:'Failed'},['Needs attention','Failed','Incomplete']]])
  for(const scope of ['Healthy','Needs attention','Failed','Not reporting','Overdue','Offline','Restart required','Limited inventory','Incomplete'])
    assert.equal(ids(pc('x',change),{scope}).length,Number(shown.includes(scope)),JSON.stringify(change)+' '+scope);
assert.deepEqual(['Healthy','Restart required'].map(scope=>ids(pc('x'),{scope},['x']).length),[0,1]);
assert.deepEqual(ids(pc('x'),{scope:'A filter of another version'}),[]);
console.log('Operations health checks passed');
