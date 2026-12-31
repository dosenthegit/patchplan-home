import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {healthRows,healthyHosts,hostCount,recentFailures} from '../public/model.js';
// The functions that Operations and the Dashboard use themselves. The page adds nothing but the table.
const page=readFileSync(new URL('../public/operations.js',import.meta.url),'utf8');
assert.match(page,/rows=healthRows\(data,\{\.\.\.chosen,scope\}\);/);
assert.match(page,/hostCount\(healthRows\(data,\{\.\.\.chosen,scope:b\.dataset\.scope\}\)\)/,'a counter uses the filters of the table');
const draw=(data,scope)=>hostCount(healthRows(data,{scope}));
// The server says what is open. A result that is settled, or that of another job, is none.
const issues=({job,jobResolved,channel='linux'})=>['failed','action','missed'].includes(job)&&!jobResolved?[{state:job,action:channel,finished:1}]:[];
// Run health counters with the same scope selector as Operations.
const row={id:1,channel:'winget',scan:'Limited',contact:'Reporting',coverage:'partial',truncated:false,packages:26,total:26,offers:0,reported:0,job:'installed'};
const normal={...row,scan:'Current',coverage:'ok',channel:'windows-update'};
const health=[normal,...[2,3,4,5].map(id=>({...normal,id,channel:'linux'})),row];
function count(scope,change={}){
  return draw({health:[...health.slice(0,-1),{...row,openIssues:issues(change),...change}],restart:[]},scope);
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
// B01: an open problem counts whatever the last job was.
for(const state of ['failed','action','missed'])for(const job of ['installed','cancelled','running','None']){
  const change={job,openIssues:[{state,action:'reboot',finished:1}]};
  assert.deepEqual(['Healthy','Needs attention','Failed'].map(s=>count(s,change)),[4,1,Number(state==='failed')],state+' '+job);
}
assert.deepEqual(['Healthy','Needs attention'].map(s=>count(s,{job:'unknown'})),[4,1]);
assert.deepEqual(['Healthy','Needs attention'].map(s=>count(s,{job:'running'})),[4,0]);

// B02. F01, F05: two healthy channels, hosts of the same name, every order of the rows.
const base={contact:'Reporting',coverage:'ok',scan:'Current',job:'installed',installation:'installed',openIssues:[],team:'T1',system:'S1',group:'G1'};
const pc=(id,change={},other={})=>[{...base,id,name:'pc',channel:'winget',...change},{...base,id,name:'pc',channel:'windows-update',...other}];
const ids=(rows,filter,restart=[])=>[...new Set(healthRows({health:rows,restart},filter).map(r=>r.id))].sort();
const sick=[{...pc('b')[0]},{...pc('b')[1],openIssues:[{state:'failed',action:'reboot',finished:2}]}];
const fleet=[...pc('a'),...sick,...pc('c',{team:'T2',system:'S2',name:'pc-c'},{team:'T2',system:'S2',name:'pc-c'})];
for(const rows of [fleet,fleet.toReversed(),[fleet[3],fleet[0],fleet[5],fleet[2],fleet[4],fleet[1]]]){
  for(const term of ['','winget',' WinGet ','windows-update','Windows Update','pc','T','installed'])
    assert.deepEqual(ids(rows,{scope:'Healthy',term}),['a','c'],'Healthy '+term); // F02: the healthy channel of b does not make b healthy
  assert.deepEqual(ids(rows,{scope:'Healthy',term:'nothing like this'}),[]);
  assert.equal(healthRows({health:rows,restart:[]},{scope:'Healthy',term:'winget'}).length,2,'one row for each host');
  assert.deepEqual(ids(rows,{term:'winget'}),['a','b','c']);
  assert.deepEqual([ids(rows,{scope:'Failed'}),ids(rows,{scope:'Needs attention'}),ids(rows,{term:'restart · failed'})],[['b'],['b'],['b']]);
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
// The Dashboard: each open failure once, the newest first, whatever has run since.
const two=[{...base,id:'d',name:'d',channel:'linux',openIssues:[{state:'failed',action:'reboot',finished:5},{state:'missed',action:'linux',finished:9},{state:'failed',action:'linux',finished:7}]},{...base,id:'e',name:'e',channel:'linux',scan:'Failed',scanFailedAt:6}];
assert.deepEqual(recentFailures(two).map(r=>[r.row.id,r.label,r.at]),[['d','Installation · Failed',7],['e','Inventory scan · Failed',6],['d','Restart · Failed',5]]);
assert.equal(recentFailures(two,1).length,1);
console.log('Operations health checks passed');
