import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {scheduler} from '../schedule.mjs';
for(const size of [500,1000]){
 const db=new DatabaseSync(':memory:');
 db.exec(readFileSync(new URL('../drizzle/0000_workspace.sql',import.meta.url),'utf8'));
 const hosts=Array.from({length:size},(_,i)=>({id:String(i),name:'host-'+i,os:'Linux',group:'DB',env:'Test',site:'QA',team:'Ops'}));
 db.prepare('INSERT INTO rollout_workspace VALUES(1,1,?)').run(JSON.stringify({hosts}));
 const s=scheduler(db);
 const payload=JSON.stringify({system:{os:'Ubuntu'},updates:Array.from({length:5},(_,i)=>({id:'pkg'+i,name:'pkg'+i,current:'1',candidate:'2'})),installedPackages:{state:'ok',total:100,rows:Array.from({length:100},(_,i)=>({name:'pkg'+i,installed:'1',comparison:'unknown'}))}});
 const insert=db.prepare("INSERT INTO runner_inventory(host,channel,received,update_state,total,payload) VALUES(?,'linux',?,'ok',5,?)");
 for(const h of hosts) insert.run(h.id,Date.now(),payload);
 for(const path of ['overview','patches','package-inventory','agents']){
  const times=[];
  for(let i=0;i<5;i++){
   const start=performance.now();
   const r=s.api('/api/schedule/'+path,'GET',{},null,new URLSearchParams(path==='patches'?'state=offered':''));
   if(path==='package-inventory'&&r.total!==100*size)throw Error('Incorrect row count');
   times.push(Math.round(performance.now()-start));
  }
  console.log(size,path,'first',times[0],'ms',times.sort((a,b)=>a-b)[2],'ms median',Math.round(process.memoryUsage().rss/1048576),'MiB RSS');
 }
 db.close();
}
