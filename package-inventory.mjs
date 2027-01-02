import {applicationKey} from './windows-central.mjs';
import {distributionReport,inventoryMaxAge,inventoryChangingStates} from './inventory.mjs';

export function packageInventory(db, clock=Date.now) {
  db.function('application_identity',{deterministic:true},(publisher,name,installed)=>
    applicationKey({publisher,name,installed}));
  const hosts=db.prepare(`WITH h AS (
    SELECT value->>'id' host,value->>'name' name,value->>'os' os,value->>'site' site,
      value->>'env' env,value->>'team' team,value->>'system' AS system,value->>'group' AS "group" FROM rollout_workspace,json_each(payload,'$.hosts')
    WHERE rollout_workspace.id=1 AND value->>'os' IN ('Windows','Linux')
      AND NOT EXISTS (SELECT 1 FROM host_removal WHERE host=value->>'id'))
    SELECT h.*,host_distribution(os,(${distributionReport})) distribution FROM h ORDER BY name,host`);
  const coverage=db.prepare(`SELECT h.value->>'host' host,h.value->>'os' os,
      coalesce(i.payload->>'$.installedPackages.state',i.payload->>'$.repoPackages.state') package_state,
      EXISTS(SELECT 1 FROM schedule_result q WHERE q.host=i.host AND q.channel=i.channel
        AND q.finished>i.received AND q.state IN (${inventoryChangingStates})) needs_scan,
      i.scan_error_at, i.received, i.update_state, i.payload->>'$.truncated' truncated,
      EXISTS(SELECT 1 FROM schedule_runner r WHERE r.host=h.value->>'host'
        AND r.channel=CASE h.value->>'os' WHEN 'Linux' THEN 'linux' ELSE 'windows-update' END) registered,
      w.result->>'status' app_state,coalesce(w.result->>'inventoryReceived',w.received) app_time
    FROM json_each(?) h LEFT JOIN runner_inventory i ON i.host=h.value->>'host'
      AND i.channel=CASE h.value->>'os' WHEN 'Linux' THEN 'linux' ELSE 'windows-update' END
    LEFT JOIN trivy_scan w ON w.host=h.value->>'host' AND w.result->>'platform'='windows'`);
  const page=db.prepare(`WITH selected AS (
      SELECT value->>'host' host,value->>'os' os,value->>'name' hostname FROM json_each(:hosts)
    ), linux AS (
      SELECT s.*,i.payload,i.received FROM selected s JOIN runner_inventory i ON i.host=s.host
      WHERE s.os='Linux' AND i.channel='linux'
    ), installed_rows AS MATERIALIZED (
      SELECT l.host,l.hostname,l.os,l.received,j.value->>'name' name,j.value->>'installed' installed,
        j.value->>'latest' latest,coalesce(j.value->>'comparison','unknown') state,0 security,1 priority
      FROM linux l,json_each(coalesce(l.payload->'$.installedPackages.rows',l.payload->'$.repoPackages.rows','[]')) j
      WHERE coalesce(j.value->>'installed','')<>''
    ), offers AS (
      SELECT l.host,l.hostname,l.os,l.received,u.value->>'name' label,u.value->>'id' id,
        u.value->>'current' installed,u.value->>'candidate' latest,coalesce(u.value->>'security',0) security
      FROM linux l,json_each(l.payload,'$.updates') u
    ), linux_rows AS (
      SELECT * FROM installed_rows
      UNION ALL
      SELECT host,hostname,os,received,CASE WHEN substr(label,1,length(id)+2)=id||' (' AND substr(label,-1)=')'
        THEN coalesce((SELECT i.name FROM installed_rows i WHERE i.host=o.host AND i.installed=o.installed
          AND i.name=o.id||':'||substr(o.label,length(o.id)+3,length(o.label)-length(o.id)-3)),id)
        ELSE coalesce(nullif(label,''),id) END,installed,latest,'offered',security,0 FROM offers o
    ), ranked AS (
      SELECT *,row_number() OVER(PARTITION BY host,name,installed ORDER BY priority,security DESC,latest) rank
      FROM linux_rows WHERE name<>''
    ), win AS (
      SELECT s.*,r.result,coalesce(r.result->>'inventoryReceived',r.received) received
      FROM selected s JOIN trivy_scan r ON s.host=r.host WHERE s.os='Windows' AND r.result->>'platform'='windows'
    ), windows_updates AS (
      SELECT s.host,s.hostname,s.os,i.received,j.value->>'name' name,
        upper(trim(k.value)) installed,j.value->>'latest' latest,j.value->>'comparison' state
      FROM selected s JOIN runner_inventory i ON i.host=s.host AND i.channel='windows-update',
        json_each(i.payload,'$.installedPackages.rows') j,
        json_each('[' || replace(json_quote(j.value->>'installed'), ',', '","') || ']') k
      WHERE s.os='Windows' AND trim(coalesce(k.value,''))<>''
    ), packages AS (
      SELECT host,hostname,os,received,name,installed,latest,state,security,'linux' scope,'' publisher,name identity FROM ranked WHERE rank=1
      UNION ALL
      SELECT w.host,w.hostname,w.os,w.received,j.value->>'name',j.value->>'installed','','unknown',0,'machine',
        j.value->>'publisher',application_identity(j.value->>'publisher',j.value->>'name',j.value->>'installed')
      FROM win w,json_each(w.result,'$.applications') j
      UNION ALL
      SELECT host,hostname,os,received,min(name),installed,CASE WHEN count(DISTINCT nullif(latest,''))=1 THEN max(latest) ELSE '' END,
        CASE WHEN count(DISTINCT nullif(latest,''))=1 THEN 'different' ELSE 'unknown' END,0,'windows-update','',installed
      FROM windows_updates GROUP BY host,hostname,os,received,installed
    )
    SELECT *,count(*) OVER () AS match_count FROM packages WHERE (:scope='' OR scope=:scope) AND (:state='' OR state=:state)
      AND (:security=0 OR security=1) AND (:identity='' OR identity=:identity)
      AND (:q='' OR instr(lower(name),:q) OR instr(lower(publisher),:q) OR instr(lower(installed),:q) OR instr(lower(latest),:q)
        OR instr(lower(hostname),:q))
    ORDER BY name COLLATE NOCASE,hostname COLLATE NOCASE,host,scope,publisher,installed,latest LIMIT :limit OFFSET :offset`);
  const cache=new Map();
  // Inventory writes invalidate cached pages, unrelated heartbeats do not.
  db.exec('CREATE TEMP TABLE IF NOT EXISTS package_generation(n INTEGER); INSERT INTO package_generation SELECT 0 WHERE NOT EXISTS(SELECT 1 FROM package_generation);');
  for(const [table,fields] of [['runner_inventory','host,channel,received,payload'],['trivy_scan','host,received,result']]){
    for(const action of ['INSERT','DELETE','UPDATE OF '+fields]){
      db.exec(`CREATE TEMP TRIGGER IF NOT EXISTS invalidate_${table}_${action.split(' ')[0]} AFTER ${action} ON main.${table}
        BEGIN UPDATE package_generation SET n=n+1; END;`);
    }
  }
  const version=db.prepare('SELECT n FROM package_generation');
  let generation;
  function selectedHosts(params,hostIds=null){
    const all=hosts.all();
    const allowed=hostIds && new Set(hostIds);
    const selected=all.filter(h=>(!allowed || allowed.has(h.host)) && ['os','distribution','host','site','env','group','team','system'].every(k=>!params.get(k)||params.get(k)===h[k]));
    return {all,selected};
  }
  function list(params,limit=50,hostIds=null){
    const {all,selected}=selectedHosts(params,hostIds);
    const number=Math.min(100000,Math.max(0,parseInt(params.get('page'),10)||0));
    const scope=params.get('scope')||'';
    const selection=JSON.stringify(selected.map(({host,os,name})=>({host,os,name})));
    const cutoff=clock()-inventoryMaxAge;
    // Read anew for every answer, unlike the rows: whether a report is current also depends on the agent and on the clock.
    const earlier={packages:new Set(),apps:new Set()};
    const incomplete=coverage.all(selection).filter(row=>{
      if (scope==='linux' && row.os!=='Linux' || ['machine','windows-update'].includes(scope) && row.os!=='Windows') return false;
      const packages=scope!=='machine' && (!row.registered || row.needs_scan || row.package_state!=='ok' || row.scan_error_at!=null ||
        row.update_state!=='ok' || row.truncated || !row.received || row.received<cutoff);
      const apps=row.os==='Windows' && scope!=='windows-update' && (!row.registered || row.app_state!=='completed' || !row.app_time || row.app_time<cutoff || row.app_time<row.received);
      if (packages) earlier.packages.add(row.host);
      if (apps) earlier.apps.add(row.host);
      return packages || apps;
    }).length;
    const args={hosts:selection,scope,
      state:params.get('state')||'',security:Number(params.get('security')==='1'),identity:params.get('identity')||'',
      q:(params.get('q')||'').trim().toLowerCase().slice(0,160),limit:limit+1,offset:number*limit};
    const current=version.get().n;
    if(current!==generation){cache.clear();generation=current;}
    const key=JSON.stringify(args);
    let rows=cache.get(key);
    if(!rows){
      rows=page.all(args);
      if(limit<=100 && key.length<500000){
        if(cache.size>=8) cache.delete(cache.keys().next().value);
        cache.set(key,rows);
      }
    }
    return {hosts:all,incomplete,rows:rows.slice(0,limit).map(row=>({...row,current:!earlier[row.scope==='machine'?'apps':'packages'].has(row.host)})),total:rows[0]?.match_count??0,more:rows.length>limit,page:number};
  };
  list.hostIds=params=>selectedHosts(params).selected.map(h=>h.host);
  return list;
}
