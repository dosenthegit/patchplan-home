import {packageInventory} from './package-inventory.mjs';
import { timeZone } from './timezone.mjs';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import nodemailer from 'nodemailer';
import { InputError, nextDue, wallToInstant } from './schedule.mjs';
import { makeReportPdf } from './report-pdf.mjs';
import { packageLines } from './public/model.js';
import { alertRecipients, mailbox } from './operations.mjs';

const day = 86_400_000;
const detailsLimit = 500;
const scopeFields = ['os','site','env','group','team','system','distribution'];
// The mail library names no mailbox for an address that starts with a dot and leaves it out.
const email = value => typeof value === 'string' && value.length <= 254 &&
  /^(?!\.)[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z0-9]{2,}$/i.test(value);
const requireValue = (ok,message,status) => { if (!ok) throw new InputError(message,status); };

function smtpConfig(env,requireTls) {
  const host=env.PATCHPLAN_SMTP_HOST?.trim();
  if(!host)return {error:'Set PATCHPLAN_SMTP_HOST in the container environment.'};
  requireValue(!/[\s\/]/.test(host),'PATCHPLAN_SMTP_HOST must be a hostname or IP address without a URL scheme.');
  const raw=env.PATCHPLAN_SMTP_FROM||'';
  const explicit=env.PATCHPLAN_SMTP_FROM_NAME||'';
  requireValue(!/[\x00-\x1f\x7f]/.test(raw+explicit),'SMTP sender fields cannot contain control characters.');
  const combined=/^([^<>]*)<([^<>]+)>$/.exec(raw.trim());
  const from=(combined?.[2]??raw).trim();
  const inline=(combined?.[1]||'').trim().replace(/^"(.*)"$/,'$1');
  const name=explicit.trim()||inline||'Patchplan';
  requireValue(email(from),'Set PATCHPLAN_SMTP_FROM to one address, for example Patchplan <alerts@example.com>.');
  requireValue(!/[<>]/.test(name)&&name.length<=128,'Use a sender name of at most 128 characters without angle brackets.');
  const mode=(env.PATCHPLAN_SMTP_MODE||'starttls').trim().toLowerCase();
  requireValue(['starttls','tls','plain'].includes(mode),'PATCHPLAN_SMTP_MODE must be starttls, tls or plain.');
  requireValue(!requireTls||mode!=='plain','Patchplan Home requires PATCHPLAN_SMTP_MODE starttls or tls.');
  const port=Number(env.PATCHPLAN_SMTP_PORT || (mode==='tls'?465:mode==='plain'?25:587));
  requireValue(Number.isInteger(port)&&port>0&&port<=65535,'PATCHPLAN_SMTP_PORT must be between 1 and 65535.');
  const user=env.PATCHPLAN_SMTP_USER||'';
  const file=env.PATCHPLAN_SMTP_PASSWORD_FILE;
  let pass=env.PATCHPLAN_SMTP_PASSWORD||'';
  if(file){
    try{pass=readFileSync(file,'utf8').replace(/\r?\n$/,'');}
    catch{throw new InputError('Cannot read PATCHPLAN_SMTP_PASSWORD_FILE. Check the container mount and file permissions. The file takes priority over PATCHPLAN_SMTP_PASSWORD.');}
    requireValue(pass,'PATCHPLAN_SMTP_PASSWORD_FILE is empty.');
  }
  requireValue(!user||pass,'Set PATCHPLAN_SMTP_PASSWORD or mount PATCHPLAN_SMTP_PASSWORD_FILE for the configured user.');
  requireValue(!pass||user,'Set PATCHPLAN_SMTP_USER when using an SMTP password.');
  requireValue(mode!=='plain'||!user,'Authenticated SMTP requires starttls or tls.');
  const transporter=nodemailer.createTransport({host,port,secure:mode==='tls',requireTLS:mode==='starttls',ignoreTLS:mode==='plain',
    auth:user?{user,pass}:undefined,connectionTimeout:15_000,greetingTimeout:15_000,socketTimeout:40_000,disableFileAccess:true,disableUrlAccess:true});
  return {from,name,mode,port,transporter,sender:{name,address:from}};
}

function testFailure(error){
  const messages=new Map([
    ['EAUTH','Authentication failed. Check the SMTP username and password.'],
    ['EDNS','Cannot resolve the SMTP hostname. Check the host and DNS.'],
    ['ETLS','TLS negotiation failed. Check the encryption mode and certificate.'],
    ['ESOCKET','Socket connection failed. Check the port, TLS mode and certificate.'],
    ['ECONNECTION','Cannot connect to the SMTP server. Check the host and port.'],
    ['ETIMEDOUT','SMTP timed out. Check connectivity and delivery before retrying.'],
    ['EENVELOPE','The SMTP server rejected the sender or recipient.']
  ]);
  const suffix=Number.isInteger(error.responseCode)?' (SMTP '+error.responseCode+')':'';
  return new InputError((messages.get(error.code)||'SMTP submission failed. Check the server and relay permissions.')+suffix,502);
}

export function reports(db, readInventory, env = process.env, clock = Date.now, {requireTls = false} = {}) {
  const query = sql=>db.prepare(sql);
  let smtp;
  try { smtp = smtpConfig(env,requireTls); }
  catch(error) {
    smtp={error:error instanceof InputError?error.message:'Could not initialize SMTP.'};
    console.error('Reporting: '+smtp.error);
  }
  const smtpInfo={configured:Boolean(smtp.transporter),from:smtp.from||'',name:smtp.name||'',mode:smtp.mode||'',port:smtp.port,error:smtp.error};
  let testing=false,nextTest=0;
  const updateDelivery=query('UPDATE report_delivery SET status=?,detail=?,finished=? WHERE id=?');
  query(`UPDATE report_delivery SET status='unknown',detail='Interrupted before a final SMTP result was saved.',finished=? WHERE status='sending'`).run(clock());
  let pending = null, stopping = false;

  let readPackages;
  const packages = query(`
    WITH selection AS (
      SELECT json_extract(value,'$.id') AS id,json_extract(value,'$.channels') AS channels FROM json_each(?)
    ), rows AS (
      SELECT i.channel,coalesce(nullif(json_extract(u.value,'$.id'),''),json_extract(u.value,'$.name')) AS package,
        min(coalesce(nullif(json_extract(u.value,'$.name'),''),json_extract(u.value,'$.id'))) AS name,
        count(DISTINCT i.host) AS hosts,max(i.received) AS received,max(json_extract(u.value,'$.security')) AS security
      FROM selection s JOIN runner_inventory i ON i.host=s.id AND i.channel IN (SELECT value FROM json_each(s.channels)),
        json_each(i.payload,'$.updates') u
      GROUP BY i.channel,package
    ) SELECT *,count(*) OVER () AS total FROM rows ORDER BY security DESC,hosts DESC,name COLLATE NOCASE LIMIT ?`);
  const differences = query(`
    WITH selection AS (
      SELECT json_extract(value,'$.id') AS id,json_extract(value,'$.channels') AS channels FROM json_each(?)
    ), rows AS (
      SELECT i.channel,json_extract(p.value,'$.name') AS name,json_extract(p.value,'$.installed') AS installed,
        json_extract(p.value,'$.latest') AS latest,count(DISTINCT i.host) AS hosts
      FROM selection s JOIN runner_inventory i ON i.host=s.id AND i.channel IN (SELECT value FROM json_each(s.channels)),
        json_each(i.payload,'$.repoPackages.rows') p
      WHERE i.channel='linux' AND json_extract(p.value,'$.comparison')='different'
        AND coalesce(json_extract(p.value,'$.installed'),'')<>'' AND coalesce(json_extract(p.value,'$.latest'),'')<>''
        AND NOT EXISTS (SELECT 1 FROM json_each(i.payload,'$.updates') u
          WHERE json_extract(u.value,'$.id')=json_extract(p.value,'$.name')
          OR (json_extract(u.value,'$.current')=json_extract(p.value,'$.installed')
            AND json_extract(u.value,'$.id')=substr(json_extract(p.value,'$.name'),1,instr(json_extract(p.value,'$.name'),':')-1)))
      GROUP BY i.channel,name,installed,latest
    ) SELECT *,count(*) OVER () AS total FROM rows ORDER BY hosts DESC,name COLLATE NOCASE LIMIT ?`);
  // A run without results had no host left when it was due. It belongs to no host, so only to a report on all.
  const issues = query(`
    SELECT *,count(*) OVER () AS total FROM (SELECT q.hostname,q.state,q.started,q.finished,r.name,r.action,r.packages,r.intent,json_extract(q.report,'$.code') AS code,json_extract(q.report,'$.outcomes') AS outcomes,
      coalesce(json_extract(q.report,'$.message'),'') AS message
    FROM schedule_result q JOIN schedule_run r ON r.id=q.run_id
    WHERE r.action<>'trivy' AND q.finished>=? AND q.state IN ('failed','action','unknown','missed')
      AND q.host IN (SELECT value FROM json_each(?)) AND (?=0 OR r.action='winget')
    UNION ALL SELECT 'No eligible hosts','skipped',NULL,r.due,r.name,r.action,r.packages,r.intent,NULL,NULL,'The run was due, but none of its hosts was eligible. Nothing was started.'
    FROM schedule_run r WHERE ? AND r.action<>'trivy' AND r.due>=? AND (?=0 OR r.action='winget')
      AND NOT EXISTS (SELECT 1 FROM schedule_result q WHERE q.run_id=r.id))
    ORDER BY finished DESC,hostname LIMIT ?`);

  const decode = row=>({...row,enabled:Boolean(row.enabled),recipients:JSON.parse(row.recipients),scope:JSON.parse(row.scope)});
  function definition(id) {
    const row=query('SELECT * FROM report_definition WHERE id=?').get(typeof id==='string'?id:'');
    requireValue(row,'Report schedule not found.',404);
    return decode(row);
  }
  function values(body, now, earlier) {
    const name=typeof body.name==='string'?body.name.trim():'';
    requireValue(name && name.length<=120 && !/[\x00-\x1f\x7f]/.test(name),'Enter a report name of up to 120 characters.');
    const scope = Object.fromEntries(scopeFields.map(key=>[key,typeof body.scope?.[key]==='string'?body.scope[key].trim().slice(0,200):'']));
    const selectedHosts=body.scope?.hosts ?? [];
    requireValue(Array.isArray(selectedHosts) && selectedHosts.every(id=>typeof id==='string' && id.length>0 && id.length<=200),
      'Choose valid hosts.');
    scope.hosts=[...new Set(selectedHosts)];
    requireValue(!scope.os || ['Linux','Windows'].includes(scope.os),'Choose a valid operating system.');
    const kind=body.kind ?? earlier?.kind ?? 'patch';
    requireValue(['patch','vulnerabilities','winget','package-inventory'].includes(kind),'Choose a valid report type.');
    if (kind==='winget') scope.os='Windows';
    if (kind==='vulnerabilities') scope.os='Linux';
    const days=Number(body.days ?? 30);
    requireValue(Number.isInteger(days) && days>=1 && days<=365,'The issue history window must be 1–365 days.');
    const list=Array.isArray(body.recipients)?body.recipients:[];
    const recipients=[...new Map(list.map(value=>typeof value==='string'?value.trim():'').filter(Boolean).map(value=>[value.toLowerCase(),value])).values()];
    requireValue(recipients.length<=25 && recipients.every(email),'Enter up to 25 valid email addresses, without display names.');
    const cadence=body.cadence || 'manual';
    requireValue(['manual','once','daily','weekly'].includes(cadence),'Choose a valid recurrence.');
    const wall=cadence==='manual'?'':typeof body.wall==='string'?body.wall:'';
    const enabled=cadence!=='manual' && body.enabled===true;
    requireValue(!enabled || recipients.length,'Enter at least one recipient for scheduled delivery.');
    const start=/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(wall)?wallToInstant(wall):null;
    requireValue(cadence==='manual' || start!==null,'Choose a date and time that exists in '+timeZone+'.');
    const unchanged=earlier && earlier.wall===wall && earlier.cadence===cadence && earlier.enabled;
    let due=null;
    if (enabled) {
      if (unchanged) due=earlier.next_due;
      else if (start>now) due=start;
      else if (cadence!=='once') due=nextDue(wall,cadence,now);
      else requireValue(false,'Choose a future start time for one-time delivery.');
    }
    return {kind,name,recipients,scope,days,cadence,wall,enabled,due};
  }

  async function pdf(report) {
    const winget=report.kind==='winget';
    const inventory=readInventory(winget?'winget':undefined);
    inventory.details=inventory.details.filter(host=>scopeFields.every(key=>!report.scope[key] || host[key]===report.scope[key]) &&
      (!report.scope.hosts?.length || report.scope.hosts.includes(host.id)));
    if (report.kind==='package-inventory') {
      readPackages ??= packageInventory(db,clock);
      const packages=readPackages(new URLSearchParams(report.scope),detailsLimit,inventory.details.map(host=>host.id));
      return makeReportPdf(report,inventory,packages);
    }
    if (report.kind==='vulnerabilities') {
      const hosts=inventory.details.filter(host=>host.os==='Linux');
      const ids=JSON.stringify(hosts.map(host=>host.id));
      const scans=query(`SELECT host,received,json_extract(result,'$.status') status,
        json_extract(result,'$.total') total,json_extract(result,'$.uniqueCves') uniqueCves,json_extract(result,'$.reason') reason FROM trivy_scan
        WHERE host IN (SELECT value FROM json_each(?))`).all(ids);
      const findings=query(`SELECT s.host,j.value,count(*) OVER () AS count FROM trivy_scan s,
        json_each(s.result,'$.findings') j WHERE s.host IN (SELECT value FROM json_each(?))
        AND json_extract(s.result,'$.status') IN ('completed','partial')
        ORDER BY CASE json_extract(j.value,'$.severity') WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1
        WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END,s.host,json_extract(j.value,'$.id'),j.key LIMIT ?`).all(ids,detailsLimit);
      return makeReportPdf(report,inventory,null,null,null,{hosts,scans,findings});
    }
    const hostIds=JSON.stringify(inventory.details.map(h=>h.id));
    inventory.aging=query(`SELECT host,channel,package,version,first_seen,resolved,security,count(*) OVER() AS total FROM offer_history
      WHERE host IN (SELECT value FROM json_each(?)) AND (?=0 OR channel='winget')
      AND (resolved IS NULL OR resolved>=?) ORDER BY resolved IS NOT NULL,security DESC,first_seen LIMIT ?`)
      .all(hostIds,Number(winget),inventory.serverTime-report.days*day,detailsLimit);
    const groups=JSON.stringify(inventory.details.map(h=>({group:h.group,os:h.os})));
    inventory.exceptions=query(`SELECT e.* FROM patch_exception e WHERE expires>? AND (?=0 OR channel='winget')
      AND EXISTS(SELECT 1 FROM json_each(?) h WHERE h.value->>'group'=e.host_group AND
        (h.value->>'os'='Windows')=(e.channel IN ('winget','windows-update'))) ORDER BY expires`)
      .all(inventory.serverTime,Number(winget),groups);
    inventory.criticalOverdue=winget?[]:query(`WITH findings AS MATERIALIZED (
      SELECT DISTINCT s.host,j.value->>'package' AS pkg,j.value->>'installed' AS installed
      FROM trivy_scan s,json_each(s.result,'$.findings') j WHERE s.host IN (SELECT value FROM json_each(?))
      AND s.result->>'status' IN ('partial','completed') AND j.value->>'severity'='CRITICAL')
      SELECT o.host,o.package,o.first_seen,count(*) OVER() AS total FROM offer_history o
      WHERE o.resolved IS NULL AND o.channel='linux' AND o.first_seen<? AND o.installed<>''
      AND EXISTS(SELECT 1 FROM findings f WHERE f.host=o.host AND f.pkg=o.package AND f.installed=o.installed)
      ORDER BY o.first_seen LIMIT ?`).all(hostIds,inventory.serverTime-14*day,detailsLimit);
    const relevant=inventory.details.filter(h=>h.status==='pending').map(({id,channels})=>({id,channels}));
    const pendingRows=packages.all(JSON.stringify(relevant),detailsLimit);
    const versionRows=winget?[]:differences.all(JSON.stringify(inventory.details.map(({id,channels})=>({id,channels}))),detailsLimit);
    const since=inventory.serverTime-report.days*day, everything=scopeFields.every(key=>!report.scope[key] || winget && key==='os') && !report.scope.hosts?.length;
    const failedRows=issues.all(since,JSON.stringify(inventory.details.map(h=>h.id)),Number(winget),Number(everything),since,Number(winget),detailsLimit);
    return makeReportPdf(report,inventory,{rows:pendingRows,total:pendingRows[0]?.total??0},
      {rows:failedRows.map(({outcomes,...row})=>({...row,packages:JSON.parse(row.packages),message:[row.message,packageLines({outcomes:JSON.parse(outcomes ?? '[]')}).join('; ')].filter(Boolean).join(' ')})),total:failedRows[0]?.total??0},
      {rows:versionRows,total:versionRows[0]?.total??0});
  }

  async function deliver(id,report) {
    try {
      const attachment = await pdf(report);
      const result = await smtp.transporter.sendMail({from:smtp.sender,to:report.recipients,subject:report.name,
        text:'The requested Patchplan report is attached.',attachments:[{filename:'patchplan-report.pdf',content:attachment,contentType:'application/pdf'}]});
      const accepted=result.accepted.length,missed=report.recipients.length-accepted;
      updateDelivery.run(missed?'partial':'sent',missed?`${accepted} accepted, ${missed} rejected by the SMTP server or left out as unusable.`:
        `Accepted by the SMTP server for ${accepted} recipient(s).`,clock(),id);
    } catch (error) {
      const code=typeof error.code==='string' && /^[A-Z0-9]+$/.test(error.code)?error.code:'';
      const response=Number.isInteger(error.responseCode)?' (SMTP '+error.responseCode+')':'';
      const uncertain=['ETIMEDOUT','ECONNECTION','ESOCKET'].includes(code) && String(error.command).startsWith('DATA');
      updateDelivery.run(uncertain?'unknown':'failed',(code?'Delivery failed: '+code:'Could not generate or send the report')+response+'.',clock(),id);
    }
    return query('SELECT status,detail FROM report_delivery WHERE id=?').get(id);
  }

  function record(report,trigger,due,now) {
    const id=randomUUID();
    query(`INSERT INTO report_delivery (id,report_id,name,recipients,sender,trigger,due,started,status)
      VALUES (?,?,?,?,?,?,?,?,'sending')`).run(id,report.id,report.name,JSON.stringify(report.recipients),smtp.from,trigger,due,now);
    return id;
  }
  function runDelivery(id,report) {
    pending=deliver(id,report).finally(()=>{pending=null;});
    return pending;
  }
  async function tick() {
    if (stopping || pending || !smtp.transporter) return;
    const now=clock();
    db.exec('BEGIN IMMEDIATE');
    let report, delivery;
    try {
      const row=query('SELECT * FROM report_definition WHERE enabled=1 AND next_due<=? ORDER BY next_due,id LIMIT 1').get(now);
      if (row) {
        report=decode(row);
        delivery=record(report,'scheduled',row.next_due,now);
        query('UPDATE report_definition SET next_due=? WHERE id=?').run(row.cadence==='once'?null:nextDue(row.wall,row.cadence,now),row.id);
      }
      db.exec('COMMIT');
    } catch (error) { db.exec('ROLLBACK'); throw error; }
    if (delivery) await runDelivery(delivery,report);
  }

  async function api(path,method,body,params) {
    const now=clock();
    if(path==='/api/reports/test-email' && method==='POST'){
      requireValue(smtp.transporter,smtp.error||'SMTP is unavailable.');
      const to=typeof body.to==='string'?body.to.trim():'';
      requireValue(email(to),'Enter one valid recipient address.');
      requireValue(!testing&&now>=nextTest,'Wait at least 10 seconds between SMTP tests.',429);
      testing=true;
      nextTest=now+10000;
      try{
        const result=await smtp.transporter.sendMail({from:smtp.sender,to:{address:to},subject:'Patchplan SMTP test',
          text:'This test email was requested from Patchplan Settings to verify SMTP delivery.'});
        requireValue(result.accepted?.length===1&&!result.rejected?.length,'SMTP did not accept the recipient.',502);
        return {message:'Test email accepted by the SMTP server. Check the recipient inbox and spam folder.'};
      }catch(error){throw error instanceof InputError?error:testFailure(error);}
      finally{testing=false;}
    }
    if (path==='/api/reports' && method==='GET') {
      const definitions=query('SELECT * FROM report_definition ORDER BY name COLLATE NOCASE,id').all().map(decode);
      const deliveries=query('SELECT * FROM report_delivery ORDER BY started DESC,rowid DESC LIMIT 50').all()
        .map(row=>({...row,recipients:JSON.parse(row.recipients)}));
      return {smtp:smtpInfo,options:options(),definitions,deliveries};
    }
    if (path==='/api/reports/pdf' && method==='GET') return pdf(definition(params.get('id')));
    if (path==='/api/reports' && method==='POST') {
      const earlier=body.id?definition(body.id):null;
      requireValue(!earlier || earlier.revision===body.revision,'Report schedule changed. Reload and try again.',409);
      const v=values(body,now,earlier), id=earlier?.id??randomUUID();
      const scope=JSON.stringify(v.scope), recipients=JSON.stringify(v.recipients);
      if (earlier) query('UPDATE report_definition SET kind=?,name=?,recipients=?,scope=?,days=?,cadence=?,wall=?,enabled=?,next_due=?,revision=revision+1 WHERE id=?')
        .run(v.kind,v.name,recipients,scope,v.days,v.cadence,v.wall,Number(v.enabled),v.due,id);
      else query('INSERT INTO report_definition (id,kind,name,recipients,scope,days,cadence,wall,enabled,next_due) VALUES (?,?,?,?,?,?,?,?,?,?)')
        .run(id,v.kind,v.name,recipients,scope,v.days,v.cadence,v.wall,Number(v.enabled),v.due);
      return {id};
    }
    if (path==='/api/reports/delete' && method==='POST') {
      const earlier=definition(body.id);
      requireValue(earlier.revision===body.revision,'Report schedule changed. Reload and try again.',409);
      query('DELETE FROM report_definition WHERE id=?').run(earlier.id);
      return {ok:true};
    }
    if (path==='/api/reports/send' && method==='POST') {
      const report=definition(body.id);
      requireValue(report.revision===body.revision,'Report settings have changed. Reload and confirm the recipients again.',409);
      requireValue(smtp.transporter,'Configure SMTP before sending a report.');
      requireValue(!pending && !stopping,'A report is already being sent. Try again shortly.',409);
      requireValue(report.recipients.length,'Add at least one recipient before sending.');
      return runDelivery(record(report,'manual',null,now),report);
    }
    throw new InputError('Report operation not found.',404);
  }

  function options() {
    const hosts=readInventory().details;
    const sort = (a,b)=>a.localeCompare(b,'en',{numeric:true});
    const result=Object.fromEntries(scopeFields.filter(key=>key!=='distribution').map(key=>[key,readOptions(key).sort(sort)]));
    result.hosts=hosts.map(({id,name,os,distribution,site,env,group,team,system})=>({id,name,os,distribution,site,env,group,team,system}))
      .sort((a,b)=>sort(a.name,b.name));
    result.distributions=Object.fromEntries(['Linux','Windows'].map(os=>[os,
      [...new Set(hosts.filter(host=>host.os===os).map(host=>host.distribution).filter(Boolean))].sort(sort)
    ]));
    return result;
  }
  function preview(params) {
    const report=values({kind:params.get('kind'),name:params.get('name') ?? 'Sample patch compliance report',days:params.get('days') ?? 30,
      scope:{...Object.fromEntries(scopeFields.map(key=>[key,params.get(key)])),hosts:params.getAll('hosts')}},clock());
    return pdf({...report,demo:true});
  }
  function readOptions(key) {
    return query('SELECT DISTINCT json_extract(h.value,?) AS value FROM rollout_workspace w,json_each(w.payload,\'$.hosts\') h WHERE w.id=1')
      .all('$.'+key).map(row=>row.value).filter(value=>typeof value==='string' && value);
  }
  // Returns the mailboxes that the SMTP server accepted. Whoever is not among them has not got the message,
  // also when nothing was reported as rejected.
  async function notify(to,text) {
    const {valid}=alertRecipients(to);
    if(!smtp.transporter)throw Error('SMTP unavailable');
    if(!valid.size)throw Error('No usable alert recipient');
    const sent=await smtp.transporter.sendMail({from:smtp.sender,to:[...valid.values()].map(address=>({address})),subject:'Patchplan operations',text});
    const accepted=new Set((sent.accepted??[]).map(mailbox));
    return [...valid.keys()].filter(key=>accepted.has(key));
  }
  return {smtpInfo,configured:Boolean(smtp.transporter),api,tick,options,preview,notify,stop:()=>{stopping=true;return pending;}};
}
