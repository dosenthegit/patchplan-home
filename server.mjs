import {catalog} from './home-packages.mjs';
import {sbom} from './integrations/sbom.mjs';
import {bridge,project} from "./integration-export.mjs";
import {service} from './backup.mjs';
import { timeZone } from './timezone.mjs';
import { windowsInventory } from './windows-central.mjs';
import { scanPackageEvidence } from './trivy-central.mjs';
import { readFileSync } from 'node:fs';
import {homeTransport} from './home-https.mjs';
import {networkBoundary} from './network-boundary.mjs';
import { join } from 'node:path';
import { openDatabase } from './database.mjs';
import worker from './dist/server/index.js';
import { scheduler, InputError } from './schedule.mjs';
import { reports } from './reports.mjs';
import { demoApi } from './demo.mjs';
import { security, securityMode } from './home-access.mjs';
import { homeLogin } from './home-login.mjs';
import { verifyContainer, loadServerPolicy } from './server-lock.mjs';

process.umask(0o077);
const boundary=verifyContainer();
const {version,agentVersion,components}=JSON.parse(readFileSync(new URL('./package.json',import.meta.url),'utf8'));
console.log(`Starting Patchplan Home Edition v${version}.`);
const mode = securityMode(process.env.PATCHPLAN_SECURITY_MODE);
console.log(`Patchplan security mode: ${mode}.`);
const maxBodyBytes = 1_800_000;
const configuredOrigins = new Map();
for (const value of (process.env.PATCHPLAN_ORIGIN || '').split(',').map(value => value.trim()).filter(Boolean)) {
  const url = new URL(value);
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.href !== url.origin + '/') {
    throw new Error('PATCHPLAN_ORIGIN must contain HTTP(S) origins without paths.');
  }
  if (configuredOrigins.has(url.host) && configuredOrigins.get(url.host) !== url.origin) {
    throw new Error('Each host and port in PATCHPLAN_ORIGIN may use only one protocol.');
  }
  configuredOrigins.set(url.host, url.origin);
}

const dataDirectory = process.env.PATCHPLAN_DATA_DIR || '/data';
const databaseFile=join(dataDirectory,'patchplan-home.sqlite');
const db = openDatabase(databaseFile);

const serverPolicy=loadServerPolicy(process.env.PATCHPLAN_SERVER_POLICY_FILE);
if(serverPolicy.retired.length)
  console.warn('PPH_POLICY: '+serverPolicy.retired.join(' and ')+' in the server policy file '+(serverPolicy.retired.length>1?'are':'is')+' no longer used and can be removed.'+
    (serverPolicy.restrict?' restrict was true: it did not limit the administrator before either, and Home has no other account. Limit what a host accepts with its local profile.':''));
const access=security(db);
// H-08: every sign-in decision goes to the container log; successful sign-ins and source
// blocks also go to the security audit table (at most one block row per second, bounded).
let lastBlockAudit=0,lastCodeAudit=0;
const factorNote=' · authentication code of secret ';
const home=homeLogin(process.env,{audit:event=>{
  console.log('PPH_AUTH '+JSON.stringify(event));
  const block=event.event==='login-failed'&&event.blockedSeconds>0;
  const code=event.event==='second-factor-refused'; // the password was right: it is known to somebody
  if(event.event!=='login-succeeded'&&!(block&&Date.now()-lastBlockAudit>=1000)&&!(code&&Date.now()-lastCodeAudit>=1000))return;
  if(block)lastBlockAudit=Date.now();
  if(code)lastCodeAudit=Date.now();
  try{access.record({id:event.user?String(event.user).slice(0,64):'unknown-user:'+String(event.userHash||'?'),role:'sign-in'},'POST','/login',block?429:code?401:303,
    'source '+String(event.source).slice(0,64)+(block?' blocked for '+event.blockedSeconds+' s after '+event.sourceFailures+' failures':'')+
    (code?' had the right password and a wrong or used authentication code'+(event.limited?'; codes are refused for up to 15 minutes':''):'')+(event.secondFactor?factorNote+event.secondFactor:''));}
  catch(error){console.error('Audit write failed:',error.message);}
},lastSignIn:id=>db.prepare("SELECT max(at) at FROM security_audit WHERE path='/login' AND status=303 AND substr(subject,-length(?1))=?1").get(factorNote+id).at});
if(home.configurationError)throw Error(home.configurationError);
console.log('Patchplan sign-in: password'+(home.secondFactor?' and authentication code (TOTP)':' only')+'.');
// N-11: environment variables are visible through `docker inspect`; files are the recommended form.
for(const name of ['PATCHPLAN_HOME_PASSWORD','PATCHPLAN_SMTP_PASSWORD'])
  if(process.env[name]&&!process.env[name+'_FILE'])console.warn(`PPH_SECURITY: ${name} is set as an environment variable (visible to docker inspect). Prefer ${name}_FILE (see compose.secrets.yaml).`);
const download=catalog('/app/home-packages',agentVersion);
if (!configuredOrigins.size || [...configuredOrigins.values()].some(origin=>!origin.startsWith('https://'))) {
  throw Error('Home requires an explicit HTTPS origin');
}
const agentOrigin = process.env.PATCHPLAN_AGENT_ORIGIN?.trim() || '';
if (agentOrigin && (!/^https?:\/\/(?:[a-z0-9.-]+|\[[a-f0-9:]+\])(?::\d+)?$/i.test(agentOrigin) ||
    ![...configuredOrigins.values()].includes(agentOrigin))) {
  throw new Error('PATCHPLAN_AGENT_ORIGIN must match one of the PATCHPLAN_ORIGIN values.');
}

const schedule = scheduler(db,Date.now,{agentRelease:agentVersion,components,
  centralTrivy:true,serverPolicy,audit:access.record});
const trivyPending = new Set();
async function scanNextTrivy(platform) {
  if (trivyPending.has(platform)) return;
  const job = schedule.nextTrivy(platform);
  if (!job) return;
  trivyPending.add(platform);
  const started=Date.now();
  try {
    let report;
    let windows=false;
    try {
      const evidence=JSON.parse(job.payload);
      windows=evidence.platform==='windows';
      report = windows ? windowsInventory(evidence) : await scanPackageEvidence(evidence,
        process.env.PATCHPLAN_TRIVY_BINARY || '/usr/local/bin/trivy',join(dataDirectory,'trivy'));
    } catch (error) {
      console.error('Trivy evidence processing failed:',error.message);
      report={status:'failed',total:0,findings:[],source:'central',packages:0,
        platform:windows?'windows':undefined, reason:windows?'Windows application inventory could not be processed.':'Central Trivy could not process the collected package inventory.'};
    }
    report.queueWaitMs=Math.max(0,started-job.evidenceReceived);
    report.scanDurationMs=Date.now()-started;
    try { schedule.saveTrivy(job.host,job.id,report); }
    catch (error) {
      if (error.status===409) console.info('Trivy result discarded because its scan was cancelled or replaced.');
      else throw error;
    }
  } finally { trivyPending.delete(platform); }
}

const reporting = reports(db,schedule.reportInventory,process.env,Date.now,{requireTls:true});
const tasks=service(db,dataDirectory,schedule,reporting);
if(!serverPolicy.settings.alerts||!reporting.configured)
  console.warn('PPH_ALERTS: email alerts are off: '+[!reporting.configured&&'SMTP is not configured',!serverPolicy.settings.alerts&&'no recipients in the server policy file'].filter(Boolean).join(', ')+'. Failures are only shown in the GUI and in this log.');
if(!serverPolicy.settings.backupHours)console.warn('PPH_BACKUP: automatic backups are switched off (backupHours 0).');
const sendDueReports = () => reporting.tick().catch(error=>console.error('Reporting:',error.message));
const clock = setInterval(() => {
  sendDueReports();
  for (const platform of ['linux','windows']) {
    scanNextTrivy(platform).catch(error=>console.error('Central scan:',error.message));
  }
  // Apart: when the database cannot be written, the scheduler fails and the alert about it must still go out.
  try { schedule.tick(); } catch (error) { console.error('Scheduler:', error.message); }
  try { tasks.tick(); } catch (error) { console.error('Backup and alerts:', error.message); }
}, 10_000);
clock.unref();

const env = { contactThreshold:serverPolicy.contactThreshold, homeSignIn:Boolean(home), isRemoving: id=>Boolean(db.prepare('SELECT 1 FROM host_removal WHERE host=?').get(id)), DB: {
  prepare(sql) {
    const statement = db.prepare(sql);
    return {
      async first() { return statement.get() ?? null; },
      bind(...values) {
        return {
          async run() { return { meta: { changes: statement.run(...values).changes } }; }
        };
      }
    };
  }
} };

function fail(res, status, message, code) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify({message,code}));
}


function respond(res,result,{ demo = false } = {}) {
  const headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'};
  if (Buffer.isBuffer(result)) {
    const filename=demo?'patchplan-demo-report.pdf':'patchplan-report.pdf';
    return res.writeHead(200,{...headers,'Content-Type':'application/pdf',
      'Content-Disposition':'attachment; filename="'+filename+'"'}).end(result);
  }
  return res.writeHead(200,{...headers,'Content-Type':'application/json; charset=utf-8'}).end(JSON.stringify(result));
}

const transport=homeTransport(process.env,[...configuredOrigins.values()]);
// H-02/N-09: classify how each request actually arrived; an https:// origin is not proof of TLS.
const net=networkBoundary(process.env,{tls:transport.tls});
console.log('Patchplan backend transport: '+net.description+'.');
if(net.mode==='isolated-http')console.warn('Patchplan backend transport is plain HTTP over a network segment that must be isolated: passwords, sessions and agent tokens cross it unencrypted. Prefer direct TLS (compose.home-https.yaml).');
if(net.mode==='test-http')console.warn('PATCHPLAN_HOME_ALLOW_HTTP=true: test mode without transport security. Do not use in production.');
const server = transport.create({ ...transport.options, headersTimeout:15_000, requestTimeout:45_000, maxHeaderSize:16_384 },async (req, res) => {
  try {
    const arrival=net.check(req,(req.url||'').split('?')[0]);
    if(!arrival.ok)return fail(res,arrival.status,arrival.message,'network_boundary');
    if (req.url === '/healthz' && ['GET', 'HEAD'].includes(req.method)) {
      db.prepare('SELECT revision FROM rollout_workspace LIMIT 1').get();
      res.writeHead(204, { 'Cache-Control': 'no-store' }).end();
      return;
    }
    const requestHost = req.headers.host ?? '';
    if (!/^(?:[a-z0-9.-]+|\[[a-f0-9:]+\])(?::\d{1,5})?$/i.test(requestHost)) {
      return fail(res, 400, 'Invalid Host header.');
    }
    const key = requestHost.toLowerCase();
    let origin = configuredOrigins.get(key);
    if (!configuredOrigins.size) {
      const host = new URL('http://' + key);
      if (['127.0.0.1', 'localhost', '[::1]'].includes(host.hostname)) origin = host.origin;
    }
    if (!origin) return fail(res, 421, 'The request host does not match the configured workspace address.');
    // No silent clear-text fallback: an https:// origin must have been reached over TLS, either
    // directly or through a configured proxy that terminated it (X-Forwarded-Proto: https).
    if (origin.startsWith('https://') && !arrival.secure) {
      return fail(res, 403, 'This HTTPS address was reached without TLS. Use the HTTPS reverse proxy or direct TLS.', 'transport_not_secure');
    }
    req.patchplanClient = arrival.client;
    if (!req.url?.startsWith('/') || req.url.startsWith('//') || req.url.includes('\\')) {
      return fail(res, 400, 'Invalid path.');
    }
    const url = new URL(req.url, origin);
    if (url.pathname !== req.url.split('?')[0]) return fail(res, 400, 'Invalid path.');
    if(url.pathname.startsWith('/install/')){
      if(req.url!==url.pathname)return fail(res,400,'Unexpected installer query.');
      if(download(req,res,url.pathname,null,origin,schedule.homePackageAuthorized))return;
    }
    const isSchedule = /^\/api\/(schedule|runner)(\/|$)/.test(url.pathname);
    const isRunner = ['/api/runner/poll','/api/runner/report','/api/runner/enroll','/api/runner/uninstall'].includes(url.pathname);
    if (home && !isRunner) {
      if (!home.allowsOrigin(origin)) return fail(res,403,'Home console access requires HTTPS outside loopback.');
      if (['/login','/logout'].includes(url.pathname)) return await home.handle(req,res,url,origin);
    }
    const isReport = /^\/api\/reports(\/|$)/.test(url.pathname);
    let fingerprint='', principal, auditSubject='', session, certificate;
    if (isRunner) {
      if (req.method!=='POST') return fail(res,405,'Method not allowed.');
      if (!origin.startsWith('https://')) return fail(res,403,'Agent runtime operations require HTTPS.','agent_https_required');
      const needsEnrollment = url.pathname.endsWith('/enroll');
      const pattern=needsEnrollment ? /^Bearer home-[a-f0-9]{64}$/ : /^Bearer [a-f0-9]{64}$/;
      if (!pattern.test(req.headers.authorization ?? '')) return fail(res,401,'Invalid agent credentials.');
    } else {
      if (home) {
        session = home.session(req,origin);
        if (!session) {
          if (['GET','HEAD'].includes(req.method) && !url.pathname.startsWith('/api/')) {
            return res.writeHead(303,{'Cache-Control':'no-store',Location:'/login?next='+encodeURIComponent(url.pathname+url.search)}).end();
          }
          return fail(res,401,'Sign in to Patchplan.');
        }
        principal = session.principal;
      }
      if (!['GET','HEAD'].includes(req.method)) {
        res.once('finish',()=>{
          try { access.record(principal,req.method,url.pathname,res.statusCode,auditSubject); }
          catch (error) { console.error('Audit write failed:',error.message); }
        });
      }
      access.authorize(principal,req.method,url.pathname);
    }
    if(download(req,res,url.pathname,principal,origin))return;
    if (url.pathname==='/workspace-timezone.js' && req.method==='GET') {
      return res.writeHead(200,{'Content-Type':'text/javascript; charset=utf-8','Cache-Control':'no-store',
        'X-Content-Type-Options':'nosniff'}).end('export const timeZone = '+JSON.stringify(timeZone)+';');
    }
    if (url.pathname==='/api/security' && req.method==='GET') return respond(res,{version,agentVersion,components,mode:access.mode,
      role:principal.role,userKey:principal.id,agentOrigin:agentOrigin || (origin),
      agentTrustProvider:'home-image',managedInstallation:true,installCommands:principal.role==='admin'?download.commands(agentOrigin||origin):undefined,releaseTrust:principal.role==='admin'?download.trust:undefined,serverPolicyLocked:true});
    if (url.pathname==='/api/security/audit' && req.method==='GET') return respond(res,{events:access.history()});
    if (url.pathname.startsWith('/api/demo/')) {
      return respond(res,await demoApi(url.pathname,req.method,url.searchParams),{demo:true});
    }
    const bodyLimit = url.pathname === '/api/runner/poll' ? 1024 * 1024 : isRunner ? 64 * 1024 : maxBodyBytes;
    let body;
    if ((req.method === 'POST' && (isSchedule || isReport)) || (req.method === 'PUT' && url.pathname === '/api/workspace')) {
      if ((!isRunner && req.headers.origin !== origin) || (isRunner && req.headers.origin) || !req.headers['content-type']?.startsWith('application/json')) {
        return fail(res, 403, 'Request denied.');
      }
      if (Number(req.headers['content-length']) > bodyLimit) {
        req.resume();
        return fail(res, 413, 'The workspace has reached its storage limit.');
      }
      const chunks = [];
      let size = 0;
      for await (const chunk of req.iterator({ destroyOnReturn: false })) {
        size += chunk.length;
        if (size > bodyLimit) {
          req.resume();
          return fail(res, 413, 'The workspace has reached its storage limit.');
        }
        chunks.push(chunk);
      }
      body = Buffer.concat(chunks);
    }
    if (isSchedule || isReport) {
      let payload = {};
      if (body) {
        try { payload = JSON.parse(body); } catch { return fail(res, 400, 'Invalid JSON.'); }
        if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return fail(res, 400, 'Invalid JSON.');
      }
      auditSubject=[payload.host,payload.channel,payload.id ?? payload.name,
        url.pathname==='/api/schedule/host-removal' && ['confirm-local-removal','force-removal'].includes(payload.action)?payload.action:null].filter(value=>typeof value==='string')
        .map(value=>value.replace(/[\x00-\x1f\x7f]/g,'').slice(0,160)).join(' / ');
      if(url.pathname==='/api/schedule/findings'&&req.method==='GET'){
        const term=(url.searchParams.get('q')||'').trim().slice(0,100).toUpperCase();
        const severity=url.searchParams.get('severity')==='CRITICAL'?'CRITICAL':'';
        const rows=db.prepare(`WITH findings AS (
          SELECT s.host,h.value->>'name' hostname,f.value->>'id' cve,f.value->>'package' package,f.value->>'severity' severity,s.received
          FROM rollout_workspace w,json_each(w.payload,'$.hosts') h JOIN trivy_scan s ON s.host=h.value->>'id',json_each(s.result,'$.findings') f
          WHERE w.id=1 AND h.value->>'os'='Linux' AND (?='' OR f.value->>'severity'=?)
          AND (?='' OR instr(upper(f.value->>'id'),?) OR instr(upper(f.value->>'package'),?)))
          SELECT *,count(*) OVER() total FROM findings ORDER BY hostname,cve LIMIT 200`).all(severity,severity,term,term,term);
        // Without a usable scan of any host "no findings" would be a guess.
        const reports=db.prepare(`SELECT count(*) n FROM rollout_workspace w,json_each(w.payload,'$.hosts') h JOIN trivy_scan s ON s.host=h.value->>'id'
          WHERE w.id=1 AND h.value->>'os'='Linux' AND s.result->>'status' IN ('completed','partial')`).get().n;
        return respond(res,{rows,total:rows[0]?.total||0,reports});
      }
      if(url.pathname==='/api/schedule/sbom'){
        if(req.method!=='POST')return fail(res,405,'Method not allowed.');
        if(principal?.role!=='admin')return fail(res,403,'Administrator access required.');
        const params=url.searchParams;
        for(const key of params.keys()){
          if(!['host','team','system','group','site','env','os','distribution'].includes(key) ||
             !params.get(key)?.trim() || params.getAll(key).length!==1)return fail(res,400,'Invalid host filter.');
        }
        const hosts=schedule.sbomHostIds(params);
        if(!hosts.length)return fail(res,404,'No matching hosts.');
        auditSubject='Local SBOM / '+hosts.length+' hosts';
        const rows=project(db,schedule.ops,{hosts,names:true,inventory:true});
        if(rows.reduce((n,r)=>n+(r.components?.length||0),0)>50000)
          return fail(res,413,'Select a smaller host group for this export.');
        return respond(res,sbom(rows));
      }
      if(url.pathname==='/api/schedule/operations'){
        const admin=principal?.role==='admin',ops=schedule.ops;
        if(req.method==='POST'){
          if(!admin)return fail(res,403,'Administrator access required.');
          if(payload.integrationAction){auditSubject='integrations '+String(payload.integrationAction).slice(0,12);integrations.act(payload.integrationAction)}
          else if(payload.backup===true)await tasks.run();
          else ops.save(payload);
        }else if(req.method!=='GET')return fail(res,405,'Method not allowed.');
        const params=url.searchParams;
        if(params.has('overdue'))return respond(res,{rows:ops.overdue()});
        if(params.has('history'))return respond(res,{history:ops.history(params.get('host')||'',(params.get('q')||'').slice(0,160))});
        const s=ops.settings();
        return respond(res,{timeZone,version,mode:access.mode,autoUpdate:false,serverLock:{...boundary,policyLocked:true,secondFactor:home.secondFactor,policySHA256:serverPolicy.sha256,contactThreshold:serverPolicy.contactThreshold},
          integrations:admin?integrations.info():undefined,smtp:admin?reporting.configured:undefined,smtpInfo:admin?reporting.smtpInfo:undefined,health:ops.health(),restart:schedule.rebootRequiredHosts(),
          canReview:admin,policy:admin?s:{days:s.days,securityDays:s.securityDays},status:admin?tasks.status():null});
      }
      const result = isReport ? await reporting.api(url.pathname,req.method,payload,url.searchParams) :
        schedule.api(url.pathname,req.method,payload,req.headers.authorization,url.searchParams,fingerprint,origin.startsWith('https://'),principal,certificate);
      if(url.pathname==='/api/schedule/package-inventory' && req.method==='GET')result.canExport=principal?.role==='admin';
      if (['/api/schedule/patches','/api/schedule/patches/hosts'].includes(url.pathname) && req.method==='GET') result.canSchedule=principal?.role==='admin';
      if (url.pathname==='/api/schedule/exceptions' && req.method==='GET') result.canManage=principal?.role==='admin';
      if (url.pathname==='/api/schedule/vulnerabilities' && req.method==='GET') result.canScan = principal?.role==='admin';
      if (url.pathname==='/api/schedule' && req.method==='GET') result.canSchedule = principal?.role==='admin';
      if (url.pathname==='/api/reports' && req.method==='GET') result.canManage = principal?.role==='admin';
      if (url.pathname==='/api/schedule/inventory' && req.method==='GET' && result.host) {
        result.canRequestScan = principal?.role==='admin';
      }
      if (isRunner && url.pathname.endsWith('/enroll')) access.record({id:'device:'+fingerprint,role:'agent'},req.method,url.pathname,200,result.host+' / '+result.channel);
      if (principal && !auditSubject && typeof result?.id==='string') auditSubject=result.id;
      return respond(res,result);
    }
    const response = await worker.fetch(new Request(url, { method: req.method, headers: req.headers, body }), env);
    const headers = Object.fromEntries(response.headers);
    res.writeHead(response.status, headers).end(Buffer.from(await response.arrayBuffer()));
  } catch (error) {
    if (error instanceof InputError) return fail(res, error.status, error.message);
    console.error('HTTP request failed:', error.message);
    fail(res, 500, 'An internal error occurred.');
  }
});
const integrations=bridge(db,schedule.ops);
server.listen(3000, '0.0.0.0', () => {
  console.log('Patchplan is listening on port 3000.');
  if (home?.configurationError) console.warn('Home sign-in unavailable. '+home.configurationError);
  sendDueReports();
});
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.once(signal, () => { clearInterval(clock); const pending=Promise.allSettled([reporting.stop(),tasks.stop()]); server.close(async () => { try { await pending; } finally { db.close(); } }); });
}
