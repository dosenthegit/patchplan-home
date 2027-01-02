import {windowOpen,changeList,outcomeList,operations as createOps, hostSteps, resultsIn} from './operations.mjs';
import {prepareDatabase} from './database.mjs';
import {packageInventory} from './package-inventory.mjs';
import { timeZone } from './timezone.mjs';
import { vulnerabilities } from './vulnerabilities.mjs';
import { patchManagement, patchChannels, isPatchPackage } from './patch-management.mjs';
import { inventories, normalizeInventory, completeInventory, inventoryMaxAge, linuxDistribution } from './inventory.mjs';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';

const minute = 60_000;
const civilTime = new Intl.DateTimeFormat('sv-SE', {
  timeZone, year: 'numeric', month: '2-digit', day: '2-digit',
  hour: '2-digit', minute: '2-digit', hourCycle: 'h23'
});
const windows = ['windows-update', 'winget'];
const operations = ['linux', ...windows, 'reboot', 'trivy'];
const digest = value => createHash('sha256').update(value).digest();
export class InputError extends Error {
  constructor(message, status = 400) { super(message); this.status = status; }
}
const requireValue = (ok, message) => { if (!ok) throw new InputError(message); };
// Finite allowlist: never display arbitrary Guard output, package output or tokens as a diagnostic code.
const queueLimit=100; // waiting changing jobs of one host, when a job is ordered and again when it comes due
const localResultMessages=Object.freeze({
  LOCAL_POLICY_DENIED:'Remote maintenance is blocked by local profile or transport policy.',
  PATCH_NOT_ALLOWED:'Targeted patching is not allowed by local policy.',
  BULK_PATCH_NOT_ALLOWED:'Installing all patches is not allowed by local policy.',
  REBOOT_NOT_ALLOWED:'Restart is not allowed by local policy.',
  GUARD_NOT_INSTALLED:'The independently provisioned Guard is missing.',
  GUARD_POLICY_INVALID:'Guard policy is missing, invalid or not protected.',
  GUARD_PROFILE_MISMATCH:'The local agent and Guard profiles do not match.',
  INTEGRITY_CHECK_FAILED:'Guard rejected the installed release integrity.',
  OUTSIDE_MAINTENANCE_WINDOW:'The local UTC maintenance window is closed.',
  START_WINDOW_EXPIRED:'The job start window expired or is outside the permitted horizon.',
  APPROVAL_REQUIRED:'A valid independent job approval is required.',
  GUARD_REPLAY_OR_RATE_LIMIT:'Guard could not consume the job authorization (replay, rate limit or protected state).',
  GUARD_JSON_INVALID:'Guard rejected the job encoding or JSON structure.',
  GUARD_JOB_INVALID:'Guard rejected the job ID, action or package list.',
  GUARD_PACKAGE_INVALID:'Guard rejected a package or exclusion identifier.',
  GUARD_TRANSPORT_FAILED:'Guard input or process failed. Check the protected agent log.',
  GUARD_DENIED:'Guard denied the operation. Inspect protected host logs.',
  PACKAGE_MANAGER_FAILED:'The local package operation failed. Inspect protected host logs.',
  LOCAL_OPERATION_FAILED:'The local operation failed. Inspect protected host logs.',
  RESTART_FAILED:'The local restart request failed. Inspect protected host logs.',
  // 3.3.0 job integrity codes (H-04, H-10, N-03, N-08, H-09)
  CLAIM_ABANDONED:'The claim was interrupted before execution. The job was not started.',
  INTERRUPTED_BEFORE_MUTATION:'The agent stopped before the package operation started. Nothing was executed.',
  OUTCOME_UNKNOWN:'The operation may have changed the host but its outcome is unknown. The host keeps a local mutation hold until it is checked and released locally.',
  RESTART_NOT_OBSERVED:'The requested restart was not observed within ten minutes and may still happen. The host takes no new job until it has restarted or the hold is released locally.',
  PACKAGE_MANAGER_BUSY:'Another package operation was active on the host. The job was not started.',
  // 3.4.1: a busy package manager is waited for; these end the job.
  CANDIDATE_UNCLEAR:'The host cannot make sure that exactly the versions of this job would be installed. Nothing was started, and the job is not tried again. Request a new inventory, review the current updates and create a new job. Alpine Linux cannot install one chosen version: use a job for all updates there.',
  VERSION_NOT_CONFIRMED:'The installation ended, but the host does not have the ordered version. Compare the installed packages with the order.',
  PARTIAL_RESULT:'Only a part of the selected packages was updated. The list says which. Nothing is tried again by itself: order the rest when the reason is clear.',
  SOURCE_CHANGED:'The host offers an update that does not come from the approved source, or for another architecture or product. Nothing was started. Review the patch and order it again.',
  PACKAGE_NOT_INSTALLED:'A selected package is not installed on the host. This job only updates installed packages. Nothing was started.',
  PACKAGE_HELD:'A selected package is locked on the host or excepted. Nothing was started. Only a local administrator can release the lock.',
  PACKAGE_STATUS_UNKNOWN:'The host offers no update for a selected package and cannot confirm that it is current. Nothing was started. Check the package and the repositories on the host.',
  PLAN_NOT_ALLOWED:'The package manager would do something that this job does not allow, for example remove or downgrade a package or change one that has an exception. Nothing was started. The output is its plan.',
  PLAN_NOT_USABLE:'The package manager has no complete and reliable plan for this job, or it leaves a selected package out. Nothing was started, and that proves neither a lock nor that the package is current. A package that only came along with another one is updated together with that one: select both, or order all updates. The output is its plan.',
  LOCAL_POLICY_CHANGED:'The package manager has run, but a rule of the host does not hold any more: its list of wanted packages (/etc/apk/world) or a package with an exception has changed. Check both on the host.',
  INTENT_UNSUPPORTED:'The agent of the host is too old to find the latest allowed version itself. Nothing was started. Upgrade the agent, or order an exact version.',
  SOURCE_NOT_CONFIRMED:'The installation ended with the ordered version, but the package manager does not confirm that it came from the ordered repository. Check the package on the host.',
  HOST_HELD:'The other update channel of the host has an outcome that nobody has verified, or a local hold. The job was not started. Check the host and release the hold there.',
  PACKAGE_MANAGER_BUSY_TIMEOUT:'The package manager on the host was still busy when the automatic retries ended. No attempt started a change. Check the package manager on the host. Create a new job after it is idle.',
  PACKAGE_STATE_UNREADABLE:'The agent could not determine whether another package operation is active. The job was not started. Check the protected host logs.',
  RESTART_PENDING:'A requested restart of the host is not finished. The job was not started.',
  CANDIDATE_CHANGED:'The host no longer offers the versions that this job is for. Nothing was started. Review the current updates and create a new job.',
  QUEUE_LIMIT:'All '+queueLimit+' places in the queue of the host were taken when this job was due (a running job that may have to wait again keeps its place). It was not queued and starts nothing. Work off or cancel waiting jobs, then schedule it again.',
  RETRY_NOT_POSSIBLE:'The package manager was busy, and no other attempt could start in time. No attempt started a change. Create a new job when the reason is gone.',
  EXECUTOR_START_FAILED:'The local package executor could not be started. The job was not started.',
  GUARD_VERSION_UNKNOWN:'The installed Guard does not report its version. Upgrade the host locally.'
});
// With these codes the package manager has run, may have run, or was asked for its plan. Its output then belongs to the result.
const managerCodes=new Set(['PACKAGE_MANAGER_FAILED','VERSION_NOT_CONFIRMED','SOURCE_NOT_CONFIRMED','PARTIAL_RESULT','PLAN_NOT_ALLOWED','PLAN_NOT_USABLE','LOCAL_POLICY_CHANGED','OUTCOME_UNKNOWN','LOCAL_OPERATION_FAILED']);
// Automatic retries when the package manager of a host is busy (3.4.1). Hard limits: a setting can only
// lower the number of retries. All times are server time and are written once for each accepted result.
export const busyPolicy=Object.freeze({
  attempts:6,                                             // claimed attempts, the first one included
  backoff:Object.freeze([60,120,240,300,300].map(s=>s*1000)), // earliest next attempt, plus 0-10 %
  longestDelay:330_000,
  budget:30*minute,                                       // from the first busy result, never past the start window
  guardPause:65_000                                       // Guard admits one job per channel and UTC minute
});
const safeBusy='SAFE_PRE_MUTATION_BUSY';
const contactFresh=5*minute;
const text = (value, limit) => typeof value === 'string' ? value.trim().slice(0, limit) : '';
export const wallTime = t => civilTime.format(new Date(t)).replace(' ', 'T');

// N-10 (3.3.0) daylight-saving policy:
//  - a local time that occurs twice (autumn overlap) runs once, at its first occurrence;
//  - a local time that does not exist (spring gap) moves forward by the length of the gap
//    (02:30 becomes 03:30 when clocks skip 02:00-03:00) and the caller is told so.
// Returns {instant, shiftedMinutes} or null for an invalid wall time.
export function resolveWall(wall) {
  const utc = Date.parse(wall + ':00Z');
  if (!Number.isFinite(utc)) return null;
  const day = 86_400_000;
  const offsets = new Set([utc-day,utc,utc+day].map(t=>Date.parse(wallTime(t)+':00Z')-t));
  const candidates = [...offsets].map(offset=>utc-offset).sort((a,b)=>a-b);
  const exact = candidates.find(t=>wallTime(t)===wall);
  if (exact !== undefined) return {instant:exact, shiftedMinutes:0};
  // In a gap, the offset in force before the transition maps the time forward past the gap.
  const forward = candidates.map(t=>({t, shift:(Date.parse(wallTime(t)+':00Z')-utc)/minute}))
    .filter(c=>c.shift>0 && c.shift<=180).sort((a,b)=>a.shift-b.shift)[0];
  return forward ? {instant:forward.t, shiftedMinutes:forward.shift} : null;
}
export function wallToInstant(wall) {
  return resolveWall(wall)?.instant ?? null;
}

export function nextDue(wall, repeat, after) {
  const anchor = Date.parse(wall + ':00Z');
  const currentCivil = Date.parse(wallTime(after) + ':00Z');
  const step = (repeat === 'weekly' ? 7 : 1) * 1440 * minute;
  let index = Math.max(0, Math.floor((currentCivil - anchor) / step) - 1);
  while (true) {
    const candidate = new Date(anchor + index++ * step).toISOString().slice(0, 16);
    const resolved = resolveWall(candidate);
    if (resolved && resolved.instant > after) {
      if (resolved.shiftedMinutes) console.warn(`PPH_DST: ${candidate} does not exist in ${timeZone}; the run moves forward ${resolved.shiftedMinutes} minutes to ${wallTime(resolved.instant)}.`);
      return resolved.instant;
    }
  }
}
// The edit form must show the nominal recurrence, even if the next occurrence
// moves across a daylight-saving gap. The run list still shows the real instant.
function editWall(plan) {
  if (plan.next_due===null) return '';
  const actual=wallTime(plan.next_due);
  if (plan.repeat==='once') return plan.wall && wallToInstant(plan.wall)===plan.next_due ? plan.wall : actual;
  const nominal=actual.slice(0,10)+plan.wall.slice(10);
  if (actual===nominal || wallToInstant(nominal)===plan.next_due) return nominal;
  // A forward change can also cross midnight.
  const dayBefore=new Date(Date.parse(nominal+':00Z')-86400000).toISOString().slice(0,16);
  return wallToInstant(dayBefore)===plan.next_due ? dayBefore : actual;
}
function dstNotice(wall) {
  const resolved = typeof wall==='string' ? resolveWall(wall) : null;
  return resolved?.shiftedMinutes ? `${wall.replace('T',' ')} does not exist in ${timeZone} because of the daylight-saving change. The job starts ${resolved.shiftedMinutes} minutes later, at ${wallTime(resolved.instant).replace('T',' ')}.` : undefined;
}

function packageSelection(action, input) {
  requireValue(input == null || typeof input==='string' && input.length<=4000,'Enter a package list of at most 4,000 characters.');
  const ids = (input ?? '').trim().split(/[\s,;]+/).filter(Boolean);
  const selected = [...new Set(action==='windows-update' ? ids.map(id=>id.toUpperCase()) : ids)];
  requireValue(selected.length <= 50 && selected.every(item => isPatchPackage(action,item)), 'Enter valid package IDs or KB numbers. A job can target up to 50 packages.');
  return selected;
}

// First supported agent generation. Older agents are refused; they are removed locally on the host
// and the host is enrolled again. There is no compatibility mode.
export const minimumAgent='3.3.0';
// The first agent that takes the versions of a job and installs exactly these or nothing (jobVersionsV1).
export const exactAgent='3.4.1';
export function componentStatus(installed,target,deployment){
  if(deployment==='blocked')return 'required';
  if(![installed,target].every(v=>typeof v==='string'&&/^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$/.test(v)))return 'unknown';
  const a=installed.split('.').map(Number), b=target.split('.').map(Number);
  for(let i=0;i<3;i++)if(a[i]!==b[i])return a[i]<b[i]?'available':'newer';
  return 'current';
}
export function scheduler(db, clock = Date.now, {agentRelease, components, centralTrivy = false, serverPolicy=null, jitter = Math.random,
  audit = () => { throw Error('no audit'); }} = {}) {
  // Creates the schema in an empty database; refuses a database that this release does not support.
  prepareDatabase(db);
  db.exec('PRAGMA foreign_keys=ON;');
  const query = sql => db.prepare(sql);
  // Advisory self-report only: fresh negative reports can prevent impossible schedules.
  // Positive reports never authorize a job or replace local Guard.
  const permissionCache=new Map();
  const flags=['patch','bulk','reboot'];
  const expected=process.env.PATCHPLAN_PERMISSION_BASELINE_FILE ?
    JSON.parse(readFileSync(process.env.PATCHPLAN_PERMISSION_BASELINE_FILE,'utf8')) : {};
  function validPermissions(channel,p){
    return p && typeof p==='object' && !Array.isArray(p) && Object.keys(p).length===4 &&
      flags.every(k=>typeof p[k]==='boolean') && (!p.bulk||p.patch) &&
      (channel==='linux'?p.account==='root':channel==='windows-update'?p.account==='SYSTEM':
        channel==='winget'&&p.account==='SYSTEM'&&!p.reboot);
  }
  if(!expected||typeof expected!=='object'||Array.isArray(expected)||Object.entries(expected).some(([ch,p])=>!validPermissions(ch,p)))
    throw Error('Invalid permission baseline. Check channel, account, patch, bulk and reboot.');
  const permissionKey=r=>JSON.stringify([r.host,r.channel]);
  function rememberPermissions(r,body,secure,now,token){
    const key=permissionKey(r),p=body.permissions;
    permissionCache.delete(key);
    if(!secure||!validPermissions(r.channel,p))return;
    if(permissionCache.size>=50000)permissionCache.delete(permissionCache.keys().next().value);
    permissionCache.set(key,{at:now,version:body.agentVersion,credential:digest(token),profile:['inventory','managed','restricted'].includes(body.guardProfile)?body.guardProfile:'unknown',agentProfile:['inventory','managed','restricted'].includes(body.agentProfile)?body.agentProfile:'unknown',guardStatus:typeof body.guardStatus==='string'&&Object.hasOwn(localResultMessages,body.guardStatus)?body.guardStatus:null,values:{...p}});
  }
  function permissionSnapshot(row,now,principal,credential){
    const report=permissionCache.get(permissionKey(row));
    const canSchedule=principal?.role==='admin';
    const base={canSchedule,admin:principal?.role==='admin',expected:expected[row.channel]??null};
    if(!report||!credential||!report.credential.equals(credential)||row.agent_version!==report.version||row.last_seen==null)return {...base,state:'unknown'};
    if(now<report.at||now-report.at>5*minute)return {...base,state:'stale',at:report.at};
    const values=report.values;
    const differences=base.expected?Object.keys(values).filter(k=>base.expected[k]!==values[k]):[];
    return {...base,profile:report.profile,agentProfile:report.agentProfile,guardStatus:report.guardStatus,values,at:report.at,differences,state:differences.length?'review':base.expected?'match':'reported'};
  }
  function deniedPermission(host,channel,action,packages,now){
    if(!patchChannels.includes(action)&&action!=='reboot')return null;
    const row=query('SELECT host,channel,token_hash,agent_version,last_seen FROM schedule_runner WHERE host=? AND channel=?').get(host,channel);
    if(!row)return null;
    const snapshot=permissionSnapshot(row,now,null,row.token_hash),p=snapshot.values;
    if(!p)return null; // Offline planning remains possible; host always enforces the real policy.
    if(snapshot.guardStatus&&(action==='reboot'?!p.reboot:!p.patch))return snapshot.guardStatus;
    if(action==='reboot')return p.reboot?null:'REBOOT_NOT_ALLOWED';
    if(!p.patch)return 'PATCH_NOT_ALLOWED';
    if(!packages.length&&!p.bulk)return 'BULK_PATCH_NOT_ALLOWED';
    return null;
  }
  function transaction(work) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = work();
      db.exec('COMMIT');
      return result;
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }
  function existingPlan(value) {
    const plan = query('SELECT * FROM schedule_plan WHERE id=? AND deleted=0').get(text(value,80));
    if (!plan) throw new InputError('Schedule not found.',404);
    return plan;
  }

  function requireRevision(plan, revision) {
    if (!Number.isInteger(revision) || plan.revision !== revision) {
      throw new InputError('The schedule has changed. Refresh the list and reopen the schedule.',409);
    }
  }

  function workspace() {
    const row = query('SELECT payload FROM rollout_workspace WHERE id = 1').get();
    const value=row ? JSON.parse(row.payload) : {hosts:[]};
    if(serverPolicy)value.threshold=serverPolicy.contactThreshold;
    return value;
  }
  function contactThreshold(data) {
    const hours = Number(data.threshold);
    return Number.isInteger(hours) && hours>=1 && hours<=8760 ? hours : 48;
  }
  const hosts = () => workspace().hosts;
  function queueInventory(host, channel, now) {
    query(`INSERT INTO runner_inventory (host,channel,received,update_state,total,payload,scan_requested)
      VALUES(?,?,0,'unknown',0,'{"system":{},"updates":[],"repos":[],"notes":[]}',?)
      ON CONFLICT(host,channel) DO UPDATE SET scan_requested=excluded.scan_requested,
        scan_started_at=NULL,scan_attempt=NULL,scan_offered_at=NULL`).run(host,channel,now);
    query(`UPDATE schedule_result SET reservation=NULL,reservation_expires=NULL
      WHERE host=? AND channel=? AND state='waiting' AND reservation_expires IS NOT NULL AND run_id IN
        (SELECT id FROM schedule_run WHERE action IN ('linux','windows-update','winget'))`).run(host,channel);
  }
  function inventoryAttempt(runner) {
    return query('SELECT scan_attempt,scan_offered_at,scan_started_at FROM runner_inventory WHERE host=? AND channel=?')
      .get(runner.host,runner.channel);
  }
  function offerInventory(runner, now) {
    const current=inventoryAttempt(runner);
    if (current?.scan_attempt) return current.scan_attempt;
    const id=randomUUID();
    query(`INSERT INTO runner_inventory (host,channel,received,update_state,total,payload,scan_attempt,scan_offered_at)
      VALUES(?,?,0,'unknown',0,'{"system":{},"updates":[],"repos":[],"notes":[]}',?,?)
      ON CONFLICT(host,channel) DO UPDATE SET scan_attempt=excluded.scan_attempt,
        scan_offered_at=excluded.scan_offered_at,scan_started_at=NULL`).run(runner.host,runner.channel,id,now);
    return id;
  }

  function recordAgentEvent(runner, now, kind, message) {
    query('INSERT INTO host_agent_event(host,channel,recorded,kind,message) VALUES(?,?,?,?,?)')
      .run(runner.host,runner.channel,now,kind,text(message,1200));
    query(`DELETE FROM host_agent_event WHERE host=? AND id IN (
      SELECT id FROM host_agent_event WHERE host=? ORDER BY id DESC LIMIT -1 OFFSET 50
    )`).run(runner.host,runner.host);
  }
  const registeredRunners='SELECT r.host,r.channel,r.last_seen,r.agent_version,r.guard_version,r.agent_api,r.local_hold,r.job_attempts FROM schedule_runner r';
  db.exec(`INSERT INTO host_boot(host,boot)
    SELECT i.host,MAX(json_extract(i.payload,'$.system.boot'))
    FROM runner_inventory i JOIN (${registeredRunners}) r ON r.host=i.host AND r.channel=i.channel
    WHERE r.last_seen>=i.received AND json_type(i.payload,'$.system.boot')='integer'
      AND json_extract(i.payload,'$.system.boot') BETWEEN 1 AND i.received
    GROUP BY i.host
    ON CONFLICT(host) DO UPDATE SET boot=MAX(host_boot.boot,excluded.boot)`);
  const trivy = vulnerabilities(db,centralTrivy);
  const inventory = inventories(db,hosts,clock,registeredRunners,()=>ops.settings().interval);
  const patches = patchManagement(db,registeredRunners,clock,row=>{
    const agent=query(`SELECT r.agent_version,i.payload->>'$.system.os' os FROM schedule_runner r JOIN runner_inventory i ON i.host=r.host AND i.channel=r.channel
      WHERE r.host=? AND r.channel=?`).get(row.host,row.channel);
    const exact=['current','newer'].includes(componentStatus(agent?.agent_version,exactAgent));
    // APK takes no version, so agent 3.4.1 refuses such a job (agents/go: bindsVersions).
    return {exact,bound:!exact || row.channel!=='linux' || linuxDistribution(agent.os)!=='Alpine Linux',candidate:()=>ops.candidate(row.host,row.channel,row.package,row,exact),latest:()=>exact?ops.latestOffer(row.host,row.channel,row.package):{state:'agent',id:''}};
  });
  const packages = packageInventory(db,clock);
  const ops=createOps(db,clock,workspace,registeredRunners,InputError,serverPolicy?.settings);
  const channelFor = (action, host) => action === 'reboot'
    ? (host.os === 'Linux' ? 'linux' : 'windows-update') : action;

  function planTargets(plan) {
    if (!plan.membership) return JSON.parse(plan.targets);
    const rule=JSON.parse(plan.membership), distros=rule.distribution && inventory.distributionByHost();
    const excluded=new Set(query('SELECT host FROM host_removal').all().map(row=>row.host));
    return hosts().filter(h=>!excluded.has(h.id) && h.group===rule.group && (!rule.site || h.site===rule.site) &&
      (!rule.env || h.env===rule.env) && (!distros || (distros.get(h.id) ?? 'Unknown')===rule.distribution) &&
      (plan.action==='reboot' || h.os===(['linux','trivy'].includes(plan.action)?'Linux':'Windows')))
      .map(h=>({id:h.id,name:h.name,channel:channelFor(plan.action,h)}));
  }

  const removing = host => Boolean(query('SELECT 1 FROM host_removal WHERE host=?').get(host));
  const blocking = host => Boolean(query("SELECT 1 FROM schedule_result WHERE host=? AND state IN ('running','unknown') LIMIT 1").get(host));
  const maintenanceRunning = host => Boolean(query("SELECT 1 FROM schedule_result WHERE host=? AND state='running' AND channel<>'trivy' LIMIT 1").get(host));

  let restartsOfAll; // the statement, compiled once
  function rebootRequiredHosts(onlyHost=null) {
    // Only what a host has reported since its last boot and its last verified restart can still count, and the
    // index finds that. Older reports are not read.
    const find = onlyHost===null && restartsOfAll || query(`
      WITH RECURSIVE ${onlyHost===null ? hostSteps : 'step(id) AS (VALUES (?))'},
      restarted(id,at) AS (SELECT q.host,MAX(q.finished) FROM schedule_run r CROSS JOIN schedule_result q ON q.run_id=r.id
        WHERE r.action='reboot' AND q.state='verified' ${onlyHost===null ? '' : 'AND q.host=(SELECT id FROM step)'} GROUP BY q.host),
      since(id,at) AS (SELECT step.id,MAX(COALESCE(b.boot,0),COALESCE(restarted.at,0)) FROM step
        LEFT JOIN host_boot b ON b.host=step.id LEFT JOIN restarted ON restarted.id=step.id)
      SELECT since.id AS host FROM since WHERE EXISTS (SELECT 1
        FROM json_each('["linux","windows-update","winget","trivy"]') c CROSS JOIN schedule_result q ON q.host=since.id AND q.channel=c.value AND q.finished>=since.at
        JOIN schedule_run r ON r.id=q.run_id WHERE r.action<>'reboot' AND json_type(q.report,'$.reboot')='true')`);
    if (onlyHost===null) restartsOfAll=find;
    const rows = find.all(...onlyHost===null ? [] : [onlyHost]);
    const recorded = new Set(rows.map(row=>row.host));
    return hosts().filter(host=>recorded.has(host.id)).map(host=>host.id);
  }

  function verificationState(row, now) {
    if (row.inventory_scan_started_at!=null) return 'scanning';
    if (row.inventory_scan_requested!=null || row.inventory_scan_offered_at!=null) return 'requested';
    if (row.inventory_scan_error_at>row.finished) return 'failed';
    if (row.inventory_received<=row.finished || row.inventory_received==null) return 'needed';
    if (now-row.inventory_received>inventoryMaxAge) return 'needed';
    return row.inventory_state==='ok' && row.inventory_truncated!==1 ? 'fresh' : 'incomplete';
  }

  // With it a page that reads only contact or rollout sees that hosts, names or the threshold have changed.
  const workspaceRevision = () => query('SELECT revision FROM rollout_workspace WHERE id=1').get()?.revision ?? 0;
  function rolloutStatuses(now) {
    const scans = inventory.dashboard({rollout:true}).details;
    const registered = listRunners(), runners = Map.groupBy(registered,row=>row.host);
    const removed = Map.groupBy(query(`SELECT u.host,u.channel FROM agent_uninstalled u WHERE NOT EXISTS (SELECT 1 FROM schedule_runner r WHERE r.host=u.host AND r.channel=u.channel)`).all(),row=>row.host);
    const restarts = new Set(rebootRequiredHosts());
    const work = Map.groupBy(query(`SELECT q.host,q.state,q.finished,i.received AS inventory_received,
      i.update_state AS inventory_state,i.scan_requested AS inventory_scan_requested,i.scan_started_at AS inventory_scan_started_at,i.scan_offered_at AS inventory_scan_offered_at,
      i.scan_error AS inventory_scan_error,i.scan_error_at AS inventory_scan_error_at,
      json_extract(i.payload,'$.truncated') AS inventory_truncated
      FROM schedule_result q LEFT JOIN runner_inventory i ON i.host=q.host AND i.channel=q.channel
      WHERE q.rowid IN (${resultsIn('running','unknown')})`).all(),row=>row.host);
    const open = ops.matters();
    const timeout = contactThreshold(workspace())*3600000;
    const gates=new Map(query(`SELECT q.host,g.state FROM pilot_gate g JOIN schedule_run r ON r.id=g.run_id
      JOIN schedule_result q ON q.run_id=g.run_id JOIN schedule_plan p ON p.id=r.plan_id
      WHERE g.state='pending' OR (g.state='paused' AND p.cancelled=1 AND p.deleted=0)
      ORDER BY r.due`).all().map(row=>[row.host,row.state]));
    const statuses = scans.map(scan=>{
      const agents = (runners.get(scan.id) ?? []).filter(row=>scan.os==='Linux' ? row.channel==='linux' : windows.includes(row.channel));
      const required = scan.os==='Linux' ? 'linux' : 'windows-update';
      const active = work.get(scan.id) ?? [];
      const verify = open.get(scan.id) ?? [];
      const status = (state,reason,verified=null,nextAction='') => ({
        host:scan.id,os:scan.os,state,reason,verified,pilotGate:gates.get(scan.id),reportedOsVersion:scan.reportedOsVersion,
        reportedOsName:scan.reportedOsName,nextAction,
        matters:verify,openIssues:ops.openIssues(verify),
        offers:scan.offers,awaitingScan:scan.awaitingScan,inventoryIssues:scan.inventoryIssues,inventoryEvidence:scan.inventoryEvidence,
        error:state==='Verified' ? '' : [
          reason,
          scan.awaitingScan ? 'Some update offers are from an earlier or incomplete report.' : ''
        ].filter(Boolean).join(' ')
      });
      const interrupted=active.find(row=>row.state==='unknown');
      if (interrupted) {
        const evidence=verificationState(interrupted,now);
        const messages={
          failed:['The latest inventory scan failed.','Queue another inventory scan'],
          fresh:['A complete inventory is ready for review.','Review inventory and confirm the host is idle before release'],
          scanning:['Scan requested · awaiting report.','Wait for the inventory report'],
          requested:['Inventory scan queued.','Wait for agent contact'],
          incomplete:['The latest inventory report is incomplete.','Queue another inventory scan'],
          needed:['A current inventory is required.','Queue an inventory scan']
        };
        const [reason,next]=messages[evidence];
        return status('Verification pending',reason+' Maintenance remains paused.',null,next);
      }
      if (active.some(row=>row.state==='running')) return status('Maintenance in progress','A maintenance job is running.');
      if ((removed.get(scan.id)??[]).some(row=>row.channel===required))
        return status('Uninstalled','The required agent reported completed local removal.',null,'Enroll a new agent locally');
      if (!agents.length) return status('Planned','No agent is registered.');
      if (restarts.has(scan.id)) return status('Restart required','The agent reported a pending restart.',null,'Schedule a restart');
      if (!agents.some(row=>row.channel===required)) return status('Action required','The required operating system agent is missing.');
      if (agents.some(row=>row.last_seen && now-row.last_seen>timeout)) return status('Action required','An agent has stopped reporting.',null,'Check agent connectivity');
      if (!agents.some(row=>row.last_seen)) return status('Awaiting first contact','No registered agent has contacted Patchplan yet.');
      if (scan.scanFailed) return status('Action required','A patch inventory scan could not be completed.',null,'Review the scan error and queue another scan');
      if (scan.status==='pending') return !scan.currentOffers ? status('Awaiting inventory','Review the reported offers after a complete inventory.',null,'Queue an inventory scan') :
        status('Action required','Patch updates are available.',null,'Review available updates');
      if (verify.length) return status('Action required','The result of a job has to be verified on the host. Nothing shows that this has been done.',null,'Check the host as the job result says');
      if (scan.complete && agents.every(row=>row.last_seen)) {
        return status('Verified','All expected channels have current inventory and report no updates.',
          Math.max(...scan.inventoryEvidence.map(item=>item.received ?? 0)));
      }
      if (agents.some(row=>!row.last_seen)) return status('Awaiting first contact','A registered channel has yet to contact Patchplan.');
      return status('Awaiting inventory','A complete and current patch inventory is required.',null,'Queue an inventory scan');
    });
    return {statuses,rebootRequired:[...restarts],workspaceRevision:workspaceRevision()};
  }

  function finalizeRemoval(request, now, forced = false) {
    const row=query('SELECT revision,payload FROM rollout_workspace WHERE id=1').get();
    const workspace=JSON.parse(row.payload);
    workspace.hosts=workspace.hosts.filter(host=>host.id!==request.host);
    (workspace.history ??= []).unshift({time:new Date(now).toISOString(),title:forced?'Host force-removed':'Host removed',detail:request.hostname});
    query('UPDATE rollout_workspace SET revision=revision+1,payload=? WHERE id=1').run(JSON.stringify(workspace));
    for(const channel of ['linux','windows-update','winget'])permissionCache.delete(permissionKey({host:request.host,channel}));
    for (const table of ['ops_expected','ops_change','ops_baseline','schedule_runner','agent_enrollment','runner_inventory','host_boot','trivy_scan','offer_history','host_agent_event','agent_uninstalled']) {
      query('DELETE FROM '+table+' WHERE host=?').run(request.host);
    }
    const affected=query(`SELECT p.id,p.targets FROM schedule_plan p WHERE p.deleted=0
      AND EXISTS(SELECT 1 FROM json_each(p.targets) t WHERE json_extract(t.value,'$.id')=?)`).all(request.host);
    for (const plan of affected) {
      const remaining=JSON.parse(plan.targets).filter(target=>target.id!==request.host);
      query(`UPDATE schedule_plan SET targets=?, revision=revision+1,
        cancelled=CASE WHEN ?=0 AND membership IS NULL THEN 1 ELSE cancelled END,
        next_due=CASE WHEN ?=0 AND membership IS NULL THEN NULL ELSE next_due END WHERE id=?`)
        .run(JSON.stringify(remaining),remaining.length,remaining.length,plan.id);
    }
    query('UPDATE host_removal SET finished=? WHERE id=?').run(now,request.id);
  }

  function requestRemoval(body, now) {
    return transaction(()=>{
      const previous=query('SELECT id,finished FROM host_removal WHERE host=?').get(text(body.host,80));
      if (previous) return previous;
      const host=hosts().find(h=>h.id===body.host);
      requireValue(host && body.confirmed===true,'Select a host and confirm its removal.');
      requireValue(!blocking(host.id),'This host has running or unconfirmed maintenance. Resolve it before requesting removal.');
      const id=randomUUID();
      query('INSERT INTO host_removal(id,host,hostname,requested) VALUES(?,?,?,?)').run(id,host.id,host.name,now);
      const channels=query('SELECT channel FROM schedule_runner WHERE host=? ORDER BY channel').all(host.id);
      for (const {channel} of channels) {
        query("INSERT INTO host_removal_channel(removal_id,channel,state,updated) VALUES(?,?,'waiting',?)").run(id,channel,now);
      }
      query('DELETE FROM agent_enrollment WHERE host=?').run(host.id);
      query("UPDATE schedule_result SET state='cancelled',finished=? WHERE host=? AND state='waiting'").run(now,host.id);
      if (!channels.length) finalizeRemoval({id,host:host.id,hostname:host.name},now);
      return {id,finished:channels.length?null:now};
    });
  }

  function forceRemoval(body, now) {
    return transaction(()=>{
      const request=query('SELECT * FROM host_removal WHERE host=?').get(text(body.host,80));
      requireValue(request && body.confirmed===true && body.removalId===request.id,
        'Open the pending removal and confirm that the host should be removed without agent confirmation.');
      if (request.finished!==null) return {finished:request.finished};
      requireValue(!blocking(request.host),'This host has running or unconfirmed maintenance. Resolve it before forcing removal.');
      query(`UPDATE schedule_result SET state='cancelled',finished=?,reservation=NULL,reservation_expires=NULL
        WHERE host=? AND state='waiting'`).run(now,request.host);
      query(`UPDATE host_removal_channel SET state='abandoned',detail='Agent cleanup not confirmed',updated=?
        WHERE removal_id=? AND state<>'done'`).run(now,request.id);
      finalizeRemoval(request,now,true);
      return {finished:now};
    });
  }

  function confirmLocalRemoval(body, now) {
    return transaction(()=>{
      const request=query('SELECT * FROM host_removal WHERE host=?').get(text(body.host,80));
      requireValue(request && body.confirmed===true,'Select a pending host removal and confirm local cleanup.');
      const channelId=text(body.channel,30);
      const channel=query('SELECT state FROM host_removal_channel WHERE removal_id=? AND channel=?')
        .get(request.id,channelId);
      requireValue(channel && ['waiting','upgrade','sent','failed','done'].includes(channel.state),
        'Only a pending removal can be confirmed manually.');
      if (request.finished || channel.state==='done') return {finished:request.finished};
      requireValue(!blocking(request.host),'This host has running or unconfirmed maintenance.');
      query("UPDATE host_removal_channel SET state='done',detail='Confirmed by administrator',updated=? WHERE removal_id=? AND channel=?")
        .run(now,request.id,channelId);
      const pending=query("SELECT 1 FROM host_removal_channel WHERE removal_id=? AND state<>'done' LIMIT 1").get(request.id);
      if (!pending) finalizeRemoval(request,now);
      return {finished:pending?null:now};
    });
  }

  function removalPoll(runner, now, body, request) {
    requireValue(body.removalResult===undefined,'Local cleanup requires administrator confirmation.',403);
    return {job:null};
  }

  function removalList() {
    return query(`SELECT r.id,r.host,r.hostname,r.requested,r.finished,c.channel,c.state,c.detail,c.updated
      FROM host_removal r LEFT JOIN host_removal_channel c ON c.removal_id=r.id
      WHERE r.finished IS NULL ORDER BY r.requested DESC,c.channel`).all();
  }

  function planValues(body, now, existing, immediate = false) {
    const candidates = hosts();
    const distros = body.distribution ? inventory.distributionByHost() : null;
    const inDistribution = host => !distros || (distros.get(host.id) ?? 'Unknown')===body.distribution;
    const name = text(body.name, 160);
    const action = body.action, wall = body.wall, repeat = body.repeat;
    const window = body.window, parallel = body.parallel, hostDelay = body.hostDelay ?? existing?.host_delay_minutes ?? 0;
    requireValue(name && operations.includes(action), 'Enter a job name and action.');
    const needsStart = !existing || existing.next_due !== null || body.reschedule === true;
    const first = immediate ? now : needsStart && typeof wall === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(wall) ? wallToInstant(wall) : null;
    requireValue(immediate || !needsStart || first !== null && first > now, 'Enter a valid future start time in '+timeZone+'.');
    requireValue(['once','daily','weekly'].includes(repeat), 'Select a valid recurrence.');
    requireValue(Number.isInteger(window) && window >= 5 && window <= 720, 'The start window must be 5–720 minutes.');
    requireValue(Number.isInteger(parallel) && parallel >= 1 && parallel <= 100, 'The concurrency limit must be 1–100.');
    requireValue(Number.isInteger(hostDelay) && hostDelay >= 0 && hostDelay <= 1440, 'Host start delay must be between 0 and 1,440 minutes.');
    const packages = packageSelection(action, body.packages);
    requireValue(['reboot','trivy'].includes(action) || packages.length || body.all === true, 'Enter packages or KBs, or confirm that all available updates should be installed.');
    requireValue(action !== 'reboot' || !needsStart || body.confirmReboot === true, 'Confirm that the job may restart the hosts.');
    const excluded = new Set(query('SELECT host FROM host_removal').all().map(row=>row.host));
    let targets;
    if (body.scope === 'selected' && Array.isArray(body.targets)) {
      const selected = new Set(body.targets);
      targets = candidates.filter(h => selected.has(h.id));
      requireValue(targets.every(inDistribution), 'A selected host no longer matches the distribution.');
      requireValue(targets.length === selected.size, 'One of the hosts is no longer in the inventory.');
    } else if (body.scope === 'group') {
      requireValue(typeof body.group === 'string' && body.group.length && typeof body.site === 'string' && typeof body.env === 'string',
        'Select a host group and valid environment filters.');
      targets = candidates.filter(h => inDistribution(h) && h.group === body.group && (!body.site || h.site === body.site) && (!body.env || h.env === body.env) &&
        (action === 'reboot' || h.os === (['linux','trivy'].includes(action) ? 'Linux' : 'Windows')) && !excluded.has(h.id));
    } else throw new InputError('Select individual hosts or a host group.');
    requireValue(!targets.some(target=>excluded.has(target.id)), 'A target host is being removed. Exclude it from this schedule.');
    requireValue(targets.length && targets.length <= 10000, 'Select between 1 and 10,000 hosts.');
    requireValue(action === 'reboot' || targets.every(h => h.os === (['linux','trivy'].includes(action) ? 'Linux' : 'Windows')),
      'The selected hosts do not match the operating system for this action.');
    const snapshot = targets.map(h => ({ id:h.id, name:h.name, channel:channelFor(action,h) }));
    for(const target of snapshot){
      const denied=deniedPermission(target.id,target.channel,action,packages,now);
      if(denied)throw new InputError(target.name+': '+localResultMessages[denied]+' Review Agent status → Permissions.',409);
    }
    const pilots=body.pilots ?? [];
    requireValue(Array.isArray(pilots) && pilots.every(id=>targets.some(h=>h.id===id)) &&
      (!pilots.length || (patchChannels.includes(action) && pilots.length<targets.length && !body.dynamic)), 'Select pilot hosts within a fixed rollout and leave at least one production host.');
    requireValue(!body.dynamic || (body.scope==='group' && repeat!=='once'),'Dynamic membership requires a recurring group schedule.');
    const membership=body.dynamic?JSON.stringify({group:body.group,site:body.site,env:body.env,distribution:body.distribution || ''}):null;
    return [membership,JSON.stringify([...new Set(pilots)]),name,action,JSON.stringify(packages),JSON.stringify(snapshot),needsStart ? wall : existing.wall,
      repeat,window,parallel,hostDelay,needsStart ? first : null];
  }

  /** What a schedule is approved for. Nothing becomes wider by itself: an answer without this field (a page or a
   *  program from before) is for exact versions, and an edit without it keeps what the schedule had. */
  function planIntent(body, action, packages, current) {
    if (!patchChannels.includes(action)) { requireValue(body.intent===undefined || body.intent==='none', 'This action installs no packages.'); return 'none'; }
    const named=JSON.parse(packages).length>0, same=current?.action===action && (JSON.parse(current.packages).length>0)===named;
    const intent=body.intent ?? (!named ? 'all' : same ? current.intent : 'exact');
    requireValue(named ? ['latest','exact'].includes(intent) : intent==='all', named ?
      'Choose the latest allowed version or exact versions for the named packages.' : 'Without packages the only choice is to install all available updates. Confirm that, or name the packages.');
    return intent;
  }
  const withVersions=(targets,versions)=>JSON.stringify(JSON.parse(targets).map(t=>versions.get(t.id)?.version?{...t,...versions.get(t.id)}:t));
  /** versions: by host, for an order that was placed on one offered version of one package. "exact": the agent
   *  of the host installs this version or nothing. */
  /** The places in the queue of each host. A running job that can come back because the package manager was busy
   *  keeps its place until it has ended: so its return never needs a new one, and nobody else has taken it. That
   *  holds whatever the number of retries is set to, because the setting can change while the job runs. A host with
   *  more jobs than places (from a version without the limit) keeps them all and gets no new one until it is below. */
  const queuePlaces=()=>new Map(query(`SELECT q.host,sum(q.state='waiting') AS waiting,sum(q.state='running') AS kept
    FROM schedule_result q JOIN schedule_run r ON r.id=q.run_id WHERE q.channel<>'trivy'
      AND (q.state='waiting' OR q.state='running' AND q.retry_protocol=1 AND r.action<>'reboot') GROUP BY q.host`).all()
    .map(row=>[row.host,{waiting:row.waiting,kept:row.kept,used:row.waiting+row.kept}]));
  function addPlan(body, now, immediate = false, versions = new Map()) {
    const fields = planValues(body,now,undefined,immediate);
    fields[5]=withVersions(fields[5],versions);
    const intent=planIntent(body,fields[3],fields[4]);
    if (body.action!=='trivy') {
      const places=queuePlaces(), target=JSON.parse(fields[5]).find(item=>places.get(item.id)?.used>=queueLimit);
      if (target) throw new InputError(target.name+' already has '+places.get(target.id).waiting+' waiting jobs'+
        (places.get(target.id).kept?' and one running that may have to wait again':'')+'. The limit is '+queueLimit+'. Wait for them or cancel some first.',409);
    }
    const id = randomUUID();
    query('INSERT INTO schedule_plan (id,membership,pilots,name,action,packages,targets,wall,repeat,window_minutes,parallel,host_delay_minutes,next_due,intent) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
      .run(id,...fields,intent);
    const warning = immediate ? undefined : dstNotice(body.wall);
    return warning ? { id, warning } : { id };
  }

  function planPatch(body, now) {
    const {channel, package:packageId, when, selected, requestId} = body;
    const distribution = text(body.distribution,120);
    requireValue(patchChannels.includes(channel) && isPatchPackage(channel,packageId), 'The patch has no unambiguous package ID.');
    requireValue(when === 'now' || when === 'scheduled', 'Choose an immediate or scheduled start.');
    requireValue(typeof requestId === 'string' && /^[a-f0-9-]{36}$/.test(requestId), 'Invalid job ID.');
    requireValue(Array.isArray(selected) && selected.length > 0 && selected.length <= 10000 &&
      selected.every(item=>typeof item?.host === 'string' && typeof item?.version === 'string'), 'Select at least one host.');
    requireValue(selected.every(item=>/^[a-f0-9]{64}$/.test(item.candidate)), 'The selection does not say which offer it is for. Reload the page, review the patch and order it again.');
    const expected = new Map(selected.map(item=>[item.host,body.intent === 'latest' ? item.candidate : item.version+' '+item.candidate]));
    requireValue(expected.size===selected.length, 'The same host was selected more than once.');
    const intent = body.intent ?? 'exact';
    requireValue(intent === 'latest' || intent === 'exact', 'Choose the latest allowed version or the exact version.');
    const latest = intent === 'latest';
    const fingerprint = digest(JSON.stringify([channel,packageId,when,body.wall,body.parallel,...(distribution ? [distribution] : []),...(latest ? [intent] : []),
      [...expected].sort(([a],[b])=>a.localeCompare(b))])).toString('hex');
    return transaction(() => {
      const earlier = query('SELECT fingerprint,plan_id FROM patch_management_request WHERE id=?').get(requestId);
      if (earlier) {
        if (earlier.fingerprint !== fingerprint) throw new InputError('The job has already been submitted. Reopen the patch to schedule another job.',409);
        return {id:earlier.plan_id};
      }
      const offers = patches.selected(channel,packageId,[...expected.keys()],distribution);
      if (offers.length !== expected.size || offers.some(item=>latest ? !item.latestId : !item.selectable)) {
        throw new InputError('A patch report or agent registration has changed. Reload the patch list and select the hosts again.',409);
      }
      // The offers of the page against those of the inventory now. One that differs stops the whole order.
      // For the latest version only the package, its architectures and its source have to be the same.
      const changed = offers.filter(item=>(latest ? item.latestId : item.version+' '+item.candidateId)!==expected.get(item.host));
      if (changed.length) throw new InputError('The offer has changed since this page was loaded, on '+changed.slice(0,3).map(item=>item.name).join(', ')+
        (changed.length>3?' and '+(changed.length-3)+' more':'')+'. Nothing was ordered. Reload the patch list, review the patch and order it again.',409);
      const immediate = when==='now', versions=new Map(offers.map(item=>[item.host,{version:latest ? ops.latestOffer(item.host,channel,packageId).terms : ops.version(item.host,channel,packageId,item.exact),exact:item.exact}]));
      const plan = addPlan({
        name:packageId,action:channel,packages:packageId,scope:'selected',targets:[...expected.keys()],
        wall:immediate?wallTime(now):body.wall,repeat:'once',window:60,parallel:body.parallel,intent
      },now,immediate,versions);
      query('INSERT INTO patch_management_request (id,fingerprint,plan_id) VALUES (?,?,?)').run(requestId,fingerprint,plan.id);
      return plan;
    });
  }

  function editPlan(body, now) {
    return transaction(() => {
      const current = existingPlan(body.id);
      requireRevision(current,body.revision);
      const fields = planValues(body,now,current), intent = planIntent(body,fields[3],fields[4],current);
      if (fields.at(-1)!==null && query('SELECT 1 FROM schedule_run WHERE plan_id=? AND due=?').get(current.id,fields.at(-1)))
        throw new InputError('This schedule already ran at that time. Choose a different start.',409);
      // The order stays for the versions that were chosen, also with another time or fewer hosts.
      if (!current.membership && intent===current.intent && fields[3]===current.action && fields[4]===current.packages)
        fields[5]=withVersions(fields[5],new Map(JSON.parse(current.targets).map(t=>[t.id,{version:t.version,exact:t.exact}])));
      const cancelled = fields.at(-1) === null ? current.cancelled : 0;
      query(`UPDATE schedule_plan SET membership=?,pilots=?,name=?,action=?,packages=?,targets=?,wall=?,repeat=?,window_minutes=?,parallel=?,host_delay_minutes=?,
        next_due=?,cancelled=?,intent=?,revision=revision+1 WHERE id=?`).run(...fields,cancelled,intent,current.id);
      const warning = fields.at(-1) === null ? undefined : dstNotice(body.wall);
      return warning ? {id:current.id, warning} : {id:current.id};
    });
  }

  function endPlan(body, now, deleting) {
    return transaction(() => {
      const plan = existingPlan(body.id);
      if (deleting || body.revision !== undefined) requireRevision(plan,body.revision);
      query('UPDATE schedule_plan SET cancelled=1,deleted=?,next_due=NULL,revision=revision+1 WHERE id=?').run(deleting ? 1 : 0,plan.id);
      // End only pending gates. Already claimed jobs keep their own outcome.
      query("UPDATE pilot_gate SET state='cancelled' WHERE state='pending' AND run_id IN (SELECT id FROM schedule_run WHERE plan_id=?)").run(plan.id);
      const ended=query(`UPDATE schedule_result SET state='cancelled',finished=?,reservation=NULL,reservation_expires=NULL
        WHERE state='waiting' AND run_id IN (SELECT id FROM schedule_run WHERE plan_id=?) RETURNING host,channel,attempt_count`).all(now,plan.id);
      for (const row of ended) if (row.attempt_count) recordAgentEvent(row,now,'job cancelled',plan.name+': cancelled while it waited for the package manager. No further attempt.');
      return {ok:true};
    });
  }

  function tick(now = clock()) {
    transaction(() => {
      query(`UPDATE runner_inventory SET scan_requested=NULL,scan_started_at=NULL,scan_attempt=NULL,scan_offered_at=NULL,
        scan_error=CASE WHEN scan_started_at IS NULL THEN 'The agent did not confirm the scan start within 30 minutes.'
          ELSE 'The agent did not report inventory within 30 minutes of starting the scan.' END,scan_error_at=?
        WHERE COALESCE(scan_started_at,scan_offered_at)<?`).run(now,now-30*minute);
      // An unknown scan comes from a restore by a version before 3.4.3. It changed nothing on the host and nobody can release it.
      query(`UPDATE schedule_result SET state='failed',finished=?,reservation=NULL,report=?
        WHERE rowid IN (${resultsIn('running','unknown')}) AND channel='trivy' AND NOT EXISTS (
          SELECT 1 FROM trivy_scan s WHERE s.host=schedule_result.host AND s.lease=schedule_result.reservation AND s.expires>?
        )`).run(now,JSON.stringify({message:'Trivy scan expired before a result was received.'}),now);
      const interrupted=query(`UPDATE schedule_result SET state='unknown',finished=?,report=?
        WHERE rowid IN (${resultsIn('running')}) AND channel<>'trivy' AND started<? RETURNING host,channel`)
        .all(now,JSON.stringify({message:'The agent provided no final result within 12 hours. Check the host before rescheduling.'}),now-12*60*minute);
      for (const row of interrupted) {
        queueInventory(row.host,row.channel,now);
      }
      for (const row of query(`SELECT q.run_id,q.host,q.channel,q.attempt_count,q.first_busy_at,q.last_busy_at,r.deadline,r.name
        FROM schedule_result q JOIN schedule_run r ON r.id=q.run_id WHERE q.state='waiting' AND q.first_busy_at IS NOT NULL`).all())
        if (row.attempt_count>=allowedAttempts() || retryEnd(row)<=now) endRetry(row,now,row.attempt_count>=allowedAttempts() ? '' : missedRetry(row,now));
      query(`UPDATE schedule_result SET state='missed',finished=? WHERE rowid IN (${resultsIn('waiting')}) AND run_id IN (SELECT id FROM schedule_run WHERE deadline <= ?)
        AND (host IN (SELECT p.host FROM schedule_pilot p WHERE p.run_id=schedule_result.run_id) OR NOT EXISTS (SELECT 1 FROM pilot_gate g WHERE g.run_id=schedule_result.run_id AND g.state='pending'))`).run(now,now);
      reviewPilots(now); // ends what still waited for a pilot, with the reason
      const due = query('SELECT * FROM schedule_plan WHERE cancelled=0 AND deleted=0 AND next_due <= ? ORDER BY next_due,rowid').all(now);
      if (!due.length) return;
      const excluded=new Set(query('SELECT host FROM host_removal').all().map(row=>row.host));
      const activeHosts=new Set(hosts().map(host=>host.id).filter(id=>!excluded.has(id)));
      // The limit holds for whatever makes the job: an order can be checked when it is made, a recurring schedule or
      // a group cannot.
      const queued=new Map([...queuePlaces()].map(([host,places])=>[host,places.used]));
      for (const plan of due) {
        const targets=planTargets(plan).filter(target=>activeHosts.has(target.id));
        query('UPDATE schedule_plan SET next_due=?,revision=revision+1 WHERE id=?')
          .run(plan.repeat === 'once' ? null : nextDue(plan.wall,plan.repeat,now),plan.id);
        const pilots=JSON.parse(plan.pilots);
        const pilotMissing=pilots.some(id=>!targets.some(target=>target.id===id));
        const starts = [plan.next_due];
        const duration = plan.window_minutes*minute;
        if (plan.repeat!=='once' && plan.next_due+duration<=now) {
          const openStart = nextDue(plan.wall,plan.repeat,now-duration);
          if (openStart>plan.next_due && openStart<=now) starts.push(openStart);
        }
        const insert = query('INSERT INTO schedule_result (run_id,host,hostname,channel,state,finished,target_order) VALUES (?,?,?,?,?,?,?)');
        for (const dueAt of starts) {
          // An old saved start may already exist after a clock rollback.
          if (query('SELECT 1 FROM schedule_run WHERE plan_id=? AND due=?').get(plan.id,dueAt)) continue;
          const run = randomUUID(), deadline = dueAt+duration;
          query('INSERT INTO schedule_run (id,plan_id,due,deadline,name,action,packages,parallel,host_delay_minutes,intent) VALUES (?,?,?,?,?,?,?,?,?,?)')
            .run(run,plan.id,dueAt,deadline,plan.name,plan.action,plan.packages,plan.parallel,plan.host_delay_minutes,plan.intent);
          // A run without results is the record of a start for which no host was left. The page shows it as skipped.
          if (pilots.length) query('INSERT INTO pilot_gate VALUES(?,?)').run(run,'pending');
          const orderedTargets=[...targets.filter(target=>pilots.includes(target.id)),...targets.filter(target=>!pilots.includes(target.id))];
          for (const [targetOrder,target] of orderedTargets.entries()) {
            const uninstalled=!!query('SELECT 1 FROM agent_uninstalled WHERE host=? AND channel=?').get(target.id,target.channel);
            const full=target.channel!=='trivy' && (queued.get(target.id) ?? 0)>=queueLimit;
            const state=pilotMissing?'action':uninstalled?'cancelled':deadline<=now?'missed':full?'action':'waiting';
            if (state==='waiting' && target.channel!=='trivy') queued.set(target.id,(queued.get(target.id) ?? 0)+1);
            insert.run(run,target.id,target.name,target.channel,state,state==='waiting'?null:now,targetOrder);
            if (target.version && state==='waiting') ops.remember(target.id,run,{[JSON.parse(plan.packages)[0]]:target.version},target.exact===true);
            if(uninstalled&&!pilotMissing) query('UPDATE schedule_result SET report=? WHERE run_id=? AND host=?')
              .run(JSON.stringify({message:'Agent locally uninstalled; no maintenance dispatched.'}),run,target.id);
            if (pilots.includes(target.id)) query('INSERT INTO schedule_pilot VALUES(?,?)').run(run,target.id);
            if (pilotMissing) query("UPDATE schedule_result SET report=? WHERE run_id=? AND host=?").run(JSON.stringify({message:'Rollout paused because a pilot host is unavailable.'}),run,target.id);
            else if (state==='action') {
              query('UPDATE schedule_result SET report=? WHERE run_id=? AND host=?').run(JSON.stringify({code:'QUEUE_LIMIT',message:localResultMessages.QUEUE_LIMIT}),run,target.id);
              recordAgentEvent({host:target.id,channel:target.channel},now,'queue full',plan.name+': not queued. '+localResultMessages.QUEUE_LIMIT);
            }
          }
          if (pilotMissing || (pilots.length && deadline<=now)) {
            pauseRollout({id:run,plan_id:plan.id},now);
            // Do not create a second, dispatchable start for a plan just paused.
            break;
          }
        }

      }
    });
  }

  // A pilot is verified when its result is good and the host proves it afterwards: a new complete inventory shows
  // exactly what the job was for as installed, nothing of it is offered any more, and nothing is open on the host.
  // Every doubt keeps the other hosts waiting; at the end of the start window it pauses the rollout.
  //
  // The whole host has to be at rest at that moment, not only this job: in every channel nothing that changes it is
  // offered, running or unverified, no agent reports a hold, and no restart is still to come. What another job did
  // meanwhile is not in an inventory that began before that job ended, so such an inventory proves nothing any more.
  // Not in the way: jobs that only wait, because they have started nothing and may themselves wait for this gate, and
  // everything that only reads (inventory, Trivy). Other hosts never count.
  function lastOther(run,pilot) {
    return query(`SELECT MAX(finished) AS at FROM schedule_result WHERE host=? AND run_id<>? AND channel<>'trivy' AND started IS NOT NULL`).get(pilot.host,run.id).at ?? 0;
  }
  const evidence=pilot=>query(`SELECT received,scan_requested,scan_attempt,scan_error_at,payload->>'$.begun' begun,payload->>'$.system.boot' boot
    FROM runner_inventory WHERE host=? AND channel=?`).get(pilot.host,pilot.channel);
  function pilotDoubt(run,pilot,now) {
    if (!['verified','installed','noop'].includes(pilot.state)) return 'its job has not ended';
    const report=JSON.parse(pilot.report ?? '{}'), seen=evidence(pilot);
    if (hostHold(pilot.host)) return 'an agent of it reports a local hold';
    if (query(`SELECT 1 FROM schedule_result WHERE host=? AND run_id<>? AND channel<>'trivy'
      AND (state IN ('running','unknown') OR (state='waiting' AND reservation_expires>?)) LIMIT 1`).get(pilot.host,run.id,now)) return 'another job of it is offered, running or not verified';
    if (!(seen?.received>pilot.finished) || !inventory.patchReady(pilot,now)) return 'there is no complete inventory from after its job';
    const other=lastOther(run,pilot);
    if (other && !(Math.min(seen.received,seen.begun ?? 0)>other)) return 'another job of it has ended since its last inventory began';
    if (report.reboot===true && !(seen.boot>pilot.finished && seen.boot<=now) || rebootRequiredHosts(pilot.host).length) return 'it has not restarted since';
    return ops.doubt(pilot,JSON.parse(run.packages),JSON.parse(pilot.excluded),report);
  }
  /** Asks for the inventory that a pilot still needs because of another job. Its own job has asked for one already. */
  function refreshPilot(run,pilot,now) {
    const seen=evidence(pilot), other=lastOther(run,pilot), last=Math.max(seen?.received ?? 0,seen?.scan_error_at ?? 0);
    if (!other || occupied(pilot.host,now) || !seen || seen.scan_requested!==null || seen.scan_attempt!==null || Math.min(seen.received,seen.begun ?? 0)>other) return;
    if (last<=other || now-last>=5*minute || seen.begun<=other && seen.received>other) queueInventory(pilot.host,pilot.channel,now);
  }
  const pilotEnds={failed:'failed',action:'needs action',unknown:'has an outcome that nobody has verified',missed:'missed its start window',cancelled:'was cancelled'};
  const pilotsOf=run=>query(`SELECT q.host,q.hostname,q.channel,q.state,q.finished,q.report,q.excluded,q.run_id,r.intent FROM schedule_pilot p
    JOIN schedule_result q ON q.run_id=p.run_id AND q.host=p.host JOIN schedule_run r ON r.id=p.run_id WHERE p.run_id=? ORDER BY q.target_order`).all(run);
  function pauseRollout(run,now,why) {
    query("UPDATE pilot_gate SET state='paused' WHERE run_id=?").run(run.id);
    query("UPDATE schedule_plan SET cancelled=1,next_due=NULL,revision=revision+1 WHERE id=? AND deleted=0").run(run.plan_id);
    query("UPDATE schedule_result SET state='action',finished=?,reservation=NULL,reservation_expires=NULL,report=? WHERE run_id=? AND state='waiting'")
      .run(now,JSON.stringify({message:'Rollout paused. '+(why?why+' ':'')+'Review pilot results and schedule a new start.'}),run.id);
  }
  function reviewPilots(now) {
    for (const run of query("SELECT r.* FROM pilot_gate g JOIN schedule_run r ON r.id=g.run_id WHERE g.state='pending'").all()) {
      const pilots=pilotsOf(run.id), late=run.deadline<=now;
      const bad=pilots.find(pilot=>Object.hasOwn(pilotEnds,pilot.state));
      if (bad) { pauseRollout(run,now,'The job of pilot host '+bad.hostname+' '+pilotEnds[bad.state]+'.'); continue; }
      const open=pilots.map(pilot=>({pilot,why:pilotDoubt(run,pilot,now)})).find(({why})=>why);
      if (!late) for (const pilot of pilots) refreshPilot(run,pilot,now);
      if (late) pauseRollout(run,now,open?'Pilot host '+open.pilot.hostname+' was not verified before the start window closed: '+open.why+'.':'The start window closed.');
      else if (pilots.length && !open) {
        query("UPDATE pilot_gate SET state='released' WHERE run_id=?").run(run.id);
        for (const pilot of pilots) recordAgentEvent(pilot,now,'pilot verified',run.name+': the inventory after the job shows what it was for. The other hosts of the run can start.');
      }
    }
  }

  // --- One queue per host ---------------------------------------------------------------------------
  //
  // All changing jobs of a host share one queue over its channels (Linux, Windows Update, WinGet, restart),
  // the oldest first; equal times keep the order in which the server created the runs. Trivy only reads and
  // has its own. At most one job of a host is reserved or running. Which job may pass another:
  //   - A job held by a gate of its own (pilot, delay between hosts, parallel limit, an agent without contact
  //     or with a local hold, missing inventory of another channel) lets later jobs of the host pass.
  //   - A job that waits for the package manager keeps its place until it is retried or ended, and so does
  //     the next job during the pause that Guard needs between two admissions of a channel.
  // When an earlier host of the run had its turn, for the delay between hosts: when it first claimed the job, or
  // when the job ended there without a claim (denied, cancelled, no update). A host that still waits has not had it.
  const turn="COALESCE(e.first_claimed,e.started,CASE WHEN e.state<>'waiting' THEN e.finished END)";
  function waitingJobs(host,now,scan) {
    return query(`SELECT r.plan_id,r.name,r.action,r.packages,r.intent,r.deadline,r.parallel,q.run_id,q.host,q.channel,q.retry_protocol,
        q.active_attempt_id,q.attempt_count,q.first_busy_at,q.last_busy_at,q.next_eligible_at,q.excluded,q.reservation_expires,
        CASE WHEN r.host_delay_minutes=0 OR q.target_order=0 THEN 0 ELSE (
          SELECT CASE WHEN count(*)>count(${turn}) THEN ${Number.MAX_SAFE_INTEGER}
            ELSE MAX(${turn})+r.host_delay_minutes*60000 END
          FROM schedule_result e WHERE e.run_id=q.run_id AND e.target_order<q.target_order) END AS after,
        EXISTS(SELECT 1 FROM pilot_gate g WHERE g.run_id=r.id AND g.state<>'released')
          AND NOT EXISTS(SELECT 1 FROM schedule_pilot p WHERE p.run_id=r.id AND p.host=q.host) AS pilot,
        (SELECT count(*) FROM schedule_result a WHERE a.run_id=q.run_id
          AND (a.state IN ('running','unknown') OR (a.state='waiting' AND a.reservation_expires>?))) AS active
      FROM schedule_result q JOIN schedule_run r ON r.id=q.run_id
      WHERE q.host=? AND q.state='waiting' AND (q.channel='trivy')=? AND r.deadline>?
      ORDER BY r.due,r.rowid`).all(now,host,Number(scan),now);
  }
  // One local hold stops every change on the host, in both Windows channels: nobody has verified what is
  // installed, or a restart may still come. Reading goes on.
  const hostHold = host => Boolean(query('SELECT 1 FROM schedule_runner WHERE host=? AND local_hold IS NOT NULL LIMIT 1').get(host));
  const occupied = (host,now) => Boolean(query(`SELECT 1 FROM schedule_result WHERE host=?
    AND (state IN ('running','unknown') OR (state='waiting' AND reservation_expires>?)) LIMIT 1`).get(host,now));
  // Guard admits one job per channel and minute of the host clock. A report comes after its admission, so
  // 65 seconds after the last report the next admission falls in another minute. Claimed jobs of both
  // protocols count, also those that ended before Guard was asked.
  function guardFree(host,channel) {
    const last=query(`SELECT MAX(at) AS at FROM (
      SELECT MAX(finished_at) AS at FROM schedule_attempt WHERE host=?1 AND channel=?2 AND claimed_at IS NOT NULL
      UNION ALL SELECT MAX(finished) FROM schedule_result WHERE host=?1 AND channel=?2 AND started IS NOT NULL AND retry_protocol=0)`).get(host,channel).at;
    return last===null ? 0 : last+busyPolicy.guardPause;
  }
  function held(row,now,own,capable) {
    if (row.pilot) return 'pilot';
    if (row.after>now) return 'delay';
    if (row.active>=row.parallel) return 'parallel';
    if (row.channel==='trivy') return null;
    if (hostHold(row.host)) return 'hold';
    if (row.next_eligible_at>now) return 'busy';
    if (guardFree(row.host,row.channel)>now) return 'pause';
    if (own) return row.retry_protocol===1 && !capable ? 'agent' : null;
    const agent=query('SELECT last_seen,job_attempts FROM schedule_runner WHERE host=? AND channel=?').get(row.host,row.channel);
    if (!agent?.last_seen || now-agent.last_seen>contactFresh) return 'contact';
    if (row.retry_protocol===1 && !agent.job_attempts) return 'agent';
    return patchChannels.includes(row.action) && !currentInventory(row,now) ? 'inventory' : null;
  }
  const keepsPlace = (row,why) => row.first_busy_at!==null || why==='pause';
  function nextJob(host,channel,now,capable=false) {
    const scan=channel==='trivy';
    if (!ops.permitted(host,now,scan) || occupied(host,now)) return null;
    for (const row of waitingJobs(host,now,scan)) {
      const own=row.channel===channel, why=held(row,now,own,capable);
      if (own && !why) return row;
      if (!why || keepsPlace(row,why)) return null;
    }
    return null;
  }
  function pilotWait(row,now) {
    const run={id:row.run_id,packages:row.packages};
    const open=pilotsOf(row.run_id).map(pilot=>({pilot,why:pilotDoubt(run,pilot,now)})).find(({why})=>why);
    return open ? 'Pilot host '+open.pilot.hostname+': '+open.why+'.' : undefined;
  }
  function delayWait(row) {
    const first=query(`SELECT e.hostname FROM schedule_result e JOIN schedule_result q ON q.run_id=e.run_id AND q.host=?
      WHERE e.run_id=? AND e.target_order<q.target_order AND e.state='waiting' AND e.first_claimed IS NULL ORDER BY e.target_order LIMIT 1`).get(row.host,row.run_id);
    return first ? first.hostname+' has not started yet.' : undefined;
  }
  /** Why each waiting job of a host waits, by the same rules as nextJob. For the pages only. */
  function waitReasons(host,now,places) {
    const reasons=new Map(), busy=occupied(host,now), open=ops.permitted(host,now);
    const full=places?.used>=queueLimit ? {waiting:places.waiting,limit:queueLimit,over:places.used>queueLimit} : undefined;
    let position=0, first=null;
    for (const row of waitingJobs(host,now,false)) {
      const why=held(row,now,false), queued=!why || keepsPlace(row,why);
      const denied=deniedPermission(host,row.channel,row.action,JSON.parse(row.packages),now);
      const gate=['pilot','delay','parallel','busy'].includes(why);
      const reason=row.reservation_expires>now ? 'offered' : gate ? why : busy ? 'blocked' : queued && first ? 'queue' :
        !open ? 'window' : denied ? 'permission' : why ?? (row.first_busy_at!==null && !currentInventory(row,now) ? 'inventory' : 'ready');
      reasons.set(row.run_id,{reason,full,position:queued?++position:undefined,
        behind:reason==='queue'?first:undefined, code:reason==='permission'?denied:undefined,
        detail:reason==='pilot'?pilotWait(row,now):reason==='delay'&&row.after===Number.MAX_SAFE_INTEGER?delayWait(row):undefined,
        until:reason==='delay'?(row.after===Number.MAX_SAFE_INTEGER?undefined:row.after):reason==='pause'?guardFree(host,row.channel):undefined});
      if (queued) first??=row.name;
    }
    return reasons;
  }

  // --- Attempts (agent protocol 1 with jobAttemptsV1) -------------------------------------------------
  //
  // An agent that can prove that a refused job started nothing gets a new job ID for every attempt. Guard
  // consumes each ID once, so a retry needs a new admission, with everything that this checks on the host.
  // The attempt belongs to one run, host, channel and reservation. Only the server decides about the next.
  const allowedAttempts=()=>{
    const retries=ops.settings().busyRetries;
    return 1+(Number.isInteger(retries) && retries>=0 ? Math.min(retries,busyPolicy.attempts-1) : 0);
  };
  const retryEnd=row=>Math.min(row.deadline,row.first_busy_at+busyPolicy.budget);
  // A retry needs an inventory from after the busy result: the other operation may have changed packages.
  function currentInventory(row,now) {
    if (!inventory.patchReady(row,now)) return false;
    return row.first_busy_at===null || query('SELECT received FROM runner_inventory WHERE host=? AND channel=?').get(row.host,row.channel).received>row.last_busy_at;
  }
  // What a job of named packages may install. Installing everything is an order for whatever the host offers
  // when it starts, so it has no versions. For named packages:
  //   - an order for an offered version (Patches) is for that version, from the order to the installation;
  //   - an order that only names packages (Schedule) is bound once for each run and host, to what the host offers
  //     when the run is offered to it for the first time. The next run of the schedule is bound for itself.
  // From then on both are the same, from the first attempt to the last. Only a job for an agent older than 3.4.1
  // can go out without versions, once: that agent decides alone what it installs, and it gets no retry.
  function versionsHold(row) {
    const packages=JSON.parse(row.packages);
    if (!packages.length || !patchChannels.includes(row.action)) return 'same';
    if (row.attempt_count===0 && !ops.expected(row.host,row.run_id)) return 'same';
    return ops.compare(row,row.run_id,packages,row.intent);
  }
  const versionList=row=>Object.entries(ops.expected(row.host,row.run_id)??{}).map(([id,v])=>id+' '+(row.channel==='linux'?
    v.split('\n').map((line,i)=>i?line.split('\t')[1]:line).filter(Boolean).join(', '):v.replaceAll('\n',', '))).join('; ').slice(0,600);
  /** Requests that inventory when a retry is due. After a scan that did not help, again after five minutes. */
  function refreshForRetry(runner,now) {
    const row=query(`SELECT q.host,q.channel,q.first_busy_at,q.last_busy_at,i.received,i.scan_error_at,i.scan_requested,i.scan_attempt
      FROM schedule_result q LEFT JOIN runner_inventory i ON i.host=q.host AND i.channel=q.channel
      WHERE q.host=? AND q.channel=? AND q.state='waiting' AND q.next_eligible_at<=? LIMIT 1`).get(runner.host,runner.channel,now);
    // The same question as for an offer and a claim: whatever does not allow those needs another scan.
    if (!row || row.scan_requested!==null || row.scan_attempt!==null || currentInventory(row,now)) return;
    const last=Math.max(row.received ?? 0,row.scan_error_at ?? 0);
    if (last<=row.last_busy_at || now-last>=5*minute) queueInventory(runner.host,runner.channel,now);
  }
  function exclusions(host,action,now) {
    const group=hosts().find(h=>h.id===host)?.group ?? '';
    // KB numbers are case-insensitive on input but delivered upper-case: Guard and the agents
    // apply one case-sensitive grammar (3.3.0, N-06).
    return query('SELECT package FROM patch_exception WHERE channel=? AND host_group=? AND expires>? ORDER BY package').all(action,group,now)
      .map(row=>action==='windows-update'?row.package.toUpperCase():row.package);
  }
  function endTarget(runId,host,state,now,report) {
    query(`UPDATE schedule_result SET state=?,finished=?,reservation=NULL,reservation_expires=NULL,next_eligible_at=NULL,report=?
      WHERE run_id=? AND host=?`).run(state,now,JSON.stringify(report),runId,host);
  }
  /** What kept the next attempt from starting when its time ran out. '' when that was the package manager itself. */
  function missedRetry(row,now) {
    const seen=query('SELECT last_seen FROM schedule_runner WHERE host=? AND channel=?').get(row.host,row.channel)?.last_seen;
    return !seen || now-seen>contactFresh ? 'the agent was not in contact' : hostHold(row.host) ? 'an agent of the host reports a local hold' :
      !ops.permitted(row.host,now) ? 'no maintenance window was open' : !currentInventory(row,now) ? 'the host sent no complete inventory after the busy answer' :
      occupied(row.host,now) ? 'another job of the host was offered, running or not verified' : 'the agent did not take it in time';
  }
  function endRetry(row,now,why='') {
    if (why) {
      endTarget(row.run_id,row.host,'action',now,{code:'RETRY_NOT_POSSIBLE',message:localResultMessages.RETRY_NOT_POSSIBLE+' The reason: '+why+'.'});
      return recordAgentEvent(row,now,'retries ended',row.name+': the package manager was busy in '+row.attempt_count+' attempts, and no other one could start in time: '+why+'.');
    }
    const limit=row.attempt_count>=allowedAttempts() ? 'attempts' : row.deadline<=row.first_busy_at+busyPolicy.budget ? 'start window' : 'time';
    endTarget(row.run_id,row.host,'action',now,{code:'PACKAGE_MANAGER_BUSY_TIMEOUT',message:localResultMessages.PACKAGE_MANAGER_BUSY_TIMEOUT,limit});
    recordAgentEvent(row,now,'retries ended',row.name+': the package manager was busy in '+row.attempt_count+' of at most '+allowedAttempts()+' attempts. No further attempt.');
  }
  function offerAttempt(row,now,excluded) {
    const reservation=randomBytes(16).toString('hex'), hash=digest(reservation);
    let id=row.active_attempt_id;
    // An attempt that was never claimed keeps its ID and gets a new reservation; a claimed ID is never offered again.
    if (!id || !query("UPDATE schedule_attempt SET reservation=?,offered_at=? WHERE attempt_id=? AND status='offered'").run(hash,now,id).changes) {
      id=randomUUID();
      query(`INSERT INTO schedule_attempt(attempt_id,run_id,host,channel,sequence,status,offered_at,reservation) VALUES(?,?,?,?,?,'offered',?,?)`)
        .run(id,row.run_id,row.host,row.channel,row.attempt_count+1,now,hash);
    }
    query(`UPDATE schedule_result SET retry_protocol=1,active_attempt_id=?,reservation=NULL,reservation_expires=?,excluded=?
      WHERE run_id=? AND host=? AND state='waiting'`)
      .run(id,Math.min(now+2*minute,row.first_busy_at===null?row.deadline:retryEnd(row)),JSON.stringify(excluded),row.run_id,row.host);
    return {id,reservation,attempt:row.attempt_count+1};
  }
  /** A pilot with a job for everything: what it is for is written down when it is claimed. */
  function pilotIntent(row) {
    if (patchChannels.includes(row.action) && !JSON.parse(row.packages).length && query('SELECT 1 FROM schedule_pilot WHERE run_id=? AND host=?').get(row.run_id,row.host))
      ops.intend(row,row.run_id,JSON.parse(query('SELECT excluded FROM schedule_result WHERE run_id=? AND host=?').get(row.run_id,row.host).excluded));
  }
  function claimAttempt(runner,now,attempt,reservation) {
    const no={accepted:false};
    if (!digest(reservation).equals(attempt.reservation)) return no;
    const row=query(`SELECT q.*,r.action,r.packages,r.intent,r.deadline,r.name FROM schedule_result q JOIN schedule_run r ON r.id=q.run_id
      WHERE q.run_id=? AND q.host=? AND q.active_attempt_id=?`).get(attempt.run_id,attempt.host,attempt.attempt_id);
    if (!row) return no;
    // The reply to this very claim was lost: say it again, start nothing.
    if (attempt.status==='claimed' && row.state==='running') return {accepted:true};
    if (attempt.status!=='offered' || row.state!=='waiting' || !(row.reservation_expires>now)) return no;
    // Everything that allowed the offer has to hold now as well.
    const patch=patchChannels.includes(row.action), allowed=JSON.parse(row.excluded);
    if (row.deadline<=now || row.first_busy_at!==null && (retryEnd(row)<=now || row.attempt_count>=allowedAttempts()) ||
        hostHold(runner.host) || !ops.permitted(runner.host,now) || versionsHold(row)!=='same' || deniedPermission(runner.host,runner.channel,row.action,JSON.parse(row.packages),now) ||
        query("SELECT 1 FROM schedule_result WHERE host=? AND state IN ('running','unknown') AND channel<>'trivy' LIMIT 1").get(runner.host) ||
        patch && (!currentInventory(row,now) || inventory.due(runner,now,{}) || exclusions(runner.host,row.action,now).some(name=>!allowed.includes(name)))) {
      query("UPDATE schedule_result SET reservation_expires=NULL WHERE run_id=? AND host=? AND state='waiting'").run(row.run_id,row.host);
      return no;
    }
    query("UPDATE schedule_attempt SET status='claimed',claimed_at=? WHERE attempt_id=?").run(now,attempt.attempt_id);
    pilotIntent(row);
    query(`UPDATE schedule_result SET state='running',started=?,first_claimed=COALESCE(first_claimed,?),attempt_count=attempt_count+1,
      reservation_expires=NULL,next_eligible_at=NULL WHERE run_id=? AND host=?`).run(now,now,row.run_id,row.host);
    recordAgentEvent(runner,now,'job attempt',row.name+': attempt '+(row.attempt_count+1)+(patch?' of at most '+Math.max(allowedAttempts(),row.attempt_count+1):'')+' claimed by the agent.');
    return {accepted:true};
  }
  /** Nothing was started and the package manager is busy: wait, or end the job when no retry fits any more. */
  function deferBusy(run,attempt,now) {
    const first=run.first_busy_at ?? now;
    const delay=Math.min(busyPolicy.longestDelay,Math.round(busyPolicy.backoff[Math.min(run.attempt_count,busyPolicy.backoff.length)-1]*(1+0.1*jitter())));
    if (JSON.parse(run.packages).length && run.intent!=='latest' && ops.compare(run,run.run_id,JSON.parse(run.packages))==='unclear') {
      endTarget(run.run_id,run.host,'action',now,{code:'CANDIDATE_UNCLEAR',message:localResultMessages.CANDIDATE_UNCLEAR});
      return recordAgentEvent(run,now,'retries ended',run.name+': the package manager was busy, and no single version of an ordered package is known. No further attempt.');
    }
    const row={...run,first_busy_at:first}, next=now+Math.max(delay,busyPolicy.guardPause);
    query(`UPDATE schedule_result SET state='waiting',finished=NULL,report=NULL,reservation_expires=NULL,
      first_busy_at=?,last_busy_at=?,last_busy_code='PACKAGE_MANAGER_BUSY',next_eligible_at=? WHERE run_id=? AND host=?`)
      .run(first,now,next,run.run_id,run.host);
    if (run.attempt_count>=allowedAttempts() || next>=retryEnd(row)) return endRetry(row,now);
    recordAgentEvent(run,now,'job waits',run.name+': the package manager was busy before attempt '+run.attempt_count+' changed anything. Next attempt no earlier than '+wallTime(next).replace('T',' ')+'.');
  }

  function poll(runner, now, body) {
    tick(now);
    return transaction(() => {
      query('UPDATE schedule_runner SET last_seen=? WHERE host=? AND channel=?').run(now,runner.host,runner.channel);
      const removal=query('SELECT * FROM host_removal WHERE host=?').get(runner.host);
      if (removal) {
        if (body.claim !== undefined) return {accepted:false};
        return removalPoll(runner,now,body,removal);
      }
      if (body.claim !== undefined) return confirmReservation(runner, now, body.claim);
      // Reports are always kept. New work, also a scan that only reads, needs a host in the inventory.
      const present=()=>hosts().some(h=>h.id===runner.host);
      const hasResult=body.inventory!==undefined || body.inventoryFailure!==undefined;
      const attempt=inventoryAttempt(runner);
      if (body.inventoryStart!==undefined) {
        const accepted=Boolean(!hasResult && attempt?.scan_attempt && body.inventoryStart===attempt.scan_attempt && present());
        if (accepted) query(`UPDATE runner_inventory SET scan_started_at=COALESCE(scan_started_at,?)
          WHERE host=? AND channel=?`).run(now,runner.host,runner.channel);
        return {job:null,inventoryStartAccepted:accepted};
      }
      if (hasResult && (body.inventoryAttempt!==undefined || body.inventoryAttemptProtocol===true || attempt?.scan_attempt) &&
          (!attempt?.scan_attempt || body.inventoryAttempt!==attempt.scan_attempt || attempt.scan_started_at==null)) {
        return {job:null,inventoryAccepted:false,inventorySuperseded:true};
      }
      let inventoryAccepted, inventoryFailureRecorded;
      if (hasResult) {
        const snapshot=body.inventory===undefined ? null : normalizeInventory(body.inventory);
        if (snapshot && body.inventoryFailure===undefined) {
          inventory.save(runner,snapshot,now);
          ops.observe(runner,snapshot,now);
          recordAgentEvent(runner,now,'inventory',['Inventory: '+snapshot.updateState,...snapshot.notes].join('\n'));
          inventoryAccepted=true;
        } else {
          const failure=body.inventory===undefined ? text(body.inventoryFailure,900) : '';
          const message=failure ? 'The agent could not complete the package inventory scan: '+failure :
            'Inventory report rejected: the submitted data does not match the inventory format.';
          inventory.fail(runner,message,now);
          recordAgentEvent(runner,now,'inventory failure',message);
          inventoryAccepted=false;
          inventoryFailureRecorded=true;
        }
      }
      if (body.agentRecovery?.journalInvalid===true && runner.channel==='linux') {
        query(`UPDATE schedule_result SET state='unknown',finished=?,reservation=NULL,reservation_expires=NULL,report=?
          WHERE host=? AND channel='linux' AND state='running'`)
          .run(now,JSON.stringify({message:'The Go agent could not read its local job journal after restarting. Refresh the host inventory and verify the interrupted operation.'}),runner.host);
        queueInventory(runner.host,runner.channel,now);
      }
      const capable=body.jobAttemptsV1===true && body.reserveJob===true;
      if (!runner.local_hold) refreshForRetry(runner,now);
      if (body.agentVersion!==undefined && !hasResult && patchChannels.includes(runner.channel) && inventory.outgrown(runner)) queueInventory(runner.host,runner.channel,now);
      const inventoryFields = { inventoryDue:inventory.due(runner,now,body) && present(), inventoryAccepted, inventoryFailureRecorded, ...(body.jobAttemptsV1===true?{jobAttemptsV1:true}:{}), ...(body.jobIntentV1===true?{jobIntentV1:true}:{}) };
      // A failure-only poll can be sent by an agent that discards the reply.
      // Never hand out work or start a legacy job on that response.
      if (inventoryFailureRecorded) return {job:null,...inventoryFields};
      if (inventoryAccepted) reviewPilots(now);
      const candidate=runner.local_hold?null:nextJob(runner.host,runner.channel,now,capable);
      const patchBlocked=candidate && patchChannels.includes(candidate.action) &&
        (!currentInventory(candidate,now) || inventoryFields.inventoryDue && !inventoryAccepted);
      if (!candidate || patchBlocked) {
        if (inventoryFields.inventoryDue && !hasResult) {
          if (body.inventoryAttemptProtocol===true) inventoryFields.inventoryAttempt=offerInventory(runner,now);
          else query(`UPDATE runner_inventory SET scan_offered_at=COALESCE(scan_offered_at,?),scan_started_at=COALESCE(scan_started_at,?)
            WHERE host=? AND channel=? AND scan_requested IS NOT NULL`).run(now,now,runner.host,runner.channel);
        }
        return {job:null,...inventoryFields};
      }
      const run=candidate.run_id, patch=patchChannels.includes(candidate.action);
      // The agent and Guard start nothing after the deadline. For a retry that is also the end of its half hour, so
      // that a long preparation cannot carry the start beyond it. It is never later than the start window.
      const job={id:run,action:candidate.action,packages:JSON.parse(candidate.packages),deadline:candidate.first_busy_at===null?candidate.deadline:retryEnd(candidate)};
      const denied=deniedPermission(runner.host,runner.channel,job.action,job.packages,now);
      if(denied){
        endTarget(run,runner.host,'action',now,{code:denied,message:localResultMessages[denied]});
        return {job:null,...inventoryFields};
      }
      const exact=body.jobVersionsV1===true, intents=body.jobIntentV1===true;
      if (candidate.intent==='latest') {
        // An older agent would install whatever is offered from wherever. It never gets such a job.
        const states=intents ? ops.bindLatest(runner,job) : [];
        const code=intents ? {source:'SOURCE_CHANGED',missing:'PACKAGE_NOT_INSTALLED',held:'PACKAGE_HELD',unknown:'PACKAGE_STATUS_UNKNOWN'}[states.find(({state})=>!['offered','current'].includes(state))?.state] : 'INTENT_UNSUPPORTED';
        if (code) {
          endTarget(run,runner.host,'action',now,{code,message:localResultMessages[code],...(states.length?{outcomes:states.map(({id,state,from,to})=>({id,state,...(from?{from}:{}),...(to?{to}:{})}))}:{})});
          recordAgentEvent(runner,now,candidate.attempt_count?'retries ended':'job ended',(candidate.name+': '+localResultMessages[code]).slice(0,900));
          return {job:null,...inventoryFields};
        }
      } else if (job.packages.length && patch) {
        const open=candidate.attempt_count===0 ? ops.bind(runner,job,exact) : {missing:[],unclear:[]};
        if (exact && open.missing.length && !open.unclear.length) {
          endTarget(run,runner.host,'action',now,{message:'No update is offered for: '+open.missing.join(', ').slice(0,600)+'. A job of named packages is for all of them. Nothing was started.'});
          recordAgentEvent(runner,now,'job ended',candidate.name+': no update is offered for '+open.missing.join(', ').slice(0,600)+'.');
          return {job:null,...inventoryFields};
        }
        // An agent that takes versions gets no job without them. An older one gets a job of named packages once,
        // and never one that was bound for an agent that would have installed exactly that.
        const unclear=exact ? !ops.expected(runner.host,run) : candidate.attempt_count>0 || ops.exact(runner.host,run);
        const offers=unclear ? 'unclear' : versionsHold(candidate);
        if (offers!=='same') {
          endTarget(run,runner.host,offers==='installed'?'noop':'action',now,offers==='installed' ?
            {message:'The ordered versions were installed while the job waited. Verified by a new complete inventory. This job started nothing.'} :
            {code:offers==='unclear'?'CANDIDATE_UNCLEAR':'CANDIDATE_CHANGED',message:localResultMessages[offers==='unclear'?'CANDIDATE_UNCLEAR':'CANDIDATE_CHANGED']});
          // A pilot needs evidence strictly newer than the server-side noop, even in the same poll.
          if (offers==='installed' && query('SELECT 1 FROM schedule_pilot WHERE run_id=? AND host=?').get(run,runner.host))
            queueInventory(runner.host,runner.channel,now);
          recordAgentEvent(runner,now,candidate.attempt_count?'retries ended':'job ended',candidate.name+': '+(offers==='installed'?'already installed':offers==='unclear'?'cannot be identified':'no longer offered')+': '+versionList(candidate)+'. No further attempt.');
          return {job:null,...inventoryFields};
        }
      }
      // What was excepted at an earlier attempt stays excepted, also when the exception has ended since then.
      const excluded=patch?[...new Set([...(candidate.attempt_count>0?JSON.parse(candidate.excluded):[]),...exclusions(runner.host,job.action,now)])].sort():[];
      if (excluded.length) {
        if (!body.packageExceptions || job.packages.some(p=>excluded.some(e=>e.toLowerCase()===p.toLowerCase()))) {
          endTarget(run,runner.host,'action',now,{message:'Patch exception applies. Review the package list and agent capability.'});
          return {job:null,...inventoryFields};
        }
        job.excluded=excluded;
      }
      // The agent compares these with its own fresh scan right before it installs. They only narrow the job.
      if (exact && patch && job.packages.length) Object.assign(job,ops.order(runner.host,run,runner.channel,candidate.intent));
      if (intents && patch) job.intent=candidate.intent;
      if (capable) Object.assign(job,offerAttempt(candidate,now,excluded));
      else if (body.reserveJob === true) {
        job.reservation=randomBytes(16).toString('hex');
        query("UPDATE schedule_result SET reservation=?,reservation_expires=?,excluded=? WHERE run_id=? AND host=?")
          .run(job.reservation,Math.min(now+2*minute,job.deadline),JSON.stringify(excluded),run,runner.host);
      } else {
        query("UPDATE schedule_result SET state='running',started=?,reservation=NULL,reservation_expires=NULL,excluded=? WHERE run_id=? AND host=?")
          .run(now,JSON.stringify(excluded),run,runner.host);
        pilotIntent(candidate);
      }
      return {job,...inventoryFields};
    });
  }

  function confirmReservation(runner, now, claim) {
    const id=text(claim?.id,80), reservation=text(claim?.reservation,64);
    if (!/^[a-f0-9]{32}$/.test(reservation)) return {accepted:false};
    const attempt=query('SELECT * FROM schedule_attempt WHERE attempt_id=? AND host=? AND channel=?').get(id,runner.host,runner.channel);
    if (attempt) return claimAttempt(runner,now,attempt,reservation);
    const pending=query(`SELECT r.action,r.packages,r.intent,q.run_id,q.host,q.channel,q.attempt_count FROM schedule_result q JOIN schedule_run r ON r.id=q.run_id
      WHERE q.run_id=? AND q.host=? AND q.channel=? AND q.reservation=? AND q.state='waiting' AND q.reservation_expires>?`)
      .get(id,runner.host,runner.channel,reservation,now);
    if (pending && (!ops.permitted(runner.host,now) || pending.action!=='trivy' && hostHold(runner.host))) return {accepted:false};
    if (pending && patchChannels.includes(pending.action) &&
        (!inventory.patchReady(runner,now) || inventory.due(runner,now,{}) || versionsHold(pending)!=='same')) {
      query(`UPDATE schedule_result SET reservation=NULL,reservation_expires=NULL
        WHERE run_id=? AND host=? AND reservation=? AND state='waiting'`).run(id,runner.host,reservation);
      return {accepted:false};
    }
    const updated=query(`UPDATE schedule_result SET state='running',started=?,reservation_expires=NULL
      WHERE run_id=? AND host=? AND channel=? AND reservation=? AND state='waiting' AND reservation_expires>?`)
      .run(now,id,runner.host,runner.channel,reservation,now);
    if (updated.changes) { pilotIntent(pending); return {accepted:true}; }
    // A reply may be lost after the confirmation commits. The same journaled
    // reservation can ask again without moving or starting any other job.
    return {accepted:Boolean(query(`SELECT 1 FROM schedule_result
      WHERE run_id=? AND host=? AND channel=? AND reservation=? AND state='running'`)
      .get(id,runner.host,runner.channel,reservation))};
  }

  // The list of changes is evidence for the server. The pages show the text of the agent and how much the list holds.
  const shownReport=value=>{ const {changes,...rest}=JSON.parse(value); return changes ? {...rest,changes:{complete:changes.complete,count:changes.rows?.length}} : rest; };
  function report(runner, body, now) {
    requireValue(['installed','verified','failed','action','noop','unknown'].includes(body.state), 'Invalid run result.');
    const attempt = query('SELECT * FROM schedule_attempt WHERE attempt_id=? AND host=? AND channel=?').get(text(body.id,80),runner.host,runner.channel);
    if (attempt && !digest(text(body.reservation,64)).equals(attempt.reservation)) throw new InputError('The agent has no such job.',404);
    const id = attempt?.run_id ?? text(body.id,80);
    const run = query(`SELECT q.*,r.action,r.packages,r.intent,r.name,r.deadline,p.cancelled AS stopped FROM schedule_result q JOIN schedule_run r ON r.id=q.run_id
      JOIN schedule_plan p ON p.id=r.plan_id WHERE q.run_id=? AND q.host=?`).get(id,runner.host);
    if (!run || run.channel !== runner.channel) throw new InputError('The agent has no such job.',404);
    // A target with attempts is changed only through one of them, and only after it was claimed.
    if (attempt ? attempt.status==='offered' : run.retry_protocol===1) return {ok:true,stale:true};
    let state = body.state, code = typeof body.code==='string' && Object.hasOwn(localResultMessages,body.code) && ['action','failed','unknown'].includes(state) ? body.code : null;
    // "Busy, nothing was started" and a trace of a change exclude each other: such a report proves nothing about the host.
    const given = value => value!==undefined && value!==null && value!=='' && value!==false;
    if (attempt && code==='PACKAGE_MANAGER_BUSY' && [body.mutationStarted,body.installed,body.changes,body.outcomes,body.packageOutput,body.reboot].some(given)) { state='unknown'; code='OUTCOME_UNKNOWN'; }
    const message = code ? localResultMessages[code] : text(body.message,6000);
    requireValue(message, 'Provide result details.');
    requireValue(state !== 'verified' || run.action === 'reboot', 'Only restart jobs can report a verified restart.');
    // The output of a package manager that has run, also when the job failed. Nothing else of the host's log is taken.
    const offeredOutput = patchChannels.includes(run.action) && typeof body.packageOutput === 'string' && body.packageOutput.trim();
    const packageOutput = offeredOutput && (!code || managerCodes.has(code))
      ? body.packageOutput
        .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g,'')
        .replace(/\b[a-z][a-z0-9+.-]*:\/\/[^\s<>"']+/gi,'[URL hidden]')
        .replace(/\x1b[^\r\n]*\x07/g,'')
        .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g,'')
        .replace(/\r\n?/g,'\n')
        .replace(/\b(?:bearer|basic)\s+[a-z0-9+/=._~-]{8,}/gi,'[hidden]')
        .replace(/\b([\w.-]*(?:passw(?:or)?d|passphrase|secret|token|api[_-]?key|credential|authorization|reservation)[\w.-]*["']?\s*[:=]\s*)(?:"[^"\n]*"|'[^'\n]*'|\S+)/gi,'$1[hidden]')
        .replace(/\b[a-f0-9]{32,}\b/gi,'[hidden]').trim().slice(-16000)
      : '';
    const outcomes = patchChannels.includes(run.action) && body.outcomes ? outcomeList(body.outcomes,JSON.parse(run.packages)) : undefined;
    const detail = JSON.stringify({message,...(code?{code}:{}), installed:text(body.installed,16000), reboot:body.reboot === true,
      ...(packageOutput ? {packageOutput} : offeredOutput ? {outputWithheld:true} : {}),
      ...(patchChannels.includes(run.action) && ['installed','noop','action'].includes(state) && body.changes ? {changes:changeList(runner.channel,body.changes)} : {}), ...(outcomes ? {outcomes} : {})});
    // The one end of a job that an agent reports, with and without attempts.
    const seen = () => query('UPDATE schedule_runner SET last_seen=? WHERE host=? AND channel=?').run(now,runner.host,runner.channel);
    const finish = () => {
      endTarget(id,run.host,state,now,JSON.parse(detail));
      recordAgentEvent(runner,now,run.action==='reboot'?'restart':'installation',message);
      if (state==='unknown') queueInventory(runner.host,runner.channel,now);
    };
    if (attempt) {
      const hash = digest(JSON.stringify([state,detail,body.retryDisposition ?? null,body.mutationStarted ?? null]));
      // Sent again because the answer was lost: the same answer, and nothing happens twice.
      if (attempt.report_hash && hash.equals(attempt.report_hash)) { seen(); return {ok:true}; }
      const current = run.active_attempt_id===attempt.attempt_id;
      if (!(current && run.state==='unknown')) return transaction(()=>{
        seen();
        if (!current || attempt.status!=='claimed' || run.state!=='running') {
          const late=JSON.stringify({state,...JSON.parse(detail)});
          if (attempt.late_report!==late) {
            query('UPDATE schedule_attempt SET late_report=? WHERE attempt_id=?').run(late,attempt.attempt_id);
            recordAgentEvent(runner,now,'stale result',run.name+': another result ('+state+') for attempt '+attempt.sequence+' came after it had ended. Kept as evidence; nothing was changed.');
          }
          return {ok:true,stale:true};
        }
        // Contradictions are unknown already (above). What is left needs both statements, exactly.
        const busy = state==='action' && code==='PACKAGE_MANAGER_BUSY' && patchChannels.includes(run.action) &&
          body.retryDisposition===safeBusy && body.mutationStarted===false;
        const wait = busy && !run.stopped && !removing(run.host) && allowedAttempts()>1;
        query("UPDATE schedule_attempt SET status='finished',finished_at=?,outcome=?,code=?,report_hash=? WHERE attempt_id=?")
          .run(now,busy?'busy':state,code,hash,attempt.attempt_id);
        if (wait) { deferBusy(run,attempt,now); return {ok:true}; }
        finish();
        return {ok:true};
      });
    }
    const alreadySaved = run.state === body.state && run.report === detail;
    if (!alreadySaved && run.state === 'unknown') {
      // N-05: an unknown job is a host-wide block. A later agent result is evidence only:
      // it never changes the state, the block or the release requirements.
      return transaction(() => {
        const late = JSON.stringify({state, received:now, ...JSON.parse(detail)});
        const previous = query('SELECT late_report FROM schedule_result WHERE run_id=? AND host=?').get(id,runner.host)?.late_report;
        const same = previous && (()=>{ try { const p=JSON.parse(previous); return p.state===state && JSON.stringify({...p,received:0})===JSON.stringify({...JSON.parse(late),received:0}); } catch { return false; } })();
        if (!same) {
          query('UPDATE schedule_result SET late_report=? WHERE run_id=? AND host=? AND state=\'unknown\'').run(late,id,runner.host);
          recordAgentEvent(runner,now,'late result','Late agent result kept as evidence: '+state+'. The host stays blocked until verified release.');
        }
        seen();
        return {ok:true,late:true};
      });
    }
    if (!alreadySaved && run.state !== 'running') return {ok:true,stale:true};
    transaction(() => { if (!alreadySaved) finish(); seen(); });
    return { ok:true };
  }

  const listRunners = () => query(registeredRunners).all();

  function list(hostFilter) {
    const data = workspace();
    const excluded = new Set(query('SELECT host FROM host_removal').all().map(row=>row.host));
    const distros = inventory.distributionByHost();
    const hostInventory = data.hosts.map(({id,name,site,env,group,os,team,system})=>({id,name,site,env,group,os,team,system,distribution:distros.get(id) ?? 'Unknown',removing:excluded.has(id)}));
    const plans = query(`SELECT p.*,
      EXISTS(SELECT 1 FROM schedule_run r JOIN schedule_result q ON q.run_id=r.id WHERE r.plan_id=p.id AND q.state='waiting') AS waiting,
      EXISTS(SELECT 1 FROM schedule_run r JOIN schedule_result q ON q.run_id=r.id WHERE r.plan_id=p.id AND q.state='running') AS running
      ,(SELECT g.state FROM schedule_run r LEFT JOIN pilot_gate g ON g.run_id=r.id
        WHERE r.plan_id=p.id ORDER BY r.due DESC LIMIT 1) AS last_gate
      ,EXISTS(SELECT 1 FROM schedule_result q WHERE q.run_id=(SELECT id FROM schedule_run WHERE plan_id=p.id ORDER BY due DESC LIMIT 1)
        AND q.state IN ('action','failed','missed','unknown')) AS has_issues
      FROM schedule_plan p WHERE p.deleted=0 ORDER BY p.rowid DESC LIMIT 300`).all().map(row=>{
      const targets=planTargets(row);
      return {
      ...row,
      status:row.cancelled ? (row.last_gate==='paused'?'paused':'cancelled') :
          row.last_gate==='pending' ? 'pilot' : row.next_due !== null ? 'active' :
          row.running ? 'running' : row.waiting ? 'waiting' : row.has_issues ? 'issues' : 'finished',
      packages:JSON.parse(row.packages), targetCount:targets.length,targetIds:targets.map(t=>t.id),targetNames:targets.map(host=>host.name ?? hostInventory.find(item=>item.id===host.id)?.name), targets:undefined
      };
    });
    const runners = listRunners();
    const runs = query(`SELECT r.id,r.plan_id,r.due,r.deadline,r.name,r.action,(SELECT count(*) FROM schedule_pilot p WHERE p.run_id=r.id) AS pilotCount,(SELECT state FROM pilot_gate g WHERE g.run_id=r.id) AS gateState,(SELECT count(*) FROM schedule_result WHERE run_id=r.id) AS total,r.host_delay_minutes AS hostDelayMinutes,
      (SELECT count(*) FROM schedule_result WHERE run_id=r.id AND state='waiting') AS waiting,
      (SELECT count(*) FROM schedule_result WHERE run_id=r.id AND state='waiting' AND first_busy_at IS NOT NULL) AS retrying,
      (SELECT count(*) FROM schedule_result WHERE run_id=r.id AND state='running') AS running,
      (SELECT count(*) FROM schedule_result WHERE run_id=r.id AND state IN ('installed','verified','noop','scanned')) AS done,
      (SELECT count(*) FROM schedule_result WHERE run_id=r.id AND state IN ('failed','action','unknown','missed')) AS issues
      ,(SELECT count(*) FROM schedule_result WHERE run_id=r.id AND state='cancelled') AS cancelled
      FROM schedule_run r WHERE (? IS NULL OR EXISTS (SELECT 1 FROM schedule_result x WHERE x.run_id=r.id AND x.host=?))
      ORDER BY r.due DESC,r.rowid DESC LIMIT 80`).all(hostFilter??null,hostFilter??null);
    return { inventory:hostInventory, plans, runners, runs, serverTime:clock(), contactThresholdHours:contactThreshold(data) };
  }

  const supported=version=>['current','newer'].includes(componentStatus(version,minimumAgent));
  // Home enrollment codes are single-use, host- and channel-bound and expire after five minutes.
  function enrollmentEntry(auth, now) {
    const code = /^Bearer home-([a-f0-9]{64})$/.exec(auth ?? '')?.[1];
    if (!code) return undefined;
    const entry=query('SELECT * FROM agent_enrollment WHERE token_hash=? AND expires>?').get(digest(code),now);
    return entry?.fingerprint==='home' ? entry : undefined;
  }

  // Home installer download is read-only. Enrollment remains single-use and
  // is consumed only by /api/runner/enroll. No runtime policy is returned.
  function homePackageAuthorized(auth, channel) {
    if (!['linux','windows-update','winget'].includes(channel)) return false;
    const token=/^Bearer ([a-f0-9]{64})$/.exec(auth??'')?.[1];
    const entry=token ? query('SELECT host,channel FROM schedule_runner WHERE token_hash=?').get(digest(token))
      : enrollmentEntry(auth,clock());
    return Boolean(entry && entry.channel===channel && !removing(entry.host)
      && hosts().some(h=>h.id===entry.host && (h.os==='Linux'?channel==='linux':h.os==='Windows'&&windows.includes(channel))));
  }

  function enroll(auth, fingerprint, now, channel, certificate) {
    return transaction(()=>{
      const entry=enrollmentEntry(auth,now);
      if (!entry || entry.channel!==channel || !hosts().some(h=>h.id===entry.host && (h.os==='Linux'?entry.channel==='linux':windows.includes(entry.channel))))
        throw new InputError('Enrollment code expired, was already used, or belongs to a different device.',401);
      if(removing(entry.host))throw new InputError('Host removal pending.',409);
      const wasUninstalled=query('SELECT 1 FROM agent_uninstalled WHERE host=? AND channel=?').get(entry.host,entry.channel);
      // A replacement may provide fresh inventory to resolve an old unknown result.
      // Host-wide dispatch still blocks mutation until an administrator reconciles it.
      if(blocking(entry.host) && (!wasUninstalled || query(`SELECT 1 FROM schedule_result
        WHERE host=? AND (state='running' OR (state='unknown' AND channel<>?)) LIMIT 1`).get(entry.host,entry.channel)))
        throw new InputError('Resolve running or unconfirmed maintenance before enrollment.',409);
      const token=randomBytes(32).toString('hex');
      query('DELETE FROM agent_enrollment WHERE host=? AND channel=?').run(entry.host,entry.channel);
      query(`INSERT INTO schedule_runner(host,channel,token_hash,last_seen) VALUES(?,?,?,NULL)
        ON CONFLICT(host,channel) DO UPDATE SET token_hash=excluded.token_hash,last_seen=NULL,guard_version=NULL,agent_api=NULL,agent_version=NULL,local_hold=NULL,job_attempts=NULL`).run(entry.host,entry.channel,digest(token));
      if(wasUninstalled) {
        cancelUninstalledWaiting(entry,now);
        recordAgentEvent(entry,now,'enrolled','New local enrollment after removal.');
      }
      query('DELETE FROM runner_inventory WHERE host=? AND channel=?').run(entry.host,entry.channel);
      permissionCache.delete(permissionKey(entry));
      return {token,host:entry.host,channel:entry.channel};
    });
  }

  function cancelUninstalledWaiting(runner,now) {
    query(`UPDATE schedule_result SET state='cancelled',finished=?,reservation=NULL,reservation_expires=NULL,report=?
      WHERE host=? AND channel=? AND state='waiting'`)
      .run(now,JSON.stringify({message:'Agent locally uninstalled; queued maintenance cancelled.'}),runner.host,runner.channel);
  }

  function acknowledgeUninstall(method,body,auth,secure,now) {
    if(method!=='POST') throw new InputError('Method not allowed.',405);
    if(!secure) throw new InputError('Agent runtime operations require HTTPS.',403);
    requireValue(body && typeof body==='object' && !Array.isArray(body) &&
      Object.keys(body).length===1 && ['linux','windows-update','winget'].includes(body.channel),'Invalid removal receipt.');
    const token=/^Bearer ([a-f0-9]{64})$/.exec(auth??'')?.[1];
    return transaction(()=>{
      const runner=token && query('SELECT host,channel FROM schedule_runner WHERE token_hash=?').get(digest(token));
      if(!runner || runner.channel!==body.channel)
        throw new InputError('Invalid agent credentials.',401);
      // Existing administrative host-removal protocol must not be bypassed.
      if(removing(runner.host)) throw new InputError('Host removal pending; administrator review required.',409);
      if(!hosts().some(h=>h.id===runner.host)) throw new InputError('Invalid agent credentials.',401);
      cancelUninstalledWaiting(runner,now);
      // Never assert success of a job that lost its reporting agent.
      query(`UPDATE schedule_result SET state='unknown',finished=?,reservation=NULL,reservation_expires=NULL,report=?
        WHERE host=? AND channel=? AND state='running'`)
        .run(now,JSON.stringify({message:'Agent reported local removal before final job result. Local review required.'}),runner.host,runner.channel);
      query('INSERT INTO agent_uninstalled(host,channel,uninstalled_at) VALUES(?,?,?) ON CONFLICT(host,channel) DO UPDATE SET uninstalled_at=excluded.uninstalled_at')
        .run(runner.host,runner.channel,now);
      query('DELETE FROM schedule_runner WHERE host=? AND channel=? AND token_hash=?').run(runner.host,runner.channel,digest(token));
      // Leave any separately issued enrollment code intact: it is not the old runtime credential.
      recordAgentEvent(runner,now,'uninstalled','Authenticated agent reported completed local removal. The runtime credential was revoked.');
      permissionCache.delete(permissionKey(runner));
      return {ok:true};
    });
  }

  function api(path, method, body, auth, parameters, fingerprint = '', secure = false, principal, certificate) {
    const now = clock();
    if (path === '/api/runner/uninstall') return acknowledgeUninstall(method,body,auth,secure,now);
    if (path === '/api/runner/enroll' && method === 'POST') return enroll(auth,fingerprint,now,body.channel,certificate);
    if (path === '/api/runner/poll' || path === '/api/runner/report') {
      const token = /^Bearer ([a-f0-9]{64})$/.exec(auth ?? '')?.[1];
      const runner = token && query('SELECT host,channel,agent_version,local_hold FROM schedule_runner WHERE token_hash=?').get(digest(token));
      if (!runner) {
        throw new InputError('Invalid agent credentials.',401);
      }
      if (method !== 'POST') throw new InputError('Method not allowed.',405);
      const reported=Object.hasOwn(body,'agentVersion')?body.agentVersion:runner.agent_version;
      if(components && Object.hasOwn(body,'agentApi') && body.agentApi!==components.api)
        throw new InputError('Unsupported agent API. Check server and agent compatibility.',426);
      if(!supported(reported))throw new InputError('Agent '+minimumAgent+' or later is required. Remove the old agent locally on the host and enroll it again.',426);
      if (path.endsWith('/poll') && body.trivy!==undefined) {
        const scannerOS=runner.channel==='linux'?'Linux':centralTrivy && runner.channel==='windows-update'?'Windows':null;
        requireValue(scannerOS && hosts().some(host=>host.id===runner.host && host.os===scannerOS),
          centralTrivy ? 'A registered Linux or Windows Update agent is required.' : 'Trivy requires a registered Linux agent.');
        requireValue(!removing(runner.host),'The host is being removed.');
        if (body.trivy?.action==='claim') return transaction(()=>{
          if (maintenanceRunning(runner.host)) return {id:null};
          const job=centralTrivy && nextJob(runner.host,'trivy',now);
          const claim=trivy.claim(runner.host,now,Boolean(job));
          if (claim.id && job) {
            query("UPDATE schedule_result SET state='running',started=?,reservation=? WHERE run_id=? AND host=?")
              .run(now,claim.id,job.run_id,runner.host);
          }
          return claim;
        });
        if (centralTrivy && body.trivy?.action==='evidence') return transaction(()=>trivy.acceptEvidence(runner.host,body.trivy,now,scannerOS==='Windows'));
        if (!centralTrivy && body.trivy?.action==='report') return transaction(()=>trivy.save(runner.host,body.trivy,now));
        throw new InputError('Invalid Trivy scan operation.');
      }
      if (path.endsWith('/poll') && typeof body.agentVersion==='string' && /^\d{1,6}\.\d{1,6}\.\d{1,6}$/.test(body.agentVersion)) {
        if(body.reserveJob===true||Object.hasOwn(body,'permissions'))rememberPermissions(runner,body,secure,now,token);
        query('UPDATE schedule_runner SET agent_version=?,guard_version=?,agent_api=?,job_attempts=CASE WHEN ? THEN job_attempts ELSE ? END,last_seen=? WHERE host=? AND channel=?')
          .run(body.agentVersion,typeof body.guardVersion==='string' && /^\d{1,6}\.\d{1,6}\.\d{1,6}$/.test(body.guardVersion)?body.guardVersion:null,body.agentApi===1?1:null,
            Number(body.inventoryFailure!==undefined && body.reserveJob===undefined),Number(body.jobAttemptsV1===true && body.reserveJob===true),now,runner.host,runner.channel);
      }
      if (path.endsWith('/poll') && Object.hasOwn(body,'localHold')) {
        // Advisory only: the host enforces and releases its own hold. A reported hold stops
        // dispatch of mutating jobs to this channel; inventory and diagnostics continue.
        const hold=body.localHold;
        requireValue(hold===null || (hold && typeof hold==='object' && !Array.isArray(hold) &&
          typeof hold.code==='string' && /^[A-Z_]{1,60}$/.test(hold.code) && Number.isSafeInteger(hold.since)),'Invalid local hold status.');
        const value=hold?JSON.stringify({code:hold.code,since:hold.since,job:typeof hold.job==='string'&&/^[a-f0-9-]{36}$/.test(hold.job)?hold.job:undefined}):null;
        if (value!==runner.local_hold) {
          query('UPDATE schedule_runner SET local_hold=? WHERE host=? AND channel=?').run(value,runner.host,runner.channel);
          if (hold) recordAgentEvent(runner,now,'local hold','The agent reports a local mutation hold ('+hold.code+'). Release it on the host after checking processes and package state.');
          else if (runner.local_hold) recordAgentEvent(runner,now,'local hold','The agent reports that its local mutation hold was released on the host.');
        }
        runner.local_hold=value;
      }
      if (path.endsWith('/poll') && body.deliveryDiagnostic && typeof body.deliveryDiagnostic==='object') {
        // N-08: the agent archived a result that this server rejected permanently. Advisory only.
        const d=body.deliveryDiagnostic;
        if (typeof d.id==='string' && /^[a-f0-9-]{36}$/.test(d.id) && Number.isSafeInteger(d.status) && d.status>=400 && d.status<500 &&
          ['installed','noop','failed','action','unknown','verified'].includes(d.state))
          recordAgentEvent(runner,now,'result rejected','The agent archived a '+d.state+' result for job '+d.id+' after HTTP '+d.status+'. Review the host locally.');
      }
      if (path.endsWith('/report')) return report(runner,body,now);
      const reply = poll(runner,now,body);
      query('DELETE FROM agent_uninstalled WHERE host=? AND channel=?').run(runner.host,runner.channel);
      const scanCapability = centralTrivy ? body.trivyEvidence : body.trivyAvailable;
      if ((runner.channel==='linux' || centralTrivy && runner.channel==='windows-update') && typeof scanCapability==='boolean' && !reply.removal && !body.claim && hosts().some(h=>h.id===runner.host)) {
        trivy.contact(runner.host,scanCapability,now);
        if (centralTrivy && runner.channel==="windows-update" && scanCapability && reply.inventoryAccepted===true) {
          // Reuse the existing SYSTEM evidence protocol. Never replace a live claim.
          query("UPDATE trivy_scan SET queued=coalesce(queued,?) WHERE host=? AND (lease IS NULL OR expires<=?)").run(now,runner.host,now);
        }
        if (!reply.inventoryFailureRecorded && !reply.job && !reply.inventoryDue && !maintenanceRunning(runner.host) && (trivy.ready(runner.host,now) || centralTrivy && scanCapability && nextJob(runner.host,'trivy',now))) {
          reply.trivyDue=true;
          if (centralTrivy) reply.trivyMode='central';
        }
      }
      return reply;
    }
    if (path === '/api/schedule/host-removal' && method === 'POST') {
      if (body.action==='force-removal') return forceRemoval(body,now);
      if (body.action==='confirm-local-removal') return confirmLocalRemoval(body,now);
      return requestRemoval(body,now);
    }
    if (path === '/api/schedule/host-removal' && method === 'GET') return {removals:removalList()};
    if (path === '/api/schedule/reboot-required' && method === 'GET') return {hostIds:rebootRequiredHosts()};
    if (path === '/api/schedule/rollout' && method === 'GET') return rolloutStatuses(now);
    if (path === '/api/schedule/package-inventory' && method==='GET') return packages(parameters);
    if (path === '/api/schedule/patches' && method === 'GET') return patches.list(parameters);
    if (path === '/api/schedule/patches/hosts' && method === 'GET') return {hosts:patches.targets(parameters)};
    if (path === '/api/schedule/exceptions') {
      if (method==='GET') return {rows:query('SELECT * FROM patch_exception WHERE expires>? ORDER BY expires').all(now)};
      const {channel,package:pkg,group,reason,expires}=body;
      requireValue(patchChannels.includes(channel) && isPatchPackage(channel,pkg) && typeof group==='string' && group && group.length<=200,'Select a valid package and host group.');
      if (body.remove===true) query('DELETE FROM patch_exception WHERE channel=? AND package=? AND host_group=?').run(channel,pkg,group);
      else {
        requireValue(hosts().some(h=>h.group===group) && typeof reason==='string' && reason.trim() && reason.length<=500 && Number.isSafeInteger(expires) && expires>now && expires<=now+366*86400000,'Provide an existing group, reason and future expiry.');
        requireValue(!hosts().filter(h=>h.group===group).some(h=>query("SELECT 1 FROM schedule_result WHERE host=? AND channel=? AND (state IN ('running','unknown') OR reservation_expires>?)").get(h.id,channel,now)),'Resolve or finish active maintenance before adding an exception.');
        query('INSERT OR REPLACE INTO patch_exception VALUES(?,?,?,?,?)').run(channel,pkg,group,reason.trim(),expires);
      }
      return {ok:true};
    }
    if (path === '/api/schedule/patches' && method === 'POST') return planPatch(body,now);
    if (path === '/api/schedule/vulnerabilities') {
      const runners = new Map(listRunners().filter(runner=>runner.channel==='linux' || runner.channel==='windows-update').map(runner=>[runner.host,runner.last_seen]));
      const excluded = new Set(query('SELECT host FROM host_removal').all().map(row=>row.host));
      const all = trivy.list(hosts(),runners,excluded,now);
      if (method==='GET') {
        const id=parameters.get('host');
        if (id && !all.some(host=>host.id===id)) throw new InputError('Host not found.',404);
        if (parameters.has('application')) {
          const report=id && trivy.detail(id);
          const index=parameters.get('application');
          const app=report?.platform==='windows' && /^\d+$/.test(index) && report.applications[Number(index)];
          if (!app || String(report.inventoryReceived)!==parameters.get('inventory')) throw new InputError('Inventory changed. Refresh and select the application again.',409);
          return {hosts:trivy.applicationHosts(all,app)};
        }
        if (id && parameters.get('full')==='1') return {report:trivy.detail(id,true)};
        const next=new Map();
        for (const plan of query("SELECT * FROM schedule_plan WHERE action='trivy' AND deleted=0 AND cancelled=0 AND next_due IS NOT NULL ORDER BY next_due").all()) {
          for (const target of planTargets(plan)) if (!next.has(target.id)) next.set(target.id,plan);
        }
        for (const host of all) {
          const plan=next.get(host.id);
          host.next=plan?.next_due ?? host.next;
          host.nextPlan=plan?.id;
        }
        return {hosts:all, report:id ? trivy.detail(id) : null, serverTime:now};
      }
      if (method==='POST') {
        const host=all.find(item=>item.id===body.host);
        requireValue(host,'Host not found.',404);
        requireValue(['scan','retry','cancel'].includes(body.action),'Use Scheduling to manage recurring scans.');
        if (body.action==='scan') requireValue(host.available,'This host needs a registered agent that supports central scanning.');
        return trivy.configure(host.id,body,now);
      }
    }
    if (path === '/api/schedule/overview' && method === 'GET') return inventory.dashboard();
    if (path === '/api/schedule/inventory/rescan' && method === 'POST') {
      const hostId=text(body.host,80), host=hosts().find(item=>item.id===hostId);
      const channels=Array.isArray(body.channels)?[...new Set(body.channels)]:[body.channel];
      requireValue(host && !removing(hostId), 'This host is unavailable.');
      requireValue(channels.length>0 && channels.every(channel=>patchChannels.includes(channel)), 'Select one or more valid agent channels.');
      const allowed=host.os==='Linux'?['linux']:host.os==='Windows'?windows:[];
      requireValue(channels.every(channel=>allowed.includes(channel)), 'Select channels that match this host operating system.');
      return transaction(()=>{
        const registered=new Set(query(registeredRunners).all().filter(row=>row.host===hostId).map(row=>row.channel));
        requireValue(channels.every(channel=>registered.has(channel)), 'A selected channel has no registered agent.');
        const requeued=[];
        for (const channel of channels) {
          const current=query('SELECT scan_requested,scan_attempt FROM runner_inventory WHERE host=? AND channel=?').get(hostId,channel);
          if (current?.scan_requested!=null || current?.scan_attempt) requeued.push(channel);
          queueInventory(hostId,channel,now);
        }
        return {queued:true,channels,requeued};
      });
    }
    if (path === '/api/schedule/host-summary' && method === 'GET') {
      const key=parameters.get('host'), host=hosts().find(h=>h.id===key);
      if(!host) throw new InputError('Host not found.',404);
      const summary=inventory.hostSummary(key);
      const runners=query(`SELECT channel,last_seen FROM (${registeredRunners}) WHERE host=?`).all(key);
      const removed=query('SELECT channel,uninstalled_at FROM agent_uninstalled WHERE host=?').all(key);
      const ids=new Set([host.os==='Windows'?'windows-update':'linux',...runners.map(r=>r.channel),...removed.map(r=>r.channel)]);
      const meta=query(`SELECT channel,received,payload->>'$.system' AS system,
        payload->>'$.installedPackages.state' AS coverage,
        json_array_length(payload,'$.installedPackages.rows') AS collected,
        payload->>'$.installedPackages.total' AS expected
        FROM runner_inventory WHERE host=? ORDER BY received DESC`).all(key);
      const channels=[...ids].map(id=>{
        const row=summary.find(r=>r.channel===id), m=meta.find(r=>r.channel===id);
        const runner=runners.find(r=>r.channel===id);
        const current=completeInventory(row,now);
        const limited=current && id==='winget' && m?.coverage==='partial' && m.collected>0 && m.collected===m.expected;
        return {id,registered:!!runner,uninstalledAt:!runner?removed.find(r=>r.channel===id)?.uninstalled_at:undefined,lastSeen:runner?.last_seen,received:row?.received,
          offers:current&&runner?row.total:null,status:!runner?row?.received?'Historical':'Missing':row?.scan_started_at?'Scanning':row?.scan_requested?'Queued':
            row?.scan_error_at?'Failed':!current?'Needs verification':limited?'Limited inventory':m?.coverage==='partial'?'Incomplete':'Current'};
      });
      const latest=meta.find(m=>ids.has(m.channel)&&m.system);
      const last=[...ops.latestInstallations([...ids].map(channel=>({host:key,channel}))).values()].sort((a,b)=>b.finished-a.finished)[0];
      const installation=last && {state:last.state,code:last.code??undefined,finished:last.finished,channel:last.channel};
      const verify=ops.matters(key).get(key) ?? [];
      return {channels,received:latest?.received,system:latest?JSON.parse(latest.system):{},installation,matters:verify,openIssues:ops.openIssues(verify),rebootRequired:rebootRequiredHosts(key).includes(key)};
    }
    if (path === '/api/schedule/jobs' && method === 'GET') {
      const number=name=>parameters.get(name)?Number(parameters.get(name)):undefined, value=name=>text(parameters.get(name),200);
      return ops.jobs({host:value('host'),channel:value('channel'),group:value('state')||'all',search:value('q'),from:number('from'),to:number('to'),before:value('before')});
    }
    if (path === '/api/schedule/host-activity' && method === 'GET') {
      const host=parameters.get('host');
      if (!hosts().some(item=>item.id===host)) throw new InputError('Host not found.',404);
      const latest=predicate=>{
        const row=query(`SELECT q.run_id AS run,r.name,r.action,q.channel,q.state,q.started,q.finished,q.report,${ops.reviewText('q')} AS review
          FROM schedule_result q JOIN schedule_run r ON r.id=q.run_id
          WHERE q.host=? AND q.finished IS NOT NULL AND ${predicate}
          ORDER BY q.finished DESC,q.rowid DESC LIMIT 1`).get(host);
        return row ? {...row,report:row.report?shownReport(row.report):{},review:ops.reviewFrom(row.review)} : null;
      };
      return {
        installation:latest("r.action IN ('linux','windows-update','winget')"),
        reboot:latest("r.action='reboot'"),
        events:query('SELECT channel,recorded,kind,message FROM host_agent_event WHERE host=? ORDER BY id DESC LIMIT 50').all(host),
        scans:inventory.detail(host).snapshots.map(({channel,scanError,scanErrorAt})=>({channel,scanError,scanErrorAt}))
      };
    }
    if (path === '/api/schedule/inventory' && method === 'GET') {
      const key = parameters.get('host');
      if (!key) return inventory.list();
      const entry = inventory.detail(key);
      if (!entry) throw new InputError('Host not found.',404);
      const summary=inventory.hostSummary(key).filter(s=>s.active);
      const channels=listRunners().filter(r=>r.host===key).map(r=>{
        const scan=summary.find(s=>s.channel===r.channel);
        const snapshot=entry.snapshots.find(s=>s.channel===r.channel);
        return {id:r.channel,offers:scan?.total ?? 0,current:completeInventory(scan,now),
          lastScan:snapshot?.received ?? null,scanRequested:snapshot?.scanRequested ?? null,scanStartedAt:snapshot?.scanStartedAt ?? null,scanOfferedAt:snapshot?.scanOfferedAt ?? null,
          scanError:snapshot?.scanError ?? null,scanErrorAt:snapshot?.scanErrorAt ?? null,lastContact:r.last_seen};
      });
      return {...entry,channels,rebootRequired:rebootRequiredHosts().includes(key)};
    }
    if (path === '/api/schedule/agents' && method === 'GET') {
      const runners = listRunners();
      const credentials=new Map(query('SELECT host,channel,token_hash FROM schedule_runner').all().map(r=>[permissionKey(r),r.token_hash]));
      const registrations = new Map(runners.filter(runner=>runner.channel==='linux').map(runner=>[runner.host,runner.last_seen]));
      const excluded = new Set(query('SELECT host FROM host_removal').all().map(row=>row.host));
      const scanners = new Map(trivy.list(hosts(),registrations,excluded,now).map(row=>[row.id,row]));
      return {workspaceRevision:workspaceRevision(),agentsAutoUpdate:false,agentRelease,components,uninstalled:query(`SELECT u.host,u.channel,u.uninstalled_at FROM agent_uninstalled u WHERE NOT EXISTS (SELECT 1 FROM schedule_runner r WHERE r.host=u.host AND r.channel=u.channel)`).all(),runners:runners.map(row=>{
        const target=components?.[row.channel==='linux'?'linux':'windows']??agentRelease;
        const deployment=!row.agent_version?'pending':supported(row.agent_version)?'external':'blocked';
        const versionStatus=componentStatus(row.agent_version,target, deployment);
        const guardStatus=componentStatus(row.guard_version,components?.guard);
        const scan=row.channel==='linux' ? scanners.get(row.host) : null;
        return {...row,permissions:permissionSnapshot(row,now,principal,credentials.get(permissionKey(row))),deployment,target,versionStatus,guardStatus,localHold:row.local_hold?JSON.parse(row.local_hold):null,busyRetry:row.job_attempts===1,job_attempts:undefined,update_available:[versionStatus,guardStatus].some(s=>s==='available'||s==='required'),
          ...(scan ? {trivyStatus:scan?.running?'Scanning':scan?.queued?'Queued':({completed:'Completed',partial:'Partial results',unsupported:'Coverage unverified',failed:'Failed'})[scan?.status] || 'Not scanned',
          trivyAvailable:scan.available, trivyCapabilityStatus:scan.capabilityStatus, trivySeen:scan.lastSeen} : {})};
      })};
    }
    if (path === '/api/schedule' && method === 'GET') { tick(now); return list(parameters.get('host')); }
    if (path === '/api/schedule/install-all' && method === 'POST') {
      if (Array.isArray(body.channels)) return transaction(()=>{
        const channels=[...new Set(body.channels)].sort(), fingerprint=JSON.stringify([body.host,channels]);
        requireValue(body.confirmed===true && channels.length && channels.every(c=>patchChannels.includes(c)) && /^[a-zA-Z0-9-]{16,80}$/.test(body.requestId),'Confirm the update channels.');
        const prior=query('SELECT * FROM install_request WHERE id=?').get(body.requestId);
        if (prior) { requireValue(prior.fingerprint===fingerprint,'Request changed.'); return JSON.parse(prior.result); }
        const host=hosts().find(h=>h.id===body.host);
        requireValue(host && !removing(host.id),'Host unavailable.');
        const scans=inventory.hostSummary(host.id);
        const ids=channels.map(channel=>{
          requireValue(scans.some(s=>s.host===host.id && s.channel===channel && s.total>0 && completeInventory(s,now)),'An update channel changed. Reload the host inventory.');
          return addPlan({name:('Install updates · '+host.name+' · '+channel).slice(0,160),action:channel,wall:wallTime(now),repeat:'once',window:60,parallel:1,scope:'selected',targets:[host.id],packages:'',all:true},now,true).id;
        });
        query('INSERT INTO install_request VALUES(?,?,?)').run(body.requestId,fingerprint,JSON.stringify({ids}));
        return {ids};
      });
      requireValue(['linux','windows-update','winget'].includes(body.channel) && body.confirmed === true,
        'Confirm installation for a valid update channel.');
      const host = hosts().find(item=>item.id===body.host);
      requireValue(host && query('SELECT 1 FROM ('+registeredRunners+') r WHERE r.host=? AND r.channel=?')
        .get(body.host,body.channel), 'A registered agent is required for this host and channel.');
      return addPlan({name:('Install all updates · '+host.name).slice(0,160),action:body.channel,
        wall:wallTime(now),repeat:'once',window:60,parallel:1,scope:'selected',targets:[host.id],packages:'',all:true},now,true);
    }
    if (path === '/api/schedule/plans' && method === 'POST') return addPlan(body,now);
    if (path === '/api/schedule/plan' && method === 'GET') {
      tick(now);
      const plan = existingPlan(parameters.get('id'));
      return {...plan, packages:JSON.parse(plan.packages), targets:planTargets(plan), pilots:JSON.parse(plan.pilots), membership:JSON.parse(plan.membership), nextWall:editWall(plan)};
    }
    if (path === '/api/schedule/edit' && method === 'POST') return editPlan(body,now);
    if (path === '/api/schedule/cancel' && method === 'POST') return endPlan(body,now,false);
    if (path === '/api/schedule/clear-completed' && method === 'POST') {
      const result=query(`UPDATE schedule_plan AS p SET deleted=1,revision=revision+1
        WHERE p.deleted=0 AND p.cancelled=0 AND p.repeat='once' AND p.next_due IS NULL
          AND EXISTS (SELECT 1 FROM schedule_run r WHERE r.plan_id=p.id)
          AND NOT EXISTS (SELECT 1 FROM schedule_run r JOIN schedule_result q ON q.run_id=r.id
            WHERE r.plan_id=p.id AND q.state IN ('waiting','running','unknown'))
          AND NOT EXISTS (SELECT 1 FROM schedule_run r JOIN pilot_gate g ON g.run_id=r.id
            WHERE r.plan_id=p.id AND g.state IN ('pending','paused'))`).run();
      return {removed:result.changes};
    }
    if (path === '/api/schedule/delete' && method === 'POST') return endPlan(body,now,true);
    if (path === '/api/schedule/release' && method === 'POST') {
      // 3.3.0 (C): release of running/unknown needs a fresh complete inventory received after the job
      // started and an explicit administrator attestation. Inventory comes from the agent token and is
      // therefore not independent proof; the attestation records that the host was checked locally.
      requireValue(body.confirmed === true && ['running','unknown'].includes(body.state),
        'Confirm that no maintenance is running or pending a restart on the host.');
      const attestation = body.attestation;
      const note = text(attestation?.note,500);
      requireValue(attestation && typeof attestation==='object' && !Array.isArray(attestation) &&
        attestation.noActiveMutation===true && attestation.packageStateChecked===true && note.length>=10,
        'Confirm on the host that no package operation is active, that the package database is consistent, and describe what you checked (at least 10 characters).');
      const job=query('SELECT channel,started,finished FROM schedule_result WHERE run_id=? AND host=? AND state=?')
        .get(text(body.id,80),text(body.host,80),body.state);
      requireValue(job,'The host status changed. Refresh the run results before releasing it.',409);
      const scan=query(`SELECT received AS inventory_received,update_state AS inventory_state,
        scan_requested AS inventory_scan_requested,scan_started_at AS inventory_scan_started_at,scan_offered_at AS inventory_scan_offered_at,
        scan_error_at AS inventory_scan_error_at,json_extract(payload,'$.truncated') AS inventory_truncated
        FROM runner_inventory WHERE host=? AND channel=?`).get(text(body.host,80),job.channel);
      const reference=Math.max(job.finished ?? 0, job.started ?? 0);
      requireValue(scan && verificationState({...scan,finished:reference},now)==='fresh',
        'A fresh, complete inventory received after this job started is required before releasing this host. Queue an inventory scan and review its results.');
      return transaction(()=>{
        const changed = query(`UPDATE schedule_result SET state='action',finished=?,
          report=json_set(COALESCE(report,'{}'),'$.operatorNote',?,'$.operatorAttestation',json(?)),reservation=NULL,reservation_expires=NULL
          WHERE run_id=? AND host=? AND state=?`)
          .run(now,'The operator released the host after manual verification.',
            JSON.stringify({noActiveMutation:true,packageStateChecked:true,note,at:now,previousState:body.state}),
            text(body.id,80),text(body.host,80),body.state).changes;
        if (!changed) throw new InputError('The host status changed. Refresh the run results before releasing it.',409);
        recordAgentEvent({host:text(body.host,80),channel:job.channel},now,'operator release',
          'Server-side release of a '+body.state+' job after administrator attestation: '+note+
          '. A local mutation hold on the host, if any, is not changed by this release.');
        return {ok:true};
      });
    }
    if (path === '/api/schedule/review-deviation') {
      if (method !== 'POST') throw new InputError('Method not allowed.',405);
      return ops.review(body,principal,transaction,audit);
    }
    if (path === '/api/schedule/targets' && method === 'GET') {
      const row = existingPlan(parameters.get('id'));
      return {name:row.name, targets:planTargets(row)};
    }
    if (path === '/api/schedule/result' && method === 'GET') {
      const requestedPage = Math.max(0,Number.parseInt(parameters.get('page'),10) || 0);
      const key = text(parameters.get('id'),80);
      const group = parameters.get('state') || 'all';
      const states = {
        all:'1', issues:"q.state IN ('failed','action','unknown','missed')",
        waiting:"q.state='waiting'", running:"q.state='running'",
        successful:"q.state IN ('installed','verified','noop','scanned')", cancelled:"q.state='cancelled'"
      };
      requireValue(Object.hasOwn(states,group),'Select a valid result filter.');
      const search = text(parameters.get('q'),200);
      const target=parameters.get("host");
      const where = `q.run_id=? AND (? IS NULL OR q.host=?) AND ${states[group]} AND instr(lower(q.hostname),lower(?))>0`;
      const total = query('SELECT count(*) AS total FROM schedule_result q WHERE '+where).get(key,target,target,search).total;
      const page = Math.min(requestedPage,Math.max(0,Math.ceil(total/50)-1));
      const run=query('SELECT name,deadline FROM schedule_run WHERE id=?').get(key);
      const reasons=new Map();
      let slots;
      const wait=row=>{
        if (!reasons.has(row.host)) reasons.set(row.host,waitReasons(row.host,now,(slots??=queuePlaces()).get(row.host)));
        return reasons.get(row.host).get(row.run_id);
      };
      const history=query(`SELECT sequence,claimed_at,finished_at,outcome,code,late_report IS NOT NULL AS late FROM schedule_attempt
        WHERE run_id=? AND host=? AND claimed_at IS NOT NULL ORDER BY sequence`);
      const rows = query(`SELECT q.run_id,q.host,q.hostname,q.channel,q.state,q.started,q.finished,q.report,q.late_report,
          q.retry_protocol,q.attempt_count,q.first_busy_at,q.last_busy_at,q.last_busy_code,q.next_eligible_at,
          (SELECT action FROM schedule_run WHERE id=q.run_id) AS action,
          i.received AS inventory_received,i.update_state AS inventory_state,i.total AS inventory_total,
          i.scan_requested AS inventory_scan_requested,
          i.scan_started_at AS inventory_scan_started_at,i.scan_offered_at AS inventory_scan_offered_at,
          i.scan_error AS inventory_scan_error,i.scan_error_at AS inventory_scan_error_at,
          json_extract(i.payload,'$.truncated') AS inventory_truncated,
          EXISTS(SELECT 1 FROM schedule_runner a WHERE a.host=q.host AND a.channel=q.channel) AS can_rescan,
          ${ops.reviewText('q',target!==null)} AS review,
          b.run_id AS blocking_id,
          blocked.name AS blocking_name,b.state AS blocking_state
        FROM schedule_result q
        LEFT JOIN runner_inventory i ON i.host=q.host AND i.channel=q.channel
        LEFT JOIN schedule_result b ON b.host=q.host AND q.state='waiting' AND b.run_id=(
          SELECT active.run_id FROM schedule_result active
          WHERE active.host=q.host AND active.state IN ('running','unknown')
          ORDER BY active.started,active.run_id LIMIT 1
        )
        LEFT JOIN schedule_run blocked ON blocked.id=b.run_id
        WHERE ${where} ORDER BY q.hostname,q.host LIMIT 50 OFFSET ?`).all(key,target,target,search,page*50)
        .map(({retry_protocol,attempt_count,first_busy_at,last_busy_at,last_busy_code,next_eligible_at,review,...row})=>({...row,review:ops.reviewFrom(review),report:row.report?shownReport(row.report):null,
          wait:row.state==='waiting' && row.channel!=='trivy' ? wait(row) : undefined,
          attempts:retry_protocol!==1 ? undefined : {count:attempt_count,max:patchChannels.includes(row.action)?Math.max(allowedAttempts(),attempt_count):1,
            next:row.state==='waiting' && next_eligible_at!==null ? Math.max(next_eligible_at,guardFree(row.host,row.channel)) : undefined,
            retryEnds:row.state==='waiting' && first_busy_at!==null ? retryEnd({deadline:run.deadline,first_busy_at}) : undefined,
            lastBusy:last_busy_at===null ? undefined : {at:last_busy_at,message:localResultMessages[last_busy_code]},
            history:history.all(row.run_id,row.host).map(a=>({n:a.sequence,claimed:a.claimed_at,finished:a.finished_at,outcome:a.outcome,
              message:a.code ? localResultMessages[a.code] : undefined,late:a.late===1||undefined}))},
          verification:['unknown','running'].includes(row.state)?verificationState({...row,finished:Math.max(row.finished??0,row.started??0)},now):undefined,
          lateReport:row.late_report?JSON.parse(row.late_report):undefined,late_report:undefined,
          canRescan:row.can_rescan===1}));
      return {total,page,name:run?.name,deadline:run?.deadline,rows};
    }
    if (path === '/api/schedule/runner' && method === 'POST') {
      const host = hosts().find(h=>h.id===body.host);
      requireValue(host && (host.os==='Linux' ? body.channel==='linux' : windows.includes(body.channel)), 'Select an agent channel that matches the host operating system.');
      requireValue(!removing(host.id), 'Keep this agent credential active until removal finishes.');
      if (body.revoke === true) {
        transaction(()=>{
          for (const table of ['schedule_runner','agent_enrollment']) {
            query('DELETE FROM '+table+' WHERE host=? AND channel=?').run(host.id,body.channel);
          }
          query("UPDATE schedule_result SET state='unknown',finished=?,reservation=NULL WHERE host=? AND channel=? AND state='running'").run(now,host.id,body.channel);
          permissionCache.delete(permissionKey({host:host.id,channel:body.channel}));
        });
        return {ok:true};
      }
      const token = randomBytes(32).toString('hex');
      const expires=now+5*minute;
      query("INSERT INTO agent_enrollment(host,channel,token_hash,fingerprint,expires) VALUES (?,?,?,'home',?) ON CONFLICT(host,channel) DO UPDATE SET token_hash=excluded.token_hash,fingerprint='home',expires=excluded.expires")
        .run(host.id,body.channel,digest(token),expires);
      return {token:'home-'+token,expires};
    }
    throw new InputError('Page not found.',404);
  }
  return { ops,sbomHostIds:packages.hostIds,rebootRequiredHosts,api, tick, homePackageAuthorized, nextTrivy:platform=>trivy.nextInput(clock(),platform),
    saveTrivy:(host,id,report)=>transaction(()=>{
      const now=clock();
      const saved=trivy.save(host,{id,report},now);
      if(report?.platform==='windows'&&report.status==='completed'&&saved?.accepted!==false)
        ops.track(host,'applications',{state:'ok',rows:report.applications},now);
      const state=report.status==='completed' && report.total===report.findings.length?'scanned':
        report.status==='partial' || report.status==='completed'?'action':'failed';
      query(`UPDATE schedule_result SET state=?,finished=?,reservation=NULL,report=?
        WHERE host=? AND channel='trivy' AND state='running' AND reservation=?`)
        .run(state,now,JSON.stringify({message:['Trivy '+report.status,
          ['scanned','action'].includes(state)?report.total+' reported findings':'',report.reason].filter(Boolean).join(' · ')}),host,id);
      return saved;
    }), reportInventory:channel=>({...inventory.dashboard({report:true,channel}),matters:[...ops.matters()].flatMap(([host,list])=>list.map(m=>({host,...m})))}) };
}
