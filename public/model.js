export const oses = ['Linux', 'Windows'];
export const states = ['Planned', 'Started', 'Installed', 'Verified', 'Failed', 'Action required'];
export const agents = ['Reporting', 'Missing agent', 'Not reporting', 'Unknown'];
export const errors = ['Network', 'Permissions', 'Installation', 'Dependency', 'Restart', 'Other'];
const legacyLabels = {
  Planerat:'Planned', Påbörjat:'Started', Installerat:'Installed', Verifierat:'Verified', Misslyckat:'Failed',
  'Kräver åtgärd':'Action required', Rapporterar:'Reporting', 'Rapporterar inte':'Not reporting',
  'Saknar agent':'Missing agent', Okänt:'Unknown', Nätverk:'Network', Behörighet:'Permissions',
  Beroende:'Dependency', Omstart:'Restart', Annat:'Other'
};
const migrateLabel = label => Object.hasOwn(legacyLabels,label) ? legacyLabels[label] : label;
const translateRecord = record => ({ ...record,
  ...Object.fromEntries(['state','agent','errorType'].filter(key=>Object.hasOwn(record,key)).map(key=>[key,migrateLabel(record[key])]))
});
export function normalizeWorkspace(workspace) {
  return {...workspace,hosts:workspace.hosts.map(translateRecord),runs:workspace.runs.map(run=>({
    ...run,results:Object.fromEntries(Object.entries(run.results??{}).map(([id,result])=>[id,translateRecord(result)]))
  }))};
}

export const guide = [
  { title: 'Preparation', icon: 'clipboard', note: 'Inventory your hosts and check access to Patchplan.', tasks: ['Confirm access to the Patchplan web interface and HTTPS agent endpoint.', 'Import hosts and group them by operating system, site and environment.', 'Check DNS, TLS, network access and installation permissions.'] },
  { title: 'Pilot', icon: 'flask', note: 'Confirm agent reporting and test patching on representative hosts.', tasks: ['Select pilot hosts for Linux and Windows.', 'Register an agent for each host and confirm initial contact.', 'Document a pilot patch job and verify its results.'] },
  { title: 'Broad rollout', icon: 'layers', note: 'Plan rollout waves by environment and document results for each host.', tasks: ['Set maintenance windows, dependencies and rollback plans.', 'Install agents and schedule patching by host group.', 'Record results for each host and follow up on failed installations.'] },
  { title: 'Post-rollout verification', icon: 'shield', note: 'Confirm coverage and address remaining issues.', tasks: ['Check that all expected agents are reporting.', 'Verify installations, restarts and service health.', 'Document remaining actions and evidence from the latest run.'] }
];

export const isDemoMode = () => (localStorage.getItem('patchplan-mode') ?? localStorage.getItem('patchmon-mode')) === 'demo';
export const empty = () => ({ hosts: [], runs: [], history: [], guide: [], threshold: 48 });
export const keyFor = h => [h.site, h.env, h.name].map(v => v.toLowerCase()).join('\n');
export function id() {
  if (crypto.randomUUID) return crypto.randomUUID();
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, value => value.toString(16).padStart(2, '0')).join('');
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join('-');
}
export const recordedAgent = h => {
  if (h.agent !== 'Reporting') return h.agent;
  return h.report ? h.agent : 'Unknown';
};
export function agentStatus(h, threshold, now = Date.now()) {
  const agent = recordedAgent(h);
  return agent === 'Reporting' && now - Date.parse(h.report) > threshold * 3600000 ? 'Not reporting' : agent;
}
export function nextStep(h, agent) {
  if (h.next) return h.next;
  if (h.state === 'Failed' || h.state === 'Action required') return 'Troubleshoot and follow up';
  if (agent === 'Missing agent') return 'Plan agent installation';
  if (agent === 'Not reporting') return 'Check agent contact';
  if (agent === 'Unknown') return 'Confirm agent status';
  if (h.state === 'Installed') return 'Verify installation';
  if (h.state === 'Started') return 'Record results';
  return h.state === 'Verified' ? 'Follow up on reporting' : 'Schedule installation';
}
export const isDone = h => h.state === 'Verified' && h.verified && h.evidence;
export const outcome = (r, host) => r.results[host] ?? { state:'Planned' };

export function runnerContact(runners, threshold, now = Date.now()) {
  if (!runners) return { status:'Unknown', lastSeen:0 };
  if (!runners.length) return { status:'Missing agent', lastSeen:0 };
  const lastSeen = Math.max(0, ...runners.map(runner => runner.last_seen || 0));
  const status = !lastSeen ? 'Unknown' : now - lastSeen > threshold * 3600000 ? 'Not reporting' : 'Reporting';
  return { status, lastSeen };
}

export const guideTaskKey = (phase, task) => phase === 0 && task === 0 ? '0-0-patchplan' : phase+'-'+task;

function parseRows(input, separator) {
  const rows = [];
  let row = [], field = '', quoted = false;
  for (let i = 0; i < input.length; i++) {
    const char = input[i];
    if (quoted) {
      if (char === '"' && input[i + 1] === '"') { field += '"'; i++; }
      else if (char === '"') quoted = false;
      else field += char;
    } else if (char === '"' && field === '') quoted = true;
    else if (char === separator) { row.push(field.trim()); field = ''; }
    else if (char === '\n' || char === '\r') {
      if (char === '\r' && input[i + 1] === '\n') i++;
      row.push(field.trim());
      if (row.some(Boolean)) rows.push(row);
      row = [];
      field = '';
    } else field += char;
  }
  if (quoted) throw new Error('The CSV contains an unterminated quoted field.');
  row.push(field.trim());
  if (row.some(Boolean)) rows.push(row);
  return rows;
}

export function importCsv(input) {
  input = input.replace(/^\uFEFF/, '');
  const separator = input.split(/\r?\n/, 1)[0].includes(';') ? ';' : ',';
  const [header, ...rows] = parseRows(input, separator);
  if (!header || !rows.length) throw new Error('The CSV contains no host rows.');
  const aliases = { miljö:'environment',grupp:'group',osversion:'os version',agentstatus:'agent status',
    'senaste rapport':'last report','nästa åtgärd':'next action',anteckning:'note' };
  const columns = header.map(v => {const key=v.toLowerCase();return Object.hasOwn(aliases,key)?aliases[key]:key;});
  if (['hostname','os','site','environment','group'].some(v => !columns.includes(v))) {
    throw new Error('The CSV must include hostname, os, site, environment and group.');
  }
  return rows.map((row, i) => {
    const get = (...names) => names.map(name => row[columns.indexOf(name)]).find(Boolean) ?? '';
    const name = get('hostname'), os = oses.find(v => v.toLowerCase() === get('os').toLowerCase());
    const site = get('site'), env = get('environment'), group = get('group');
    if (!name || !os || !site || !env || !group) throw new Error('Check hostname, Linux or Windows, site, environment and group on data row ' + (i + 1) + '.');
    const agent = migrateLabel(get('agent status')) || 'Unknown', report = get('last report');
    if (!agents.includes(agent) || (report && (!Number.isFinite(Date.parse(report)) || Date.parse(report) > Date.now())) || (agent === 'Reporting' && !report)) {
      throw new Error('Check agent status and report time on data row ' + (i + 1) + '.');
    }
    return { id: id(), name, os, osVersion: get('os version'), site, env, group, team:get('team').trim(), system:get('system').trim(), state:'Planned', agent,
      report: report ? new Date(report).toISOString() : '', next:get('next action'), errorType:'', error:'',
      verified:'', evidence:'', note: get('note') };
  });
}
export function csvCell(value) {
  const text = String(value ?? '');
  const safe = /^[=+\-@\t\r]/.test(text.trimStart()) || /^[\t\r]/.test(text) ? "'" + text : text;
  return '"' + safe.replaceAll('"', '""') + '"';
}

export function example() {
  const hoursAgo = n => new Date(Date.now() - n * 3600000).toISOString();
  const first = [
    ['lnx-web-01','Linux','Ubuntu 24.04','Datacenter A','Production','Web','Verified','Reporting'],
    ['win-app-02','Windows','Server 2022','Datacenter A','Production','Application','Verified','Reporting'],
    ['lnx-db-03','Linux','Rocky Linux 9','Datacenter B','Production','Database','Installed','Reporting'],
    ['win-file-01','Windows','Server 2022','Datacenter B','Production','File server','Failed','Missing agent'],
    ['lnx-proxy-02','Linux','Debian 12','Datacenter B','DMZ','Proxy','Action required','Reporting'],
    ['win-test-04','Windows','Server 2025','Datacenter A','Test','Application','Planned','Missing agent']
  ];
  const distribution = [['Verified','Reporting',11],['Installed','Reporting',2],['Started','Reporting',1],['Planned','Missing agent',2],['Action required','Reporting',1],['Failed','Missing agent',1]];
  const rows = [...first];
  distribution.forEach(([state, agent, count]) => {
    for(let i=0;i<count;i++) {
      const n = rows.length + 1, linux = n % 3 !== 2;
      rows.push([(linux?'lnx':'win') + '-srv-' + String(n).padStart(2,'0'), linux?'Linux':'Windows', linux?(n%5===0?'Debian 12':'Ubuntu 24.04'):(n%4===0?'Server 2025':'Server 2022'),
        n % 2 ? 'Datacenter A' : 'Datacenter B', n % 4 ? 'Production' : 'Test', n % 3 ? 'Application' : 'Infrastructure', state, agent]);
    }
  });
  const result = empty();
  result.hosts = rows.map(([name,os,osVersion,site,env,group,state,agent],i) => ({
    id: 'h'+i, team:os==='Linux'?'Infrastructure':'Workplace', system:group, name, os, osVersion, site, env, group, state, agent,
    report: agent === 'Reporting' ? hoursAgo(i === 4 || i === 22 ? 72 : 1 + i % 4) : '',
    verified: state === 'Verified' ? hoursAgo(4+i) : '',
    evidence: state === 'Verified' ? 'Example: agent report and service health check.' : '',
    errorType: state === 'Failed' ? 'Permissions' : state === 'Action required' ? 'Network' : '',
    error: state === 'Failed' ? 'The installation account lacks local administrative permissions.' : state === 'Action required' ? 'No agent report within 48 hours.' : '',
    next: i === 3 ? 'Check the installation account' : i === 4 ? 'Check the network route to Patchplan' : '',
    note: ''
  }));
  result.guide = ['0-0-patchplan','0-1','0-2','1-0','1-1','1-2','2-0'];
  const run = (id, name, scope, targets, planned, results, dependency = '') => ({id, name, scope, targets, planned, results, dependency, note:''});
  const verified = (items,hours) => ({state:'Verified', packages:items, date:hoursAgo(hours), evidence:'Example: version check and service test.',errorType:'',error:''});
  result.runs = [
    run('r1','Pilot · Linux web','Single host',['h0'],'openssl; curl',{'h0':verified('openssl\ncurl',26)}),
    run('r2','Wave 1 · Production','Multiple hosts',['h0','h1','h2'],'openssl; Windows cumulative update',
      {'h0':verified('openssl',4),'h1':verified('Windows cumulative update',5),'h2':{state:'Installed',packages:'openssl',date:hoursAgo(3)}}, 'r1'),
    run('r3','Wave 2 · DMZ','Multiple hosts',['h4','h11'],'Proxy and security updates',{},'r2')
  ];
  result.history = [
    { time:hoursAgo(3), title:'Host updated', detail:'lnx-db-03 · Installed' },
    { time:hoursAgo(4), title:'Run result verified', detail:'Wave 1 · Production · lnx-web-01' },
    { time:hoursAgo(5), title:'Agent installation failed', detail:'win-file-01 · Permissions' },
    { time:hoursAgo(26), title:'Pilot verified', detail:'Pilot · Linux web' }
  ];
  return result;
}

export function runStatus(r) {
  if (r.gateState==='paused') return 'paused';
  if (!r.total) return 'skipped';
  if (r.gateState==='pending') return 'pilot';
  if (r.running) return 'running';
  if (r.retrying) return 'retrying';
  if (r.waiting) return 'waiting';
  if (r.issues) return 'issues';
  if (r.gateState==='cancelled' || r.cancelled===r.total) return 'cancelled';
  return 'finished';
}

// --- What a result of a job means -----------------------------------------------------------------------
//
// One table for every page, report and mail (3.5.0). The states that the agents and the database use stay as they are.
/** With these codes the agent or the server refused before the package manager changed anything. */
export const refusalCodes = Object.freeze(['LOCAL_POLICY_DENIED','PATCH_NOT_ALLOWED','BULK_PATCH_NOT_ALLOWED','REBOOT_NOT_ALLOWED','GUARD_NOT_INSTALLED','GUARD_POLICY_INVALID',
  'GUARD_PROFILE_MISMATCH','INTEGRITY_CHECK_FAILED','OUTSIDE_MAINTENANCE_WINDOW','START_WINDOW_EXPIRED','APPROVAL_REQUIRED','GUARD_REPLAY_OR_RATE_LIMIT','GUARD_JSON_INVALID',
  'GUARD_JOB_INVALID','GUARD_PACKAGE_INVALID','GUARD_TRANSPORT_FAILED','GUARD_DENIED','GUARD_VERSION_UNKNOWN','CLAIM_ABANDONED','INTERRUPTED_BEFORE_MUTATION','EXECUTOR_START_FAILED',
  'PACKAGE_MANAGER_BUSY','PACKAGE_MANAGER_BUSY_TIMEOUT','RETRY_NOT_POSSIBLE','PACKAGE_STATE_UNREADABLE','RESTART_PENDING','HOST_HELD','QUEUE_LIMIT','INTENT_UNSUPPORTED',
  'CANDIDATE_UNCLEAR','CANDIDATE_CHANGED','SOURCE_CHANGED','PACKAGE_NOT_INSTALLED','PACKAGE_HELD','PACKAGE_STATUS_UNKNOWN','PLAN_NOT_ALLOWED','PLAN_NOT_USABLE']);
/** The packages were changed, and something that should have stayed as it was has to be checked on the host. */
export const deviationCodes = Object.freeze(['LOCAL_POLICY_CHANGED','SOURCE_NOT_CONFIRMED']);
/** An administrator can state that a deviation with exactly one of these codes has been checked. A list of its own: a code
 *  that is added to the deviations one day does not become reviewable by that. */
export const reviewableCodes = Object.freeze(['LOCAL_POLICY_CHANGED','SOURCE_NOT_CONFIRMED']);
const reviewCodes = ['PARTIAL_RESULT','VERSION_NOT_CONFIRMED',...deviationCodes];
export const jobStates = {
  scanned:['Scan completed','green'], waiting:['Queued','neutral'], running:['Running','blue'], installed:['Completed','green'], verified:['Completed · restart verified','green'],
  noop:['Completed · no changes needed','neutral'], failed:['Failed','red'], action:['Action required','amber'], unknown:['Unknown · verification required','amber'],
  missed:['Blocked · start window missed','amber'], cancelled:['Cancelled','neutral']
};
/** The words and the colour for a state. With the job itself ("started", "code" or "report"), "action" says whether the
 *  job was refused before it changed anything or its result has to be reviewed. Without proof of either it stays neutral. */
export function jobStatus(state, job) {
  if (state==='action' && job) {
    const code = job.code ?? job.report?.code;
    if (job.started===null || refusalCodes.includes(code)) return ['Blocked','amber'];
    if (reviewCodes.includes(code)) return ['Result requires review','amber'];
  }
  return Object.hasOwn(jobStates,state) ? jobStates[state] : [state==='None'?'No job':state||'—','neutral'];
}
export const jobKind = job => job.action==='reboot'?'Restart':'Installation';
// --- Health of hosts, for the Dashboard and Operations -------------------------------------------------
//
// A host is judged by what it reports now and by what somebody has to verify there ("matters"). What became of a job is
// history: the last failure of a week is named ("failedAt") and all of it is listed, and it neither makes a host healthy nor keeps it from being so.
// A row is one channel of a host. Whether a host is healthy depends on all its channels, so that is decided before any filter.
/** One matter to verify in words, and what it takes. The server takes none of them away by itself. Only the server says
 *  whether a deviation can be reviewed here ("reviewable"); without its word nothing is offered. */
export const matterLabel = m => jobKind(m)+' · '+(m.kind==='unknown'?'outcome unknown':'verification deviation');
export const matterNote = m => m.kind==='unknown' ? 'The host takes no new job until it has been checked and released. See View host results in Schedules.' :
  'The result of this job has to be checked on the host. Later jobs and inventories do not change that.'+
  (m.reviewFault ? ' The saved review of it cannot be read, so it stays open. See Jobs, updates and verification in MAINTENANCE.md.' :
    m.reviewable ? ' Mark it as reviewed in Operations, To verify, when you have checked it.' :
    m.reviewable===false ? ' It cannot be marked as reviewed'+(m.finished?'.':': its record does not say when the job ended.') : '');
/** Where a matter stands in Operations, however old it is. */
export const matterLink = (host, m) => '/operations?'+new URLSearchParams({scope:'To verify',host,run:m.run ?? ''});
/** What to look at on the host before a deviation is marked as reviewed. */
export const reviewChecks = Object.freeze({
  LOCAL_POLICY_CHANGED:'The package manager has run, and a rule of the host did not hold: a package with an exception has changed, or on Alpine Linux the list of wanted packages (/etc/apk/world). Check on the host that the packages with an exception have the version that you want, and that its own locks, pins and lists are as they should be.',
  SOURCE_NOT_CONFIRMED:'The ordered version is installed, but the package manager did not confirm that it came from the ordered repository. Check on the host which repository the installed package comes from, and that it is one that you trust.'
});
export const limitedInventory = r => r.channel==='winget' && r.scan==='Limited' && r.truncated===false &&
  r.coverage==='partial' && r.packages>0 && r.packages===r.total &&
  Number.isInteger(r.offers) && r.offers===r.reported;
/** In the words of Agent management, where the same agent is shown. */
export const contactLabel = r => r.contact==='Never'?'Awaiting first contact':r.contact;
export const inventoryLabel = r => limitedInventory(r)?'Limited inventory':r.scan;
export const scanFailed = r => ['Failed','failed'].includes(r.scan);
/** A job that failed in the last seven days, whatever came after it, or the latest inventory scan. */
export const channelFailed = r => r.failedAt>0 || scanFailed(r);
// Without "matters" the answer comes from another version of the server: unknown, so not healthy.
const needsAttention = r => r.matters?.length!==0 || scanFailed(r) || r.contact!=='Reporting' ||
  !limitedInventory(r) && (r.scan!=='Current' || r.coverage!=='ok');
/** The IDs of the hosts of which no channel has anything against it. "restart" holds the IDs that need a restart. */
export function healthyHosts(health, restart) {
  const healthy = new Set(health.map(r=>r.id));
  for (const r of health) if (needsAttention(r) || restart.has(r.id) || r.overdue || r.reported || r.job==='running') healthy.delete(r.id);
  return healthy;
}
const healthScopes = {
  'Needs attention':needsAttention, 'To verify':r=>r.matters?.length!==0, Failed:channelFailed, 'Not reporting':r=>r.contact!=='Reporting', Overdue:r=>r.overdue,
  Offline:r=>r.contact==='Offline', 'Limited inventory':limitedInventory, Incomplete:r=>r.scan!=='Current'||r.coverage!=='ok'
};
/** The rows to show. A search narrows what is shown and never changes what a host is. */
export function healthRows({health, restart}, {scope='', term='', host='', team='', system=''} = {}) {
  const boot = new Set(restart), healthy = scope==='Healthy' ? healthyHosts(health,boot) : null, words = term.trim().toLowerCase();
  const matches = !scope ? ()=>true : healthy ? r=>healthy.has(r.id) : scope==='Restart required' ? r=>boot.has(r.id) : healthScopes[scope] ?? (()=>false);
  return health.filter(r=>(!host || r.id===host) && (!team || r.team===team) && (!system || r.system===system) && matches(r) &&
    (!words || [r.name,r.team,r.system,r.group,r.channel,channelNames[r.channel],inventoryLabel(r),contactLabel(r),r.job,r.installation,jobStatus(r.job,{code:r.jobCode,started:r.jobStarted})[0],r.jobCode,jobStatus(r.installation,{code:r.installationCode})[0],r.installationCode,
      ...(r.matters ?? []).flatMap(m=>[matterLabel(m),m.name,m.code])].join(' ').toLowerCase().includes(words)));
}
export const hostCount = rows => new Set(rows.map(r=>r.id)).size;
const channelNames = {linux:'Linux','windows-update':'Windows Update',winget:'WinGet'};
// Why a job waits, in the words of the server's own dispatch rules. A reason that this page does not know is
// shown as such, never as an installation that runs.
const waitTexts = {
  busy:['Waiting for package manager','Another package operation was active on the host. Nothing was started. The job is tried again by itself.'],
  offered:['Waiting for agent','The job is offered to the agent. It starts when the agent confirms it.'],
  ready:['Waiting for agent','The job starts when the agent makes contact and its local policy allows it.'],
  contact:['Waiting for agent','The agent has not made contact in the last five minutes. Later jobs of another channel can pass this one.'],
  agent:['Waiting for agent','The agent no longer reports that it can retry a job safely. Upgrade it on the host.'],
  hold:['Waiting for agent','An agent of this host reports a local hold. No channel changes the host before a local administrator has checked it and released the hold there.'],
  blocked:['Queued','Another job of this host is offered, running or needs verification.'],
  queue:['Queued','Jobs of a host run one at a time, the oldest first.'],
  pause:['Queued','The local Guard admits one job per minute and channel.'],
  parallel:['Queued','The concurrency limit of this run is reached.'],
  delay:['Queued','The delay between hosts runs from when the previous host started its job, or when the job ended there without a start.'],
  pilot:['Waiting for pilot verification','The pilot hosts have not been verified yet. That takes a complete inventory after their jobs that shows everything that the jobs were for and changed, and no other change going on there.'],
  window:['Waiting for maintenance window','No maintenance window is open for this host.'],
  inventory:['Waiting for inventory','A complete and current inventory of the host is needed first.'],
  permission:['Waiting for permission','The local policy of the host does not allow this job. It ends as Blocked at the next contact.']
};
export const waitReasons = Object.keys(waitTexts);
/** {label, text} for a waiting result, or null. "time" formats an instant. Texts are plain; the page escapes them. */
export function jobWait(row, time) {
  if (row.state !== 'waiting' || !row.wait) return null;
  const {reason, position, behind, until, detail, full} = row.wait;
  const [label,text] = Object.hasOwn(waitTexts,reason) ? waitTexts[reason] : ['Waiting','The reason is not known to this page.'];
  return {label, text:[text, detail, behind ? 'Next on this host: '+behind+'.' : '', position ? 'Position '+position+' on this host.' : '',
    until ? 'Not before '+time(until)+'.' : '',
    full ? (full.over ? 'This host has more jobs than its queue allows: '+full.waiting+' waiting, the limit is '+full.limit+'. All of them are kept.' : 'The queue of this host is full (limit '+full.limit+').')+
      ' A new job is refused until there is room.' : ''].filter(Boolean).join(' ')};
}
const outcomeTexts = {updated:'updated',current:'already current',unchanged:'not updated',other:'another version is installed',offered:'offered, not started',
  missing:'not installed on this host',held:'locked or excepted on this host',source:'offered from another source',unknown:'the host cannot confirm its state'};
/** One line for each named package of a job. */
export function packageLines(report) {
  return (report?.outcomes ?? []).map(o=>[o.id, Object.hasOwn(outcomeTexts,o.state) ? outcomeTexts[o.state] : o.state,
    o.from && o.to && o.from!==o.to ? o.from+' → '+o.to : o.to || o.from || ''].filter(Boolean).join(' · '));
}
// What a job is approved for, in the words of the forms and of every list.
export const intentTexts = {
  latest:['Latest allowed version','Updates the selected packages to the latest version that the host allows when the job runs. The version shown now can change. The package, its architecture and its source cannot.'],
  exact:['Exact version','Installs exactly this version from this source, or nothing.'],
  all:['All available updates','Installs whatever the host offers when it starts, within its local rights and exceptions.']
};
export const intentLabel = intent => Object.hasOwn(intentTexts,intent) ? intentTexts[intent][0] : '';
/** What the output of a result is: that of a real run, or only of the plan that a refused job was judged by. */
export const outputTitle = report => refusalCodes.includes(report?.code) ? 'Plan of the package manager (a simulation, nothing was changed)' : 'Package manager output';
/** Why a result shows no output of the package manager. */
export function noOutput(report) {
  return report.outputWithheld ? 'The agent sent output that is not shown here. Read the protected agent log on the host.' :
    refusalCodes.includes(report.code) ?
      'The package manager was not started for this job, so there is no output.' : 'No package manager output was reported for this run.';
}
const attemptOutcomes = {busy:'Package manager busy · nothing was started', cancelled:'Cancelled', missed:'Start window missed'};
/** One line about the attempts of a result, and one for each of them. */
export function jobAttempts(row, deadline, time) {
  const a = row.attempts;
  if (!a || !a.count) return null;
  const waiting = row.state === 'waiting';
  return {summary:['Attempt '+a.count+'/'+a.max, waiting && a.next ? 'next eligible '+time(a.next) : '',
      waiting && a.retryEnds && a.retryEnds < deadline ? 'retries end '+time(a.retryEnds) : '', waiting ? 'start window ends '+time(deadline) : ''].filter(Boolean).join(' · '),
    lines:a.history.map(h=>['#'+h.n, time(h.claimed)+(h.finished ? ' – '+time(h.finished) : ''),
      !h.finished ? 'Running' : Object.hasOwn(attemptOutcomes,h.outcome) ? attemptOutcomes[h.outcome] : jobStatus(h.outcome)[0]+(h.message ? ' · '+h.message : ''),
      h.late ? 'a later result was kept as evidence only' : ''].filter(Boolean).join(' · '))};
}
