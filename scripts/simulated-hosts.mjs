// The simulated hosts of job-queue.test.mjs and deviation-review.test.mjs: a real database and the real scheduler with a
// clock of its own, and agents that speak the protocol. No package manager runs.
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { prepareDatabase } from '../database.mjs';
import { scheduler, wallTime } from '../schedule.mjs';
import { service } from '../backup.mjs';
import { security } from '../home-access.mjs';

export const sec = 1000, minute = 60 * sec;
export const SAFE = { state: 'action', code: 'PACKAGE_MANAGER_BUSY', message: 'busy', installed: '', packageOutput: '', reboot: false,
  retryDisposition: 'SAFE_PRE_MUTATION_BUSY', mutationStarted: false };
export const DONE = { state: 'installed', message: 'Package versions changed after the update.', installed: 'openssl 1 → 2' };
// What an agent lists as changed by its job: [id, version] or [id, version, source]; for Windows Update [KB numbers, identity].
export const did = (...rows) => ({ complete: true, rows: rows.map(([id, to, source]) => /^[0-9a-f-]{36}\./.test(to) ? { id, identity: to } : source ? { id, to, source } : { id, to }) });
export const NOTHING = { state: 'noop', message: 'No package versions changed.', changes: did() };
// How the server keeps an ordered version of the simulated Linux hosts: with the source of the offer.
export const from = (id, version = '2', source = 'winget') => [version, [id, source, ''].join('\t')].join('\n');
export const EXHAUSTED = 'PACKAGE_MANAGER_BUSY_TIMEOUT';
// Windows Update names no version. The number then is the revision of an update of its own.
export const guid = id => '00000000-0000-4000-8000-' + (id.match(/\d+/)?.[0] ?? '0').padStart(12, '0');
export const offer = (id, candidate = '2', current = '1') => /^KB/.test(id) ? { id, name: 'Update ' + id, current: '', candidate: '', identity: guid(id) + '.' + candidate }
  : { id, name: id, current, candidate, source: 'winget' };
export const scan = (updates = [offer('openssl')], installed = [], boot) => ({ system: { boot }, updateState: 'ok', repoState: 'ok', repos: [], updates, total: updates.length,
  packageComparison: true, installedPackages: { state: 'ok', total: installed.length, rows: installed } });

export function setup(t, { hosts = ['one'], os = 'Linux', serverPolicy, jitter = () => 0, db = new DatabaseSync(':memory:'), managed = {} } = {}) {
  if (t) t.after(() => { try { db.close(); } catch {} });
  prepareDatabase(db);
  const f = { db, now: Date.parse('2026-12-01T10:00:00Z'), hosts: hosts.map(id => ({ id, name: id, os: managed[id] ?? os, site: 'QA', group: 'QA', env: 'Test' })) };
  db.prepare('INSERT OR IGNORE INTO rollout_workspace (id,revision,payload) VALUES (1,1,?)').run(JSON.stringify({ hosts: f.hosts }));
  const start = () => { f.schedule = scheduler(db, () => f.now, { components: { linux: '3.4.1', windows: '3.4.1', guard: '3.3.0', api: 1 }, agentRelease: '3.4.1', centralTrivy: true, serverPolicy, jitter, audit: security(db, { PATCHPLAN_SECURITY_MODE: 'home' }).record }); };
  start();
  f.restart = start;
  f.advance = ms => { f.now += ms; };
  f.api = (path, body) => f.schedule.api('/api/schedule' + path, body ? 'POST' : 'GET', body ?? {}, undefined, new URLSearchParams(), '', true, { role: 'admin' });
  f.get = (path, params) => f.schedule.api('/api/schedule' + path, 'GET', {}, undefined, new URLSearchParams(params), '', true, { role: 'admin' });
  f.call = (path, body, token) => f.schedule.api('/api/runner/' + path, 'POST', body, 'Bearer ' + token, new URLSearchParams(), '', true);
  // One agent. "capable" is an agent of 3.4.1, otherwise one of 3.3.0.
  f.agent = (host, channel = 'linux', { capable = true } = {}) => {
    const token = f.call('enroll', { channel }, f.api('/runner', { host, channel }).token).token;
    const a = { host, channel, token, capable, updates: undefined, installed: undefined };
    const base = () => ({ agentVersion: a.capable ? '3.4.1' : '3.3.0', agentApi: 1, reserveJob: true, packageExceptions: true, inventoryAttemptProtocol: true,
      ...(a.capable ? { jobAttemptsV1: !a.restricted, jobVersionsV1: !a.testBuild, jobIntentV1: !a.noIntent } : {}), localHold: a.hold ?? null, ...(a.permissions ? { permissions: a.permissions } : {}) });
    a.raw = extra => f.call('poll', { ...base(), ...extra }, a.token);
    // The cycle of a real agent: contact, inventory if it is due, then perhaps a job in the same cycle.
    a.poll = () => {
      let reply = a.raw();
      if (reply.inventoryDue && !reply.job) {
        assert.equal(f.call('poll', { inventoryStart: reply.inventoryAttempt }, a.token).inventoryStartAccepted, true);
        reply = a.raw({ inventoryAttempt: reply.inventoryAttempt, ...(a.failScan ? { inventoryFailure: 'locked' } : { inventory: { ...scan(a.updates, a.installed, a.boot), ...(channel === 'windows-update' && a.capable ? { updateIdentities: true } : {}) } }) });
      }
      return reply.job;
    };
    a.claim = job => f.call('poll', { claim: { id: job.id, reservation: job.reservation } }, a.token).accepted;
    a.report = (job, result) => f.call('report', { id: job.id, ...(job.attempt ? { reservation: job.reservation } : {}), ...result }, a.token);
    a.take = () => { const job = a.poll(); if (job) assert.equal(a.claim(job), true); return job; };
    a.busy = () => { const job = a.take(); assert.ok(job, 'an attempt was offered'); a.report(job, SAFE); return job; };
    return a;
  };
  f.order = (action, targets, { packages = 'openssl', window = 60, parallel = 100, ...rest } = {}) => {
    const plan = f.api('/plans', { name: rest.name ?? action + ' ' + packages, action, targets, window, parallel, wall: wallTime(f.now + minute), repeat: 'once', scope: 'selected',
      packages: action === 'reboot' ? '' : packages, all: true, confirmReboot: true, ...rest }).id;
    return plan;
  };
  f.due = () => { f.advance(minute); f.get(''); };
  f.run = plan => db.prepare('SELECT id FROM schedule_run WHERE plan_id=?').get(plan)?.id;
  f.row = (plan, host = 'one') => db.prepare('SELECT * FROM schedule_result WHERE run_id=? AND host=?').get(f.run(plan), host);
  f.view = (plan, host = 'one') => f.get('/result', { id: f.run(plan), host }).rows[0];
  f.attempts = (plan, host = 'one') => db.prepare('SELECT * FROM schedule_attempt WHERE run_id=? AND host=? ORDER BY sequence').all(f.run(plan), host);
  f.events = kind => db.prepare('SELECT * FROM host_agent_event WHERE kind=? ORDER BY id').all(kind);
  // A job that ended some time ago, as it lies in the database. Several hosts can share one run.
  let past = 0;
  f.past = ({ run = 'past-' + ++past, host = 'one', channel = 'linux', state = 'action', finished = f.now - minute, started = finished === null ? null : finished - minute, name = 'Past ' + run, action = channel, packages = ['openssl'], report = { message: 'm' } }) => {
    db.prepare("INSERT OR IGNORE INTO schedule_plan(id,name,action,packages,targets,wall,repeat,window_minutes,parallel,intent) VALUES(?,?,?,?,'[]','2026-01-01T00:00','once',60,1,'latest')").run('plan-' + run, name, action, JSON.stringify(packages));
    db.prepare("INSERT OR IGNORE INTO schedule_run(id,plan_id,due,deadline,name,action,packages,intent) VALUES(?,?,1,2,?,?,?,'latest')").run(run, 'plan-' + run, name, action, JSON.stringify(packages));
    db.prepare('INSERT INTO schedule_result(run_id,host,hostname,channel,state,started,finished,report) VALUES(?,?,?,?,?,?,?,?)').run(run, host, host, channel, state, started, finished, typeof report === 'string' ? report : JSON.stringify(report));
    return { run, host, channel, code: report?.code, finished };
  };
  f.toNext = plan => { f.now = Math.max(f.now, f.row(plan).next_eligible_at); };
  return f;
}

// The alerts of the server with the real hosts, the real table and a mail server that is only a function.
export function mailing(t, f, to = 'a@example.org') {
  const dir = mkdtempSync(join(tmpdir(), 'pph-alerts-')); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const m = { to, sent: [], refuse: new Set(), mono: 0, during: () => {}, start() { m.service = service(f.db, dir, { rebootRequiredHosts: () => f.schedule.rebootRequiredHosts(), get ops() { return { ...f.schedule.ops, settings: () => ({ ...f.schedule.ops.settings(), backupHours: 0, alerts: m.to }) }; } },
    { notify: async (list, text) => { m.sent.push([list.join(' '), text]); await m.during(); return list.filter(x => !m.refuse.has(x)); } }, { monotonic: () => m.mono }); },
    async tick() { const n = m.sent.length; m.mono += minute; m.service.tick(); await m.service.stop(); return m.sent.slice(n); } };
  m.start(); return m;
}
