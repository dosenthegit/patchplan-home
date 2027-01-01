// 3.4.1: one queue per host and automatic retries while the package manager is busy. The IDs in the names are
// those of the acceptance matrix of the assignment. Everything here is simulated: a real database and the real
// scheduler with a clock of its own, and agents that speak the protocol. No package manager runs.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync, backup } from 'node:sqlite';
import { openDatabase, prepareDatabase } from '../database.mjs';
import { busyPolicy, scheduler, wallTime } from '../schedule.mjs';
import { restore, service } from '../backup.mjs';
import { reports } from '../reports.mjs';
import { inflateSync } from 'node:zlib';
import { channelFailed, deviationCodes, healthRows, hostCount, jobStatus, matterLabel, refusalCodes, runStatus, jobAttempts, jobWait, noOutput, packageLines, waitReasons } from '../public/model.js';

const sec = 1000, minute = 60 * sec;
const SAFE = { state: 'action', code: 'PACKAGE_MANAGER_BUSY', message: 'busy', installed: '', packageOutput: '', reboot: false,
  retryDisposition: 'SAFE_PRE_MUTATION_BUSY', mutationStarted: false };
const DONE = { state: 'installed', message: 'Package versions changed after the update.', installed: 'openssl 1 → 2' };
// What an agent lists as changed by its job: [id, version] or [id, version, source]; for Windows Update [KB numbers, identity].
const did = (...rows) => ({ complete: true, rows: rows.map(([id, to, source]) => /^[0-9a-f-]{36}\./.test(to) ? { id, identity: to } : source ? { id, to, source } : { id, to }) });
const NOTHING = { state: 'noop', message: 'No package versions changed.', changes: did() };
// How the server keeps an ordered version of the simulated Linux hosts: with the source of the offer.
const from = (id, version = '2', source = 'winget') => [version, [id, source, ''].join('\t')].join('\n');
const EXHAUSTED = 'PACKAGE_MANAGER_BUSY_TIMEOUT';
// Windows Update names no version. The number then is the revision of an update of its own.
const guid = id => '00000000-0000-4000-8000-' + (id.match(/\d+/)?.[0] ?? '0').padStart(12, '0');
const offer = (id, candidate = '2', current = '1') => /^KB/.test(id) ? { id, name: 'Update ' + id, current: '', candidate: '', identity: guid(id) + '.' + candidate }
  : { id, name: id, current, candidate, source: 'winget' };
const scan = (updates = [offer('openssl')], installed = [], boot) => ({ system: { boot }, updateState: 'ok', repoState: 'ok', repos: [], updates, total: updates.length,
  packageComparison: true, installedPackages: { state: 'ok', total: installed.length, rows: installed } });

function setup(t, { hosts = ['one'], os = 'Linux', serverPolicy, jitter = () => 0, db = new DatabaseSync(':memory:'), managed = {} } = {}) {
  if (t) t.after(() => { try { db.close(); } catch {} });
  prepareDatabase(db);
  const f = { db, now: Date.parse('2026-12-01T10:00:00Z'), hosts: hosts.map(id => ({ id, name: id, os: managed[id] ?? os, site: 'QA', group: 'QA', env: 'Test' })) };
  db.prepare('INSERT OR IGNORE INTO rollout_workspace (id,revision,payload) VALUES (1,1,?)').run(JSON.stringify({ hosts: f.hosts }));
  const start = () => { f.schedule = scheduler(db, () => f.now, { components: { linux: '3.4.1', windows: '3.4.1', guard: '3.3.0', api: 1 }, agentRelease: '3.4.1', centralTrivy: true, serverPolicy, jitter }); };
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
  f.toNext = plan => { f.now = Math.max(f.now, f.row(plan).next_eligible_at); };
  return f;
}
// What the page shows for one host, and what it sends back when the user chooses that host.
const seen = (f, channel, pkg, host = 'one') => { const row = f.get('/patches/hosts', { channel, package: pkg }).hosts.find(h => h.host === host);
  return { ...row, pick: { host, version: row?.version ?? '', candidate: row?.candidateId || '0'.repeat(64) } }; };
const refused = fn => { try { fn(); return 200; } catch (e) { return e.status ?? e; } };
const active = f => f.db.prepare("SELECT host,count(*) AS n FROM schedule_result WHERE state IN ('running','unknown') OR (state='waiting' AND reservation_expires>?) GROUP BY host").all(f.now);

test('Q-01 Q-02 Q-11: many orders, one change at a time on a host, in the order of the orders; hosts are independent', t => {
  const f = setup(t, { hosts: ['one', 'two'] }), one = f.agent('one'), two = f.agent('two');
  for (const a of [one, two]) a.updates = ['a', 'b', 'c', 'd', 'e'].map(n => offer(n));
  one.poll(); two.poll();
  const plans = [];
  for (const name of ['a', 'b', 'c', 'd', 'e']) plans.push(f.order('linux', ['one', 'two'], { packages: name })); // the same due time
  f.due();
  const order = { one: [], two: [] };
  for (let i = 0; i < 5; i++) {
    const first = one.take(), second = two.take();
    assert.deepEqual(active(f).map(r => r.n), [1, 1], 'both hosts work, each on one job');
    assert.equal(one.raw().job, null);
    order.one.push(first.packages[0]); order.two.push(second.packages[0]);
    if (i === 2) f.restart(); // Q-11: the same order after a restart of the server
    one.report(first, DONE); two.report(second, DONE);
    f.advance(66 * sec);
  }
  assert.deepEqual(order, { one: ['a', 'b', 'c', 'd', 'e'], two: ['a', 'b', 'c', 'd', 'e'] });
  assert.ok(plans.every(p => f.row(p).state === 'installed' && f.row(p, 'two').state === 'installed'), 'no order was lost');
});

test('Q-03: recurring, planned and immediate jobs share one queue', t => {
  const f = setup(t), a = f.agent('one'); a.updates = [offer('daily'), offer('planned'), offer('now')]; a.poll();
  const daily = f.order('linux', ['one'], { packages: 'daily', repeat: 'daily' }), planned = f.order('linux', ['one'], { packages: 'planned' });
  const request = { channel: 'linux', package: 'now', when: 'now', selected: [seen(f, 'linux', 'now').pick], requestId: '11111111-1111-4111-8111-111111111111', parallel: 1 };
  const now = f.api('/patches', request).id;
  assert.equal(f.api('/patches', request).id, now, 'a repeated request is one order');
  f.get('');
  const order = [];
  f.advance(minute);
  while (order.length < 3) { const job = a.take(); if (job) { order.push(job.packages[0]); a.report(job, DONE); } f.advance(66 * sec); }
  assert.deepEqual(order, ['now', 'daily', 'planned']);
  assert.ok([daily, planned, now].every(p => f.row(p).state === 'installed'));
});

test('Q-04 Q-05 C-03: two polls and two Windows channels never hold two jobs of a host', t => {
  const f = setup(t, { os: 'Windows' }), wu = f.agent('one', 'windows-update'), winget = f.agent('one', 'winget', { capable: false });
  wu.updates = [offer('KB5000001')]; winget.updates = [offer('App.One')]; wu.poll(); winget.poll();
  const first = f.order('windows-update', ['one'], { packages: 'KB5000001' }), second = f.order('winget', ['one'], { packages: 'App.One' });
  f.due();
  assert.equal(winget.poll(), null, 'the older job of the other channel comes first');
  const job = wu.poll();
  assert.ok(job.attempt === 1 && job.id !== f.run(first));
  assert.equal(wu.poll(), null); assert.equal(winget.poll(), null);
  assert.equal(wu.claim(job), true);
  assert.equal(winget.poll(), null);
  assert.equal(f.view(second).wait.reason, 'blocked');
  assert.equal(f.view(second).blocking_name, 'windows-update KB5000001');
  wu.report(job, SAFE); // C-03: an older agent on the other channel does not pass the job that waits
  f.advance(sec);
  assert.equal(winget.poll(), null);
  assert.equal(f.view(second).wait.reason, 'queue');
  f.toNext(first); f.advance(6 * sec);
  const again = wu.take(); wu.report(again, DONE);
  const other = winget.take();
  assert.equal(other.id, f.run(second)); assert.equal(other.attempt, undefined);
});

test('Q-05: an agent without contact does not stop the other channel', t => {
  const f = setup(t, { os: 'Windows' }), wu = f.agent('one', 'windows-update'), winget = f.agent('one', 'winget');
  wu.updates = [offer('KB5000001')]; winget.updates = [offer('App.One')]; wu.poll(); winget.poll();
  const first = f.order('windows-update', ['one'], { packages: 'KB5000001' }); f.order('winget', ['one'], { packages: 'App.One' });
  f.due(); f.advance(5 * minute);
  assert.equal(winget.take().packages[0], 'App.One');
  assert.equal(f.view(first).wait.reason, 'blocked');
});

test('Q-06 Q-10: a job in backoff keeps its place on the host, but no parallel slot and no other host', t => {
  const f = setup(t, { hosts: ['one', 'two', 'three', 'four'] }), agents = f.hosts.map(h => f.agent(h.id));
  for (const a of agents) { a.updates = [offer('openssl'), offer('curl')]; a.poll(); }
  const plan = f.order('linux', f.hosts.map(h => h.id), { parallel: 2 }), later = f.order('linux', ['one'], { packages: 'curl' });
  f.due();
  const [one, two, three, four] = agents;
  const a = one.take(), b = two.take();
  assert.equal(three.poll(), null, 'two of two slots are used');
  one.report(a, SAFE);
  assert.ok(three.take(), 'the slot of the waiting host is free');
  assert.equal(four.poll(), null);
  assert.equal(one.poll(), null, 'the later job does not pass');
  assert.equal(f.row(later).state, 'waiting');
  assert.equal(f.view(later).wait.reason, 'queue'); assert.equal(f.view(later).wait.behind, 'linux openssl'); assert.equal(f.view(later).wait.position, 2);
  f.api('/inventory/rescan', { host: 'one', channel: 'linux' });
  assert.equal(one.raw().inventoryDue, true, 'reading goes on');
  two.report(b, DONE);
  f.toNext(plan); f.advance(6 * sec);
  const again = one.take();
  assert.deepEqual(again.packages, ['openssl']); one.report(again, DONE);
  f.advance(66 * sec);
  assert.deepEqual(one.take().packages, ['curl']);
});

test('Q-07: delay between hosts and pilots count hosts, not attempts', t => {
  const f = setup(t, { hosts: ['one', 'two', 'three'] }), [one, two, three] = f.hosts.map(h => f.agent(h.id));
  for (const a of [one, two, three]) a.poll();
  const delayed = f.order('linux', ['one', 'two'], { hostDelay: 5 });
  f.due();
  assert.equal(two.poll(), null); assert.equal(f.view(delayed, 'two').wait.reason, 'delay');
  const first = f.now; one.busy();
  assert.equal(f.view(delayed, 'two').wait.until, first + 5 * minute);
  f.toNext(delayed); f.advance(sec); one.busy(); // a second claim of the first host moves nothing
  f.now = first + 5 * minute - 1; assert.equal(two.poll(), null);
  f.now = first + 5 * minute; assert.ok(two.take());
  const g = setup(t, { hosts: ['one', 'two'] }), pilot = g.agent('one'), rest = g.agent('two'); pilot.poll(); rest.poll();
  const rollout = g.order('linux', ['one', 'two'], { pilots: ['one'] });
  g.due(); pilot.busy();
  assert.equal(rest.poll(), null); assert.equal(g.view(rollout, 'two').wait.reason, 'pilot');
  g.toNext(rollout); const again = pilot.take(); g.advance(sec); pilot.report(again, DONE);
  assert.equal(rest.poll(), null, 'released only after a clean inventory of the pilot');
  g.advance(sec); pilot.updates = []; pilot.installed = listed('openssl', '2'); pilot.poll();
  assert.ok(rest.take());
});

test('Q-07: retries that end pause a rollout like any other failed pilot', t => {
  const f = setup(t, { hosts: ['one', 'two'] }), pilot = f.agent('one'); f.agent('two').poll(); pilot.poll();
  const plan = f.order('linux', ['one', 'two'], { pilots: ['one'] }); f.due();
  while (f.row(plan).state === 'waiting') { f.toNext(plan); pilot.busy(); }
  f.get('');
  assert.equal(f.row(plan, 'two').state, 'action');
  assert.equal(f.get('').plans.find(p => p.id === plan).cancelled, 1);
});

test('Q-08: an unknown result on one channel blocks the whole host', t => {
  const f = setup(t, { os: 'Windows' }), wu = f.agent('one', 'windows-update'), winget = f.agent('one', 'winget');
  wu.updates = [offer('KB5000001')]; winget.updates = [offer('App.One')]; wu.poll(); winget.poll();
  f.order('windows-update', ['one'], { packages: 'KB5000001' }); f.order('winget', ['one'], { packages: 'App.One' });
  f.due();
  wu.report(wu.take(), { state: 'unknown', code: 'OUTCOME_UNKNOWN', message: 'x' });
  f.advance(10 * minute);
  assert.equal(winget.poll(), null); assert.equal(wu.poll(), null);
});

test('Q-09: a job that no agent took is missed; it is not offered late', t => {
  const f = setup(t), a = f.agent('one'); a.poll();
  const plan = f.order('linux', ['one'], { window: 5 }); f.due();
  assert.equal(f.view(plan).wait.reason, 'ready');
  f.advance(5 * minute);
  assert.equal(a.poll(), null);
  assert.equal(f.row(plan).state, 'missed'); assert.equal(f.attempts(plan).length, 0);
});

test('R-01 R-02: a safe busy result waits; the next attempt has a new ID and the same order', t => {
  const f = setup(t), a = f.agent('one'); a.poll();
  const plan = f.order('linux', ['one']); f.due();
  const deadline = f.db.prepare('SELECT deadline FROM schedule_run').get().deadline;
  const first = a.busy(), busyAt = f.now;
  let row = f.row(plan);
  assert.deepEqual([row.state, row.finished, row.report, row.attempt_count, row.first_busy_at], ['waiting', null, null, 1, busyAt]);
  assert.equal(row.next_eligible_at, busyAt + 65 * sec);
  const view = f.view(plan);
  assert.equal(view.wait.reason, 'busy'); assert.deepEqual([view.attempts.count, view.attempts.max, view.attempts.next], [1, 6, row.next_eligible_at]);
  assert.match(view.attempts.lastBusy.message, /not started/);
  f.now = row.next_eligible_at - 1; assert.equal(a.poll(), null);
  f.advance(1);
  const second_ = a.take();
  assert.notEqual(second_.id, first.id); assert.notEqual(second_.reservation, first.reservation); assert.equal(second_.attempt, 2);
  assert.deepEqual([second_.action, second_.packages, second_.deadline], [first.action, first.packages, busyAt + busyPolicy.budget], 'K08: nothing starts after the half hour of the retries');
  assert.equal(f.db.prepare('SELECT deadline FROM schedule_run').get().deadline, deadline);
  a.report(second_, DONE);
  row = f.row(plan);
  assert.deepEqual([row.state, row.attempt_count], ['installed', 2]);
  // U-01: the busy attempt stays visible after the success.
  assert.deepEqual(f.view(plan).attempts.history.map(h => h.outcome), ['busy', 'installed']);
  assert.equal(new Set(f.attempts(plan).map(x => x.attempt_id)).size, 2);
});

test('R-03: growing pauses within their limits and never more than six claimed attempts', t => {
  for (const jitter of [0, 0.5, 1]) {
    const f = setup(t, { jitter: () => jitter }), a = f.agent('one'); a.poll();
    const plan = f.order('linux', ['one']); f.due();
    const pauses = [];
    for (;;) {
      a.busy();
      if (f.row(plan).state !== 'waiting') break;
      pauses.push((f.row(plan).next_eligible_at - f.now) / sec);
      f.toNext(plan);
    }
    assert.equal(pauses.length, 5);
    [60, 120, 240, 300, 300].forEach((s, i) => assert.ok(pauses[i] >= Math.max(s, 65) && pauses[i] <= Math.max(s * 1.1, 65) && pauses[i] <= 330, pauses.join()));
    const row = f.row(plan);
    assert.deepEqual([row.state, row.attempt_count, JSON.parse(row.report).code, JSON.parse(row.report).limit], ['action', 6, EXHAUSTED, 'attempts']);
    f.advance(10 * minute); assert.equal(a.poll(), null);
    assert.equal(f.attempts(plan).length, 6);
  }
  assert.throws(() => { busyPolicy.backoff[0] = 1; }, TypeError);
});

test('R-04 R-05: neither the start window nor thirty minutes are exceeded, and the deadline never moves', t => {
  const f = setup(t), a = f.agent('one'); a.poll();
  const short = f.order('linux', ['one'], { window: 5 }); f.due();
  const deadline = f.db.prepare('SELECT deadline FROM schedule_run').get().deadline;
  while (f.row(short).state === 'waiting') { f.toNext(short); a.busy(); }
  assert.ok(f.now < deadline);
  assert.deepEqual([JSON.parse(f.row(short).report).code, JSON.parse(f.row(short).report).limit], [EXHAUSTED, 'start window']);
  assert.equal(f.db.prepare('SELECT deadline FROM schedule_run').get().deadline, deadline);
  const g = setup(t), b = g.agent('one'); b.poll();
  const long = g.order('linux', ['one'], { window: 720 }); g.due(); b.busy();
  const first = g.now;
  g.advance(29 * minute); b.raw(); assert.equal(g.row(long).state, 'waiting', 'an agent that was away');
  g.now = first + busyPolicy.budget; assert.equal(b.poll(), null);
  assert.deepEqual([g.row(long).state, JSON.parse(g.row(long).report).code], ['action', 'RETRY_NOT_POSSIBLE']);
  // An offer from just before the end cannot be claimed after it.
  const h = setup(t), c = h.agent('one'); c.poll(); const last = h.order('linux', ['one'], { window: 720 }); h.due(); c.busy();
  h.advance(30 * minute - sec); const job = c.poll(); assert.ok(job); h.advance(sec);
  assert.equal(c.claim(job), false); assert.equal(h.row(last).state, 'action');
});

test('R-06 F-04 F-05 U-03: the same report again gets the same answer and changes nothing', t => {
  const f = setup(t), a = f.agent('one'); a.poll();
  const plan = f.order('linux', ['one']); f.due();
  const job = a.take(), answers = [];
  answers.push(a.report(job, SAFE));
  const before = f.row(plan), events = f.db.prepare('SELECT count(*) AS n FROM host_agent_event').get().n;
  for (let i = 0; i < 9; i++) { f.advance(sec); if (i === 4) f.restart(); answers.push(a.report(job, SAFE)); }
  assert.ok(answers.every(x => JSON.stringify(x) === '{"ok":true}'));
  assert.deepEqual(f.row(plan), before);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM host_agent_event').get().n, events);
  assert.equal(f.events('job waits').length, 1);
  f.toNext(plan); const next = a.take(); a.report(next, DONE);
  const done = f.row(plan); f.advance(sec);
  assert.deepEqual(a.report(next, DONE), { ok: true }); assert.deepEqual(f.row(plan), done);
  assert.equal(f.events('installation').length, 1);
});

test('R-07 S-02: old, foreign and unknown attempts change nothing', t => {
  const f = setup(t, { hosts: ['one', 'two'] }), a = f.agent('one'), b = f.agent('two'); a.poll(); b.poll();
  const plan = f.order('linux', ['one']); f.due();
  const old = a.busy(); f.toNext(plan); const now = a.take(), before = f.row(plan), attempt = f.attempts(plan)[1];
  assert.deepEqual(a.report(old, DONE), { ok: true, stale: true });
  assert.deepEqual(a.report(old, DONE), { ok: true, stale: true });
  assert.equal(f.events('stale result').length, 1, 'recorded once');
  assert.equal(refused(() => a.report({ ...now, reservation: old.reservation }, DONE)), 404, 'reservation of another attempt');
  assert.equal(refused(() => f.call('report', { id: now.id, ...DONE }, a.token)), 404, 'no reservation');
  assert.equal(refused(() => a.report({ ...now, id: '00000000-0000-4000-8000-000000000000' }, DONE)), 404, 'unknown attempt');
  assert.equal(refused(() => b.report(now, DONE)), 404, 'S-01: token of another host');
  assert.equal(b.claim(now), false); assert.equal(a.claim(old), false);
  assert.deepEqual(a.report({ id: f.run(plan) }, DONE), { ok: true, stale: true }, 'the run is not a job ID');
  assert.deepEqual(f.row(plan), before); assert.deepEqual({ ...f.attempts(plan)[1] }, { ...attempt });
  assert.equal(a.claim(now), true, 'the lost answer to a claim');
  assert.equal(f.row(plan).attempt_count, 2);
});

test('R-08 F-01: a reservation that lapses is no attempt, and the old one cannot be claimed', t => {
  const f = setup(t), a = f.agent('one'); a.poll();
  const plan = f.order('linux', ['one']); f.due();
  const first = a.poll(); f.restart();
  f.advance(2 * minute);
  assert.equal(a.claim(first), false);
  const again = a.poll();
  assert.equal(again.id, first.id, 'never claimed, so the ID is kept'); assert.notEqual(again.reservation, first.reservation);
  assert.equal(a.claim(first), false); assert.equal(f.row(plan).attempt_count, 0);
  for (let i = 0; i < 20; i++) { f.advance(2 * minute); a.poll(); }
  assert.equal(f.attempts(plan).length, 1, 'no growing history');
  assert.equal(a.claim(a.poll() ?? (f.advance(2 * minute), a.poll())), true);
  assert.deepEqual([f.row(plan).attempt_count, f.attempts(plan)[0].sequence], [1, 1]);
});

test('R-09 R-10: cancelling ends what waits and never what runs', t => {
  const f = setup(t), a = f.agent('one'); a.poll();
  const waiting = f.order('linux', ['one']); f.due(); a.busy(); f.toNext(waiting);
  const offered = a.poll();
  f.api('/cancel', { id: waiting });
  assert.equal(a.claim(offered), false); assert.equal(f.row(waiting).state, 'cancelled');
  assert.equal(f.events('job cancelled').length, 1); assert.equal(f.attempts(waiting)[1].outcome, 'cancelled');
  f.advance(66 * sec); assert.equal(a.poll(), null);
  const running = f.order('linux', ['one']); f.due(); const job = a.take();
  f.api('/cancel', { id: running }); assert.equal(f.row(running).state, 'running');
  a.report(job, SAFE);
  assert.deepEqual([f.row(running).state, JSON.parse(f.row(running).report).code], ['action', 'PACKAGE_MANAGER_BUSY']);
  f.advance(10 * minute); assert.equal(a.poll(), null);
});

test('R-11: two jobs never meet the same Guard minute', t => {
  for (const capable of [true, false]) {
    const f = setup(t), a = f.agent('one', 'linux', { capable }); a.updates = [offer('a'), offer('b')]; a.poll();
    f.order('linux', ['one'], { packages: 'a' }); const second_ = f.order('linux', ['one'], { packages: 'b' }); f.due();
    const job = a.take(), at = f.now; a.report(job, DONE);
    f.advance(64 * sec); assert.equal(a.poll(), null); assert.equal(f.view(second_).wait.reason, 'pause');
    f.advance(sec); assert.ok(a.take());
    assert.notEqual(Math.floor(at / minute), Math.floor(f.now / minute));
  }
});

test('R-12 R-13: a retry installs what was ordered or nothing', t => {
  const start = (extra = {}) => { const f = setup(t), a = f.agent('one'); Object.assign(a, extra); a.poll(); const plan = f.order('linux', ['one']); f.due(); a.busy(); f.toNext(plan); return { f, a, plan }; };
  const installed = v => [{ id: 'openssl', name: 'openssl', installed: v }];
  let { f, a, plan } = start(); a.updates = []; a.installed = installed('2');
  assert.equal(a.poll(), null); assert.equal(f.row(plan).state, 'noop'); assert.match(JSON.parse(f.row(plan).report).message, /started nothing/);
  for (const change of [{ updates: [offer('openssl', '3')] }, { updates: [], installed: installed('9') }, { updates: [], installed: [] }]) {
    ({ f, a, plan } = start()); Object.assign(a, change);
    assert.equal(a.poll(), null, JSON.stringify(change));
    assert.deepEqual([f.row(plan).state, JSON.parse(f.row(plan).report).code], ['action', 'CANDIDATE_CHANGED']);
    assert.equal(f.attempts(plan).length, 1);
  }
});

test('R-13: exceptions only narrow a waiting job', t => {
  const f = setup(t), a = f.agent('one'); a.updates = [offer('openssl'), offer('curl'), offer('vim')]; a.poll();
  const except = (pkg, remove) => f.api('/exceptions', { channel: 'linux', package: pkg, group: 'QA', reason: 'test', expires: f.now + 60 * minute, remove });
  except('curl');
  const plan = f.order('linux', ['one'], { packages: '' }); f.due();
  assert.deepEqual(a.busy().excluded, ['curl']);
  except('curl', true); except('vim');
  f.toNext(plan);
  const next = a.take();
  assert.deepEqual(next.excluded, ['curl', 'vim']); assert.deepEqual(next.packages, [], 'still the same order');
  a.report(next, SAFE); f.toNext(plan);
  const named = setup(t), b = named.agent('one'); b.poll(); const one = named.order('linux', ['one']); named.due(); b.busy();
  named.api('/exceptions', { channel: 'linux', package: 'openssl', group: 'QA', reason: 'test', expires: named.now + 60 * minute });
  named.toNext(one); assert.equal(b.poll(), null); assert.equal(named.row(one).state, 'action');
});

test('R-02: a retry needs an inventory from after the busy result, and a failed one is not repeated at every contact', t => {
  const f = setup(t), a = f.agent('one'); a.poll();
  const plan = f.order('linux', ['one']); f.due(); a.busy();
  f.advance(sec); assert.equal(a.raw().inventoryDue, false, 'not before the retry is due');
  f.toNext(plan); assert.equal(f.view(plan).wait.reason, 'inventory', 'the one from before the busy result does not count');
  assert.equal(a.raw().inventoryDue, true);
  a.failScan = true; assert.equal(a.poll(), null); assert.equal(f.view(plan).wait.reason, 'inventory');
  let scans = 0;
  for (let i = 0; i < 6; i++) { f.advance(45 * sec); if (a.raw().inventoryDue) scans++; }
  assert.equal(scans, 0);
  f.advance(45 * sec); a.failScan = false; assert.ok(a.poll(), 'again after five minutes');
});

test('S-04 S-07 S-08: only the complete, consistent statement of a claimed attempt is retried', t => {
  const cases = {
    'no disposition': [{ ...SAFE, retryDisposition: undefined }, 'action'], 'other disposition': [{ ...SAFE, retryDisposition: 'safe_pre_mutation_busy' }, 'action'],
    'array': [{ ...SAFE, retryDisposition: ['SAFE_PRE_MUTATION_BUSY'] }, 'action'], 'mutation not stated': [{ ...SAFE, mutationStarted: undefined }, 'action'],
    'mutation stated': [{ ...SAFE, mutationStarted: true }, 'unknown'], 'mutation as text': [{ ...SAFE, mutationStarted: 'false' }, 'unknown'],
    'partial result': [{ ...SAFE, installed: 'openssl 1 → 2' }, 'unknown'], 'output': [{ ...SAFE, packageOutput: 'Setting up' }, 'unknown'], 'restart': [{ ...SAFE, reboot: true }, 'unknown'],
    'partial result without the claim': [{ ...SAFE, code: undefined, message: 'One of two', installed: 'openssl 1 → 2', retryDisposition: undefined, mutationStarted: undefined }, 'action'],
    'failed': [{ ...SAFE, state: 'failed' }, 'failed'], 'unknown': [{ ...SAFE, state: 'unknown' }, 'unknown'],
    ...Object.fromEntries(['GUARD_REPLAY_OR_RATE_LIMIT', 'GUARD_POLICY_INVALID', 'INTEGRITY_CHECK_FAILED', 'APPROVAL_REQUIRED', 'START_WINDOW_EXPIRED', 'PATCH_NOT_ALLOWED',
      'PACKAGE_STATE_UNREADABLE', 'RESTART_PENDING', 'CLAIM_ABANDONED', 'INTERRUPTED_BEFORE_MUTATION', 'NOT_A_CODE'].map(code => [code, [{ ...SAFE, code }, 'action']]))
  };
  for (const [name, [result, state]] of Object.entries(cases)) {
    const f = setup(t), a = f.agent('one'); a.poll(); const plan = f.order('linux', ['one']); f.due();
    a.report(a.take(), result);
    const row = f.row(plan);
    assert.deepEqual([row.state, row.first_busy_at], [state, null], name);
    if (name.startsWith('partial result')) assert.equal(JSON.parse(row.report).installed, 'openssl 1 → 2');
    f.advance(10 * minute); assert.equal(a.poll(), null, name); assert.equal(f.attempts(plan).length, 1, name);
    if (state === 'unknown') assert.equal(active(f)[0].n, 1, 'the host stays blocked');
  }
});

test('S-05 S-10: rights, hold, maintenance hours and removal are asked again at every offer and claim', t => {
  const rights = { account: 'root', patch: true, bulk: true, reboot: true };
  const start = () => { const f = setup(t), a = f.agent('one'); a.permissions = rights; a.poll(); const plan = f.order('linux', ['one']); f.due(); a.busy(); f.toNext(plan); return { f, a, plan }; };
  let { f, a, plan } = start(); a.permissions = { ...rights, patch: false, bulk: false };
  assert.equal(a.poll(), null); assert.deepEqual([f.row(plan).state, JSON.parse(f.row(plan).report).code], ['action', 'PATCH_NOT_ALLOWED']);
  ({ f, a, plan } = start()); const job = a.poll();
  f.schedule.ops.save({ ...f.schedule.ops.settings(), windows: [{ key: 'group', value: 'QA', start: '00:00', end: '00:01', days: [0] }] });
  assert.equal(a.claim(job), false); assert.equal(f.row(plan).state, 'waiting'); assert.equal(a.poll(), null); assert.equal(f.view(plan).wait.reason, 'window');
  ({ f, a, plan } = start()); const held = a.poll(); a.hold = { code: 'OUTCOME_UNKNOWN', since: 1 }; a.raw();
  assert.equal(a.claim(held), false); f.advance(2 * minute); assert.equal(a.poll(), null); assert.equal(f.view(plan).wait.reason, 'hold');
  ({ f, a, plan } = start()); const gone = a.poll();
  f.api('/host-removal', { host: 'one', confirmed: true });
  assert.equal(a.claim(gone), false); assert.equal(f.row(plan).state, 'cancelled');
});

test('S-09: a revoked token claims nothing, and its running attempt becomes unknown', t => {
  const f = setup(t), a = f.agent('one'); a.poll(); const plan = f.order('linux', ['one']); f.due(); a.busy(); f.toNext(plan);
  const job = a.take(); f.api('/runner', { host: 'one', channel: 'linux', revoke: true });
  assert.equal(refused(() => a.claim(job)), 401); assert.equal(refused(() => a.report(job, DONE)), 401);
  assert.equal(f.row(plan).state, 'unknown'); assert.deepEqual([f.attempts(plan)[1].status, f.attempts(plan)[1].outcome], ['finished', 'unknown']);
});

test('S-11: no reservation, hash or token in anything that a page or export can read', t => {
  const f = setup(t), a = f.agent('one'); a.poll(); const plan = f.order('linux', ['one']); f.due();
  const job = a.take(); a.report(job, { ...SAFE, message: '<img src=x onerror=1> https://user:pw@host/ \u001b[31m' }); f.toNext(plan); const next = a.poll();
  const pages = JSON.stringify([f.get(''), f.view(plan), f.get('/agents'), f.get('/host-activity', { host: 'one' }), f.get('/host-summary', { host: 'one' }), f.get('/rollout'), f.schedule.ops.health()]);
  for (const secret of [job.reservation, next.reservation, a.token, 'onerror', 'user:pw']) assert.ok(!pages.includes(secret), secret);
  assert.ok(!/reservation|token_hash|report_hash/.test(pages));
  const stored = JSON.stringify(f.db.prepare('SELECT hex(reservation) AS r FROM schedule_attempt').all());
  assert.ok(!stored.toLowerCase().includes(job.reservation), 'only a hash is stored');
});

test('F-02 F-03: silence after a claim never starts another attempt', t => {
  const f = setup(t), a = f.agent('one'); a.poll(); const plan = f.order('linux', ['one']); f.due(); const job = a.take();
  f.restart();
  for (let i = 0; i < 13; i++) { f.advance(59 * minute); assert.equal(a.poll(), null); }
  assert.equal(f.row(plan).state, 'unknown'); assert.equal(f.attempts(plan).length, 1);
  assert.deepEqual(a.report(job, SAFE), { ok: true, late: true }, 'a late safe result is evidence, not a release');
  assert.equal(f.row(plan).state, 'unknown'); assert.equal(a.poll(), null);
  f.advance(minute); f.api('/inventory/rescan', { host: 'one', channel: 'linux' }); a.poll();
  f.api('/release', { id: f.run(plan), host: 'one', state: 'unknown', confirmed: true, attestation: { noActiveMutation: true, packageStateChecked: true, note: 'Checked on the host.' } });
  assert.equal(f.row(plan).state, 'action'); f.advance(10 * minute); assert.equal(a.poll(), null, 'a released job is not retried');
  assert.deepEqual(a.report(job, DONE), { ok: true, stale: true });
});

test('F-02: an abandoned claim and a damaged journal end the job', t => {
  const f = setup(t), a = f.agent('one'); a.poll(); let plan = f.order('linux', ['one']); f.due();
  const lost = a.poll();
  assert.deepEqual(a.report(lost, { state: 'action', code: 'CLAIM_ABANDONED', message: 'x' }), { ok: true, stale: true }, 'the claim never arrived');
  assert.equal(f.row(plan).state, 'waiting');
  f.advance(2 * minute); assert.equal(a.claim(a.poll()), true);
  a.raw({ agentRecovery: { journalInvalid: true } });
  assert.deepEqual([f.row(plan).state, f.attempts(plan)[0].outcome], ['unknown', 'unknown']);
});

test('W-08: a restart is one attempt and is never repeated', t => {
  const f = setup(t, { os: 'Windows' }), wu = f.agent('one', 'windows-update'), winget = f.agent('one', 'winget');
  winget.updates = [offer('App.One')]; wu.poll(); winget.poll();
  const reboot = f.order('reboot', ['one']); f.order('winget', ['one'], { packages: 'App.One' }); f.due();
  const job = wu.take(); assert.equal(winget.poll(), null, 'no package job while the restart is open');
  assert.equal(f.view(reboot).attempts.max, 1);
  wu.report(job, SAFE);
  assert.deepEqual([f.row(reboot).state, JSON.parse(f.row(reboot).report).code], ['action', 'PACKAGE_MANAGER_BUSY']);
  f.advance(10 * minute); assert.equal(wu.poll(), null);
});

test('C-01: agents of 3.3.0 get what they always got, and busy ends the job', t => {
  const f = setup(t, { hosts: ['one', 'two'], managed: { two: 'Windows' } }), linux = f.agent('one', 'linux', { capable: false }), windows = f.agent('two', 'windows-update', { capable: false });
  windows.updates = [offer('KB5000001')]; linux.poll(); windows.poll();
  for (const [a, action, packages] of [[linux, 'linux', 'openssl'], [windows, 'windows-update', 'KB5000001']]) {
    const plan = f.order(action, [a.host], { packages }); f.due();
    const reply = a.raw(), job = reply.job;
    assert.deepEqual(Object.keys(job).sort(), ['action', 'deadline', 'id', 'packages', 'reservation']);
    assert.equal(job.id, f.run(plan)); assert.ok(!('jobAttemptsV1' in reply));
    assert.equal(a.claim(job), true); a.report(job, SAFE);
    assert.deepEqual([f.row(plan, a.host).state, f.attempts(plan, a.host).length], ['action', 0]);
    assert.equal(f.view(plan, a.host).attempts, undefined);
  }
  assert.deepEqual(f.get('/agents').runners.map(r => r.busyRetry), [false, false]);
});

test('C-01: a job that an agent of 3.3.0 has claimed ends as before when the agent is upgraded meanwhile', t => {
  const f = setup(t), a = f.agent('one', 'linux', { capable: false }); a.poll(); const plan = f.order('linux', ['one']), next = f.order('linux', ['one']); f.due();
  const job = a.take(); a.capable = true; assert.equal(a.poll(), null);
  a.report(job, SAFE); assert.deepEqual([f.row(plan).state, f.row(plan).retry_protocol], ['action', 0]);
  f.advance(66 * sec); assert.equal(a.poll().attempt, 1); assert.equal(f.row(next).retry_protocol, 1);
});

test('C-04: a job with attempts never falls back to the run ID', t => {
  const f = setup(t), a = f.agent('one'); a.poll(); const plan = f.order('linux', ['one']); f.due();
  const job = a.take(); a.capable = false; a.raw();
  a.report(job, SAFE); assert.equal(f.row(plan).state, 'waiting', 'the protocol of a claimed attempt is fixed');
  f.toNext(plan); assert.equal(a.poll(), null); assert.equal(f.view(plan).wait.reason, 'agent');
  a.capable = true; const next = a.take(); assert.ok(next.attempt === 2 && next.id !== f.run(plan));
});

test('policy: retries can be lowered or switched off, never raised, and that applies at once', t => {
  const f = setup(t), a = f.agent('one'); a.poll(); const set = busyRetries => f.schedule.ops.save({ ...f.schedule.ops.settings(), busyRetries });
  for (const bad of [6, -1, 1.5, '5', null]) if (bad !== null) assert.throws(() => set(bad), /Check the policy/);
  const plan = f.order('linux', ['one']); f.due(); a.busy(); assert.equal(f.row(plan).state, 'waiting');
  const { busyRetries, ...older } = f.schedule.ops.settings();
  set(0); assert.equal(a.poll(), null);
  assert.equal(f.row(plan).state, 'action', 'switched off: what waits ends');
  f.schedule.ops.save({ ...older, revision: f.schedule.ops.settings().revision });
  assert.equal(f.schedule.ops.settings().busyRetries, 0, 'a page that does not know the setting does not change it');
  f.advance(66 * sec); const off = f.order('linux', ['one']); f.due(); a.busy();
  assert.deepEqual([f.row(off).state, JSON.parse(f.row(off).report).code], ['action', 'PACKAGE_MANAGER_BUSY']);
  f.db.prepare('UPDATE ops_config SET settings=json_set(settings,\'$.busyRetries\',99)').run();
  f.advance(66 * sec); const forged = f.order('linux', ['one']); f.due();
  for (let i = 0; i < 9 && f.row(forged).state === 'waiting'; i++) { f.toNext(forged); a.busy(); }
  assert.equal(f.row(forged).attempt_count, 6);
});

test('U-01 U-02 U-03: a waiting job is no issue, and every end has its own state', t => {
  const f = setup(t), a = f.agent('one'); a.poll(); const plan = f.order('linux', ['one']); f.due(); a.busy();
  const run = f.get('').runs[0];
  assert.deepEqual([run.waiting, run.retrying, run.issues, run.running], [1, 1, 0, 0]);
  const rows = state => f.get('/result', { id: f.run(plan), state }).total;
  assert.deepEqual([rows('waiting'), rows('issues'), rows('running')], [1, 0, 0]);
  assert.equal(f.schedule.ops.health()[0].job, 'None', 'no alert while it waits');
  assert.equal(f.get('/host-summary', { host: 'one' }).installation, undefined);
  assert.equal(f.api('/clear-completed', {}).removed, 0);
  while (f.row(plan).state === 'waiting') { f.toNext(plan); a.busy(); }
  assert.deepEqual([rows('waiting'), rows('issues')], [0, 1]);
  assert.match(f.view(plan).report.message, /Check the package manager on the host\. Create a new job after it is idle\./);
  assert.equal(f.events('retries ended').length, 1); assert.equal(f.events('job waits').length, 5); assert.equal(f.events('job attempt').length, 6);
});

test('U-01 U-02: the page names the reason and the attempts, and calls nothing an installation that is none', t => {
  const time = at => new Date(at).toISOString().slice(11, 16);
  const f = setup(t), a = f.agent('one'); a.poll(); const plan = f.order('linux', ['one']), later = f.order('linux', ['one'], { packages: 'curl' }); f.due();
  const deadline = f.get('/result', { id: f.run(plan) }).deadline;
  assert.equal(jobWait(f.view(plan), time).label, 'Waiting for agent'); assert.equal(jobAttempts(f.view(plan), deadline, time), null);
  a.poll(); assert.equal(jobWait(f.view(plan), time).label, 'Waiting for agent', 'a reservation is no installation');
  f.advance(2 * minute); a.busy();
  assert.equal(jobWait(f.view(plan), time).label, 'Waiting for package manager');
  assert.equal(jobAttempts(f.view(plan), deadline, time).summary, 'Attempt 1/6 · next eligible 10:04 · retries end 10:33 · start window ends 11:01');
  assert.match(jobWait(f.view(later), time).text, /Next on this host: linux openssl\. Position 2 on this host\./);
  f.toNext(plan); const job = a.take(); assert.equal(jobWait(f.view(plan), time), null);
  assert.equal(jobWait(f.view(later), time).label, 'Queued'); a.report(job, DONE);
  const done = jobAttempts(f.view(plan), deadline, time);
  assert.equal(done.summary, 'Attempt 2/6'); assert.deepEqual(done.lines.map(l => l.split(' · ').slice(2).join(' · ')), ['Package manager busy · nothing was started', 'Completed']);
  assert.equal(jobWait({ state: 'waiting', wait: { reason: 'constructor' } }, time).label, 'Waiting', 'an unknown reason is said to be unknown');
  // Every reason that the server can give has a text.
  const source = readFileSync(new URL('../schedule.mjs', import.meta.url), 'utf8');
  const given = new Set([...source.slice(source.indexOf('function held('), source.indexOf('// --- Attempts')).matchAll(/(?:return|\?|:) '([a-z]+)'/g)].map(m => m[1]));
  assert.ok(given.size >= 14); for (const reason of given) assert.ok(waitReasons.includes(reason), reason);
});

test('a host takes no more than a hundred waiting jobs, and nothing is stored half', t => {
  const f = setup(t, { hosts: ['one', 'two'] }); f.agent('one'); f.agent('two');
  for (let i = 0; i < 100; i++) f.order('linux', ['one'], { packages: 'p' + i });
  f.due();
  const plans = () => f.db.prepare('SELECT count(*) AS n FROM schedule_plan').get().n, before = plans();
  assert.equal(refused(() => f.order('linux', ['two', 'one'])), 409); assert.equal(plans(), before);
  f.order('linux', ['two']); f.order('trivy', ['one'], { packages: '' });
});

test('D-01 D-02: a database of 3.4.0 keeps its history and its blocks, and old busy results stay closed', t => {
  const dir = mkdtempSync(join(tmpdir(), 'pph-queue-')); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'patchplan-home.sqlite'), old = openDatabase(file, { steps: [], target: 1 });
  const states = { waiting: null, running: null, unknown: 5, action: 5, installed: 5 }, now = Date.parse('2026-12-01T10:00:00Z');
  old.prepare('INSERT INTO rollout_workspace VALUES(1,1,?)').run(JSON.stringify({ hosts: Object.keys(states).map(id => ({ id, name: id, os: 'Linux', group: 'QA' })) }));
  old.exec("INSERT INTO schedule_plan(id,name,action,packages,targets,wall,repeat,window_minutes,parallel) VALUES('p','p','linux','[]','[]','2026-12-01T10:00','once',60,9)");
  old.prepare("INSERT INTO schedule_run(id,plan_id,due,deadline,action,packages,parallel) VALUES('r','p',?,?,'linux','[]',9)").run(now, now + 60 * minute);
  for (const [host, finished] of Object.entries(states)) old.prepare("INSERT INTO schedule_result(run_id,host,hostname,channel,state,started,finished,report) VALUES('r',?,?,'linux',?,?,?,?)")
    .run(host, host, host, host === 'waiting' ? null : now, finished, host === 'action' ? '{"code":"PACKAGE_MANAGER_BUSY","message":"busy"}' : null);
  old.close();
  t.mock.method(console, 'log', () => {});
  let db = openDatabase(file); db.close(); db = openDatabase(file); // the second start changes nothing
  t.after(() => db.close());
  scheduler(db, () => now + 1).tick();
  const rows = db.prepare('SELECT state,retry_protocol,attempt_count,active_attempt_id FROM schedule_result ORDER BY rowid').all();
  assert.deepEqual(rows.map(r => r.state), Object.keys(states));
  assert.ok(rows.every(r => r.retry_protocol === 0 && r.attempt_count === 0 && r.active_attempt_id === null));
  assert.equal(db.prepare('SELECT count(*) AS n FROM schedule_attempt').get().n, 0);
  assert.equal(db.prepare('PRAGMA integrity_check').get().integrity_check, 'ok'); assert.equal(db.prepare('PRAGMA foreign_key_check').all().length, 0);
});

test('D-03: a restored backup starts nothing, and results of its attempts release nothing', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'pph-queue-')); t.after(() => rmSync(dir, { recursive: true, force: true })); mkdirSync(join(dir, 'backups'));
  const live = openDatabase(join(dir, 'patchplan-home.sqlite')), f = setup(null, { db: live, hosts: ['retry', 'offered', 'running'] });
  const agents = f.hosts.map(h => f.agent(h.id)); agents.forEach(a => a.poll());
  const plan = f.order('linux', f.hosts.map(h => h.id)); f.due();
  agents[0].busy(); const offered = agents[1].poll(), running = agents[2].take();
  const name = 'patchplan-1700000000000-12345678-1234-1234-1234-123456789012.sqlite'; await backup(live, join(dir, 'backups', name));
  const restored = new DatabaseSync(await restore(dir, name, { tokens: 'keep' })); live.close();
  t.after(() => restored.close());
  const g = setup(null, { db: restored, hosts: ['retry', 'offered', 'running'] }); g.now = f.now + minute;
  assert.deepEqual(f.hosts.map(h => g.row(plan, h.id).state), ['cancelled', 'cancelled', 'unknown']);
  assert.equal(restored.prepare("SELECT count(*) AS n FROM schedule_attempt WHERE status<>'finished'").get().n, 0);
  const call = (path, body, a) => g.call(path, body, a.token);
  assert.equal(call('poll', { claim: { id: offered.id, reservation: offered.reservation } }, agents[1]).accepted, false);
  assert.deepEqual(call('report', { id: running.id, reservation: running.reservation, ...SAFE }, agents[2]), { ok: true, late: true });
  assert.equal(g.row(plan, 'running').state, 'unknown');
});

test('simulation: eight hosts, both generations, random busy periods, lost answers and restarts', t => {
  // A small deterministic generator, so that a failure can be repeated.
  let seed = 341; const random = () => (seed = (seed * 48271) % 2147483647) / 2147483647, chance = p => random() < p;
  const hosts = Array.from({ length: 8 }, (_, i) => 'h' + i), managed = Object.fromEntries(hosts.slice(4).map(h => [h, 'Windows']));
  const f = setup(t, { hosts, managed, jitter: random }), agents = [], packages = Array.from({ length: 10 }, (_, i) => i);
  for (const h of hosts) for (const channel of managed[h] ? ['windows-update', 'winget'] : ['linux']) {
    const a = f.agent(h, channel, { capable: chance(0.7) });
    a.updates = packages.map(i => offer(channel === 'windows-update' ? 'KB500000' + i : 'pkg.' + i)); a.poll(); agents.push(a);
  }
  const guard = { ids: new Set(), slots: new Set() }, started = new Map(), busyUntil = new Map(), working = new Map();
  const plans = [];
  for (const i of packages) for (const action of ['linux', 'windows-update', 'winget'])
    plans.push(f.order(action, hosts.filter(h => (managed[h] === 'Windows') === (action !== 'linux')), { packages: action === 'windows-update' ? 'KB500000' + i : 'pkg.' + i, window: 240 }));
  f.due();
  for (let step = 0; step < 1200; step++) {
    f.advance(15 * sec);
    if (chance(0.01)) f.restart();
    for (const h of hosts) if (!(busyUntil.get(h) > f.now) && chance(0.01)) busyUntil.set(h, f.now + random() * 12 * minute);
    for (const a of agents) {
      const current = working.get(a);
      if (current) { // running or a result whose answer was lost
        if (current.until > f.now) continue;
        a.report(current.job, current.result); if (chance(0.2)) a.report(current.job, current.result);
        if (chance(0.8)) working.delete(a);
        continue;
      }
      if (chance(0.6)) continue;
      const job = a.poll(); if (!job) continue;
      if (chance(0.1)) continue; // never claimed
      if (!a.claim(job)) continue;
      assert.ok(f.now < job.deadline);
      const slot = a.host + a.channel + Math.floor(f.now / minute), key = a.host + a.channel + job.packages[0];
      if (busyUntil.get(a.host) > f.now) { working.set(a, { job, until: f.now, result: SAFE }); continue; }
      assert.ok(![...working].some(([other, w]) => other !== a && other.host === a.host && w.until > f.now), 'no second change on ' + a.host);
      assert.ok(!guard.ids.has(a.host + job.id), 'Guard never sees an ID twice'); guard.ids.add(a.host + job.id);
      assert.ok(!guard.slots.has(slot), 'one admission in a minute'); guard.slots.add(slot);
      started.set(key, (started.get(key) ?? 0) + 1);
      working.set(a, { job, until: f.now + random() * 3 * minute, result: DONE });
    }
    for (const r of active(f)) assert.equal(r.n, 1);
  }
  const rows = f.db.prepare('SELECT * FROM schedule_result').all();
  assert.ok([...started.values()].every(n => n === 1), 'nothing was installed twice');
  assert.equal(rows.length, 120); assert.ok(rows.every(r => !['waiting', 'running', 'unknown'].includes(r.state)), 'every order has an end');
  assert.equal(rows.filter(r => r.state === 'installed').length, started.size);
  assert.ok(rows.some(r => r.attempt_count > 1 && r.state === 'installed') && rows.every(r => r.attempt_count <= 6));
  assert.ok(rows.filter(r => r.state === 'action').every(r => /PACKAGE_MANAGER_BUSY/.test(r.report)));
});

// --- After the independent review: what a job may install (M01) and whom a hold stops (M04) ----------------
const listed = (id, version, more = {}) => [{ id, name: id, installed: version, latestSource: 'winget', ...more }];
const choose = (f, pkg, version, { host = 'one', channel = 'linux', when = 'now', wall } = {}) => f.api('/patches', { channel, package: pkg, when, wall,
  selected: [{ ...seen(f, channel, pkg, host).pick, version }], requestId: crypto.randomUUID(), parallel: 1 }).id;
const ended = (f, plan) => [f.row(plan).state, JSON.parse(f.row(plan).report).code ?? null, f.attempts(plan).length];

test('M01 R-12: an order for an offered version is for that version from the order on', t => {
  for (const capable of [true, false]) {
    const start = () => { const f = setup(t), a = f.agent('one', 'linux', { capable }); a.poll();
      const plan = choose(f, 'openssl', '2', { when: 'scheduled', wall: wallTime(f.now + 60 * minute) }); return { f, a, plan }; };
    const later = (f, a) => { f.api('/inventory/rescan', { host: 'one', channel: 'linux' }); a.poll(); f.advance(60 * minute); f.get(''); };
    let { f, a, plan } = start(); later(f, a);
    const job = a.take(); assert.deepEqual(job.versions, capable ? { openssl: '2' } : undefined); a.report(job, DONE);
    // Another version was offered before the first attempt: nothing is sent.
    ({ f, a, plan } = start()); a.updates = [offer('openssl', '3')]; later(f, a);
    assert.equal(a.poll(), null); assert.deepEqual(ended(f, plan), ['action', 'CANDIDATE_CHANGED', 0]);
    assert.match(f.events('job ended')[0].message, /no longer offered: openssl 2, winget\./);
    // Two versions of the same package, and none.
    for (const [updates, code] of [[[offer('openssl', '2'), offer('openssl', '3')], 'CANDIDATE_UNCLEAR'], [[], 'CANDIDATE_CHANGED']]) {
      ({ f, a, plan } = start()); a.updates = updates; later(f, a);
      assert.equal(a.poll(), null); assert.deepEqual(ended(f, plan), ['action', code, 0]);
    }
    // R-12: already installed according to a complete inventory. An incomplete one proves nothing.
    ({ f, a, plan } = start()); a.updates = []; a.installed = listed('openssl', '2'); later(f, a);
    assert.equal(a.poll(), null); assert.deepEqual(ended(f, plan), ['noop', null, 0]);
    ({ f, a, plan } = start()); later(f, a);
    f.db.prepare("UPDATE runner_inventory SET payload=json_set(payload,'$.updates',json('[]'),'$.installedPackages.rows',json(?),'$.installedPackages.total',2)").run(JSON.stringify(listed('openssl', '2')));
    assert.equal(a.poll(), null); assert.deepEqual(ended(f, plan), ['action', 'CANDIDATE_CHANGED', 0]);
  }
});

test('K02-T2 M01: the version is compared again when the job is claimed', t => {
  for (const capable of [true, false]) for (const chosen of [true, false]) {
    const f = setup(t), a = f.agent('one', 'linux', { capable }); a.poll();
    const plan = chosen ? choose(f, 'openssl', '2') : f.order('linux', ['one']); f.due();
    const job = a.poll(); assert.ok(job);
    f.db.prepare("UPDATE runner_inventory SET payload=json_set(payload,'$.updates[0].candidate','3')").run(); // a scan that came in between
    assert.equal(a.claim(job), false);
    assert.equal(f.row(plan).state, 'waiting'); assert.equal(f.row(plan).attempt_count, 0);
    const next = a.poll();
    if (chosen) { assert.equal(next, null); assert.equal(ended(f, plan)[1], 'CANDIDATE_CHANGED'); }
    else { assert.equal(next, null, 'the run was bound when it was offered'); assert.equal(ended(f, plan)[1], 'CANDIDATE_CHANGED'); assert.match(f.events('job ended')[0].message, /openssl 2, winget\./); }
  }
});

test('K02-T4 R-12: without one version for every package there is no attempt at all, and an older agent gets one', t => {
  const cases = [[[offer('openssl', '')], 'openssl', 'CANDIDATE_UNCLEAR'], [[offer('openssl', '2'), offer('openssl', '3')], 'openssl', 'CANDIDATE_UNCLEAR'], [[offer('curl')], 'openssl', null],
    [[offer('openssl'), offer('curl', '')], 'openssl\ncurl', 'CANDIDATE_UNCLEAR'], [[offer('openssl')], 'openssl\ncurl', null], [[offer('openssl', '')], 'openssl\ncurl', 'CANDIDATE_UNCLEAR']];
  for (const [updates, packages, code] of cases) for (const restricted of [false, true]) {
    const f = setup(t), a = f.agent('one'); a.restricted = restricted; a.updates = updates; a.poll();
    const plan = f.order('linux', ['one'], { packages }); f.due();
    assert.equal(a.poll(), null, packages); assert.deepEqual(ended(f, plan), ['action', code, 0], packages);
    if (!code) assert.match(JSON.parse(f.row(plan).report).message, /^No update is offered for: (openssl|curl)\. .*Nothing was started\.$/);
    assert.equal(f.schedule.ops.expected('one', f.run(plan)), null, 'never a part of the versions');
    f.advance(10 * minute); assert.equal(a.poll(), null);
    // An agent of 3.3.0 cannot take versions. It decides alone, once, as before.
    const g = setup(t), old = g.agent('one', 'linux', { capable: false }); old.updates = updates; old.poll();
    const legacy = g.order('linux', ['one'], { packages }); g.due();
    const job = old.take(); assert.equal(job.versions, undefined); old.report(job, SAFE);
    assert.deepEqual([g.row(legacy).state, g.row(legacy).next_eligible_at], ['action', null]); g.advance(10 * minute); assert.equal(old.poll(), null);
  }
  const f = setup(t), a = f.agent('one'); a.updates = [offer('openssl', '')]; a.poll();
  assert.equal(refused(() => choose(f, 'openssl', '')), 409, 'no order for a version that nobody knows');
});

test('K02-T1 K02-T3 R-13: the first attempt gets every version, a retry the same ones; an order for everything has none', t => {
  const f = setup(t), a = f.agent('one'); a.updates = [offer('openssl'), offer('curl', '7')]; a.poll();
  const named = f.order('linux', ['one'], { packages: 'openssl\ncurl' }); f.due();
  assert.deepEqual(a.busy().versions, { openssl: '2', curl: '7' }); f.toNext(named);
  const again = a.take(); assert.deepEqual(again.versions, { openssl: '2', curl: '7' }); a.report(again, DONE);
  f.advance(66 * sec);
  const all = f.order('linux', ['one'], { packages: '' }); f.due();
  a.updates = [offer('openssl', '8')];
  a.busy(); f.toNext(all); a.updates = [offer('openssl', '9'), offer('vim')];
  const bulk = a.take(); assert.deepEqual([bulk.packages, bulk.versions, bulk.attempt], [[], undefined, 2]);
});

test('X-01 X-02: a Windows update is its UpdateID and revision, never its KB or title', t => {
  const kb = (rev, more = {}) => ({ ...offer('KB2267602', rev), name: 'Definitions', ...more });
  const other = (rev, more = {}) => ({ ...kb(rev), identity: guid('KB99') + '.' + rev, ...more });
  const start = (updates = [kb('5')]) => { const f = setup(t, { os: 'Windows' }), a = f.agent('one', 'windows-update'); a.updates = updates; a.poll();
    const plan = choose(f, 'KB2267602', '', { channel: 'windows-update' }); f.get(''); return { f, a, plan }; };
  const next = (updates, installed, before = undefined) => { const { f, a, plan } = start(before); assert.ok(a.busy().versions.KB2267602); f.toNext(plan); a.updates = updates; a.installed = installed; return { f, a, plan, job: a.poll() }; };
  // The same updates: in another order, with another title.
  assert.deepEqual(next([kb('5', { name: 'Definitioner' })]).job.versions, { KB2267602: guid('KB2267602') + '.5' });
  const both = [kb('5'), other('1')]; assert.equal(next([...both].reverse(), undefined, both).job.versions.KB2267602.split('\n').length, 2);
  // The same KB and title, but not the same updates.
  for (const [what, updates, code] of [['revision', [kb('6')], 'CANDIDATE_CHANGED'], ['UpdateID', [other('5')], 'CANDIDATE_CHANGED'], ['one more', both, 'CANDIDATE_CHANGED'],
    ['one more under a second KB', [kb('5'), other('1', { id: 'KB1, KB2267602' })], 'CANDIDATE_CHANGED'], ['no identity', [kb('5', { identity: undefined })], 'CANDIDATE_UNCLEAR'],
    ['invalid identity', [kb('5', { identity: 'KB2267602.5' })], 'CANDIDATE_UNCLEAR'], ['twice', [kb('5'), kb('5')], 'CANDIDATE_UNCLEAR']]) {
    const { f, plan, job } = next(updates); assert.equal(job, null, what); assert.deepEqual(ended(f, plan), ['action', code, 1], what);
  }
  // Already installed: only exactly the same update, and only in a complete inventory.
  const row = rev => listed('KB2267602', 'KB2267602', { identity: guid('KB2267602') + '.' + rev });
  { const { f, plan, job } = next([], row('5')); assert.equal(job, null); assert.equal(ended(f, plan)[0], 'noop'); }
  { const { f, plan } = next([], row('5'), both); assert.equal(ended(f, plan)[0], 'action', 'one of two updates of the KB'); }
  for (const installed of [row('4'), listed('KB2267602', 'KB2267602'), []]) { const { f, plan } = next([], installed); assert.equal(ended(f, plan)[0], 'action'); }
  // No order for what cannot be identified. An agent of 3.3.0 cannot say it: its order names the KB, as before, and is never retried.
  const f = setup(t, { os: 'Windows', hosts: ['one', 'two'] }), a = f.agent('one', 'windows-update'), old = f.agent('two', 'windows-update', { capable: false });
  a.updates = [kb('5', { identity: undefined })]; old.updates = [kb('5', { identity: undefined })]; a.poll(); old.poll();
  assert.equal(refused(() => choose(f, 'KB2267602', '', { channel: 'windows-update' })), 409);
  a.updates = [kb('5')]; f.api('/inventory/rescan', { host: 'one', channel: 'windows-update' }); a.poll();
  const known = () => f.schedule.ops.version('one', 'windows-update', 'KB2267602'); assert.equal(known(), guid('KB2267602') + '.5');
  for (const part of ["'$.updateState','partial'", "'$.truncated',json('true')"]) {
    f.db.exec('SAVEPOINT x'); f.db.prepare(`UPDATE runner_inventory SET payload=json_set(payload,${part}) WHERE host='one'`).run(); assert.equal(known(), '', part); f.db.exec('ROLLBACK TO x; RELEASE x'); }
  const legacy = choose(f, 'KB2267602', '', { channel: 'windows-update', host: 'two' }); f.get('');
  const job = old.take(); assert.equal(job.versions, undefined); old.report(job, SAFE); assert.equal(f.row(legacy, 'two').state, 'action');
});

test('X-02: a new boot settles an unknown Windows installation only with the exact update', t => {
  for (const [rev, state] of [['4', 'unknown'], ['5', 'noop'], [undefined, 'unknown']]) {
    const f = setup(t, { os: 'Windows' }), a = f.agent('one', 'windows-update'); a.updates = [offer('KB5000001', '5')]; a.poll();
    const plan = f.order('windows-update', ['one'], { packages: 'KB5000001' }); f.due(); a.report(a.take(), { state: 'unknown', code: 'OUTCOME_UNKNOWN', message: 'x' });
    f.advance(10 * minute); const boot = f.now - minute;
    const reply = a.raw(); assert.equal(f.call('poll', { inventoryStart: reply.inventoryAttempt }, a.token).inventoryStartAccepted, true);
    a.raw({ inventoryAttempt: reply.inventoryAttempt, inventory: { ...scan([], listed('KB5000001', 'KB5000001', rev ? { identity: guid('KB5000001') + '.' + rev } : {})), updateIdentities: true, system: { boot } } });
    assert.equal(f.row(plan).state, state, String(rev));
  }
});

test('X-03: a WinGet program is its ID, version and source', t => {
  const app = (version, more = {}) => ({ ...offer('App.One', version), ...more });
  const start = (updates, installed) => { const f = setup(t, { os: 'Windows' }), a = f.agent('one', 'winget'); a.updates = [app('2')]; a.poll();
    const plan = choose(f, 'App.One', '2', { channel: 'winget', when: 'scheduled', wall: wallTime(f.now + 60 * minute) });
    a.updates = updates; a.installed = installed; f.api('/inventory/rescan', { host: 'one', channel: 'winget' }); a.poll(); f.advance(60 * minute); f.get(''); return { f, a, plan, job: a.poll() }; };
  assert.deepEqual(start([app('2')]).job.versions, { 'App.One': '2\nwinget' });
  for (const [what, updates, code] of [['source', [app('2', { source: 'private' })], 'CANDIDATE_CHANGED'], ['version', [app('3')], 'CANDIDATE_CHANGED'], ['two sources', [app('2'), app('2', { source: 'private' })], 'CANDIDATE_UNCLEAR'],
    ['no source', [app('2', { source: '' })], 'CANDIDATE_UNCLEAR'], ['no version', [app('')], 'CANDIDATE_UNCLEAR']]) {
    const { f, plan, job } = start(updates); assert.equal(job, null, what); assert.deepEqual(ended(f, plan), ['action', code, 0], what);
  }
  assert.equal(ended(...(({ f, plan }) => [f, plan])(start([], listed('App.One', '2'))))[0], 'noop');
  for (const installed of [listed('App.One', '2', { latestSource: 'private' }), listed('App.One', '1.9'), [...listed('App.One', '2'), ...listed('App.One', '2', { latestSource: 'private' })]])
    assert.equal(ended(...(({ f, plan }) => [f, plan])(start([], installed)))[0], 'action');
});

test('X-04: a host with the restricted profile gets the versions too, but no attempts', t => {
  const f = setup(t), a = f.agent('one'); a.restricted = true; a.poll();
  const plan = choose(f, 'openssl', '2'); f.get('');
  const job = a.take(); assert.deepEqual([job.versions, job.attempt, job.id], [{ openssl: '2' }, undefined, f.run(plan)]);
  a.report(job, SAFE); assert.equal(f.row(plan).state, 'action');
});

test('M01: jobs of one host never share versions, and an edited time keeps them', t => {
  const f = setup(t, { hosts: ['one', 'two'] }), a = f.agent('one'); a.updates = [offer('openssl'), offer('curl', '7')]; a.poll(); f.agent('two').poll();
  const first = f.order('linux', ['one']); f.due(); a.busy();
  const second_ = choose(f, 'curl', '7'); f.get('');
  assert.deepEqual([f.schedule.ops.expected('one', f.run(first)), f.schedule.ops.expected('one', f.run(second_))], [{ openssl: from('openssl') }, { curl: from('curl', '7') }]);
  f.toNext(first); const again = a.take(); assert.deepEqual(again.versions, { openssl: '2' }); a.report(again, DONE); f.advance(66 * sec);
  const other = a.take(); assert.deepEqual(other.versions, { curl: '7' }); a.report(other, DONE);
  f.advance(66 * sec); f.api('/inventory/rescan', { host: 'one', channel: 'linux' }); a.poll();
  const plan = choose(f, 'openssl', '2', { when: 'scheduled', wall: wallTime(f.now + 60 * minute) });
  const edit = change => { const p = f.get('/plan', { id: plan }); f.api('/edit', { id: plan, revision: p.revision, name: p.name, action: 'linux', packages: 'openssl', scope: 'selected', targets: ['one'],
    wall: wallTime(f.now + 90 * minute), repeat: 'once', window: 60, parallel: 1, all: true, ...change }); return f.get('/plan', { id: plan }).targets; };
  assert.equal(edit({})[0].version, from('openssl'));
  assert.deepEqual(edit({ targets: ['one', 'two'] }).map(x => x.version), [from('openssl'), undefined], 'a new host has no approved version');
  assert.equal(edit({ packages: 'curl' })[0].version, undefined, 'another order');
  assert.equal(f.db.prepare("SELECT count(*) AS n FROM ops_expected").get().n <= 2, true, 'finished jobs leave nothing behind');
});

test('M04: a local hold in one Windows channel stops both, and the claim of an older agent too', t => {
  for (const capable of [true, false]) {
    const f = setup(t, { os: 'Windows' }), wu = f.agent('one', 'windows-update'), winget = f.agent('one', 'winget', { capable });
    wu.updates = [offer('KB5000001')]; winget.updates = [offer('App.One')]; wu.poll(); winget.poll();
    const plan = f.order('winget', ['one'], { packages: 'App.One' }); f.due();
    const job = winget.poll(); assert.ok(job);
    wu.hold = { code: 'OUTCOME_UNKNOWN', since: 1 }; wu.raw();
    assert.equal(winget.claim(job), false); f.advance(2 * minute);
    assert.equal(winget.poll(), null); assert.equal(f.row(plan).state, 'waiting'); assert.equal(f.view(plan).wait.reason, 'hold');
    f.api('/inventory/rescan', { host: 'one', channel: 'winget' }); assert.equal(winget.raw().inventoryDue, true, 'reading goes on');
    wu.hold = null; wu.raw();
    assert.ok(winget.take(), 'released on the host');
  }
});

test('M03: every attempt keeps the original start window; the retry limits never extend it', t => {
  const f = setup(t), a = f.agent('one'); a.poll();
  const plan = f.order('linux', ['one'], { window: 20 }); f.due();
  const deadline = f.db.prepare('SELECT deadline FROM schedule_run').get().deadline;
  while (f.row(plan).state === 'waiting') { const job = a.busy(); assert.equal(job.deadline, deadline); if (f.row(plan).state === 'waiting') f.toNext(plan); }
  assert.ok(f.now < deadline); assert.equal(f.row(plan).state, 'action');
});

test('K02-T1 K02-T4: the first attempt has every version, on Linux, for Windows updates and for WinGet, also without attempts', t => {
  for (const [channel, os, ids, versions] of [['linux', 'Linux', ['openssl', 'curl'], { openssl: '2', curl: '2' }], ['windows-update', 'Windows', ['KB5000001', 'KB5000002'], { KB5000001: guid('KB5000001') + '.2', KB5000002: guid('KB5000002') + '.2' }],
    ['winget', 'Windows', ['App.One', 'App.Two'], { 'App.One': '2\nwinget', 'App.Two': '2\nwinget' }]]) for (const restricted of [false, true]) {
    const f = setup(t, { os }), a = f.agent('one', channel); a.restricted = restricted; a.updates = [...ids.map(id => offer(id)), offer(channel === 'winget' ? 'App.Six' : channel === 'linux' ? 'vim' : 'KB5000009')]; a.poll();
    const plan = f.order(channel, ['one'], { packages: ids.join('\n') }); f.due();
    const job = a.take(); assert.deepEqual([job.versions, job.attempt], [versions, restricted ? undefined : 1], channel);
    a.report(job, SAFE); assert.equal(f.row(plan).state, restricted ? 'action' : 'waiting', 'a restricted host gets no new attempt from this');
  }
});

test('K02-T1: a WinGet ID in a schedule is found in any spelling, a Linux package only in its own', t => {
  const f = setup(t, { os: 'Windows' }), a = f.agent('one', 'winget'); a.updates = [offer('App.One')]; a.poll();
  const plan = f.order('winget', ['one'], { packages: 'app.one' }); f.due(); assert.deepEqual(a.take().versions, { 'app.one': '2\nwinget' }); f.advance(minute);
  assert.equal(f.row(plan).state, 'running');
  const g = setup(t), b = g.agent('one'); b.poll(); const other = g.order('linux', ['one'], { packages: 'OpenSSL' }); g.due(); assert.equal(b.poll(), null); assert.deepEqual(ended(g, other), ['action', null, 0]);
});

test('K02-T3: a bound run keeps its versions when the offer lapses, the inventory changes and the server restarts', t => {
  for (const [updates, installed, want] of [[[offer('openssl', '3')], [], ['action', 'CANDIDATE_CHANGED', 1]], [[offer('openssl', '2'), offer('openssl', '3')], [], ['action', 'CANDIDATE_UNCLEAR', 1]], [[], listed('openssl', '2'), ['noop', null, 1]], [[offer('openssl', '2')], [], null]]) {
    const f = setup(t), a = f.agent('one'); a.poll();
    const plan = f.order('linux', ['one']); f.due();
    const job = a.poll(), deadline = f.row(plan).reservation_expires; assert.deepEqual(job.versions, { openssl: '2' });
    f.now = deadline; // nobody claimed it
    f.restart(); a.updates = updates; a.installed = installed; f.api('/inventory/rescan', { host: 'one', channel: 'linux' });
    const next = a.poll();
    assert.deepEqual(f.schedule.ops.expected('one', f.run(plan)), { openssl: from('openssl') });
    if (want) { assert.equal(next, null); assert.deepEqual(ended(f, plan), want); continue; }
    assert.deepEqual([next.versions, next.id, next.deadline], [{ openssl: '2' }, job.id, job.deadline], 'an unclaimed attempt keeps its ID, the order its deadline');
    assert.equal(a.claim(job), false, 'the old reservation'); assert.equal(a.claim(next), true); assert.equal(a.claim(next), true, 'the lost answer again');
  }
});

test('K02-T5: every run of a recurring schedule is bound for itself, and every host and channel too', t => {
  const f = setup(t, { hosts: ['one', 'two'] }), one = f.agent('one'), two = f.agent('two'); two.updates = [offer('openssl', '5')]; one.poll(); two.poll();
  const plan = f.order('linux', ['one', 'two'], { repeat: 'daily' }); f.due();
  const first = one.take(), other = two.take(); assert.deepEqual([first.versions, other.versions], [{ openssl: '2' }, { openssl: '5' }]);
  one.report(first, DONE); two.report(other, DONE);
  one.updates = [offer('openssl', '3')]; f.advance(24 * 60 * minute); f.get(''); f.api('/inventory/rescan', { host: 'one', channel: 'linux' });
  const next = one.take(); assert.deepEqual(next.versions, { openssl: '3' });
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM schedule_run WHERE plan_id=?').get(plan).n, 2);
  // Two channels of one computer, and a job for everything between them.
  const g = setup(t, { os: 'Windows' }), wu = g.agent('one', 'windows-update'), winget = g.agent('one', 'winget'); wu.updates = [offer('KB5000001')]; winget.updates = [offer('App.One')]; wu.poll(); winget.poll();
  g.order('windows-update', ['one'], { packages: 'KB5000001' }); g.order('winget', ['one'], { packages: '' }); g.order('winget', ['one'], { packages: 'App.One' }); g.due();
  const seenVersions = [];
  for (const a of [wu, winget, winget]) { const job = a.take(); seenVersions.push([job.packages.length, job.versions]); a.report(job, { ...DONE, state: 'noop' }); g.advance(66 * sec); g.api('/inventory/rescan', { host: 'one', channel: a.channel }); }
  assert.deepEqual(seenVersions, [[1, { KB5000001: guid('KB5000001') + '.2' }], [0, undefined], [1, { 'App.One': '2\nwinget' }]]);
});

test('K02-T4: a job that was bound for an exact agent is never given to one that cannot check it', t => {
  for (const chosen of [true, false]) {
    const f = setup(t), a = f.agent('one'); a.restricted = !chosen; a.poll(); // with attempts it would wait for an agent that has them (C-04)
    const plan = chosen ? choose(f, 'openssl', '2') : f.order('linux', ['one']); f.due();
    if (!chosen) { assert.ok(a.poll()); f.advance(2 * minute); }
    a.capable = false; assert.equal(a.poll(), null); assert.deepEqual(ended(f, plan).slice(0, 2), ['action', 'CANDIDATE_UNCLEAR'], String(chosen));
  }
  // A test build with attempts but without versions: one attempt and no other, whether or not the offer is clear.
  { const f = setup(t), a = f.agent('one'); a.testBuild = true; a.poll(); const plan = f.order('linux', ['one']); f.due();
    a.busy(); f.toNext(plan); assert.equal(a.poll(), null); assert.deepEqual(ended(f, plan), ['action', 'CANDIDATE_UNCLEAR', 1]); }
  { const f = setup(t), a = f.agent('one'); a.testBuild = true; a.updates = [offer('openssl', '')]; a.poll(); const plan = f.order('linux', ['one']); f.due();
    assert.equal(a.busy().versions, undefined); assert.deepEqual(ended(f, plan), ['action', 'CANDIDATE_UNCLEAR', 1]); }
  // A database of a test build can hold a part of the versions. That is no order.
  { const f = setup(t), a = f.agent('one'); a.updates = [offer('openssl'), offer('curl')]; a.poll(); const plan = f.order('linux', ['one'], { packages: 'openssl\ncurl' }); f.due(); f.get('');
    f.db.prepare('INSERT INTO ops_expected(host,run,payload,ordered) VALUES(?,?,?,0)').run('one', f.run(plan), '{"openssl":"2"}');
    assert.equal(a.poll(), null); assert.deepEqual(ended(f, plan), ['action', 'CANDIDATE_UNCLEAR', 0]); }
  // Ordered for an older agent, which was upgraded before the start: now it is exact.
  const f = setup(t), a = f.agent('one', 'linux', { capable: false }); a.poll();
  assert.equal(seen(f, 'linux', 'openssl').exact, false); choose(f, 'openssl', '2'); f.get('');
  a.capable = true; assert.deepEqual(a.take().versions, { openssl: '2' });
});

test('K03-T1 K03-T2: an order is for the offer that the page showed, also when KB, title and version are the same', t => {
  const kb = (rev, more = {}) => ({ ...offer('KB2267602', rev), name: 'Definitions', ...more });
  for (const [what, channel, id, before, after] of [
    ['a new version', 'linux', 'openssl', [offer('openssl', '2')], [offer('openssl', '3')]], ['another origin', 'linux', 'openssl', [offer('openssl', '2')], [{ ...offer('openssl', '2'), source: 'other' }]],
    ['a new revision', 'windows-update', 'KB2267602', [kb('5')], [kb('6')]], ['another UpdateID', 'windows-update', 'KB2267602', [kb('5')], [kb('5', { identity: guid('KB99') + '.5' })]],
    ['one more update of the KB', 'windows-update', 'KB2267602', [kb('5')], [kb('5'), kb('1', { identity: guid('KB99') + '.1' })]], ['one more under two KBs', 'windows-update', 'KB2267602', [kb('5')], [kb('5'), kb('1', { id: 'KB1, KB2267602', identity: guid('KB99') + '.1' })]],
    ['the same version from another catalog', 'winget', 'App.One', [offer('App.One')], [{ ...offer('App.One'), source: 'private' }]]]) {
    const f = setup(t, { os: channel === 'linux' ? 'Linux' : 'Windows' }), a = f.agent('one', channel); a.updates = before; a.poll();
    const page = seen(f, channel, id); assert.equal(page.selectable, true, what); assert.match(page.candidateId, /^[a-f0-9]{64}$/); assert.equal(page.exact, true);
    const order = { channel, package: id, when: 'now', selected: [page.pick], requestId: crypto.randomUUID(), parallel: 1 };
    const rescan = updates => { f.advance(sec); a.updates = updates; f.api('/inventory/rescan', { host: 'one', channel }); a.poll(); };
    rescan(before); assert.equal(seen(f, channel, id).candidateId, page.candidateId, 'the same offer in a newer report');
    rescan(after); const state = f.db.prepare('SELECT count(*) AS n FROM schedule_plan').get().n;
    try { f.api('/patches', order); assert.fail(what); } catch (e) { assert.equal(e.status, 409, what); assert.match(e.message, /has changed since this page was loaded, on one\. Nothing was ordered\. Reload/); }
    f.get(''); assert.equal(f.db.prepare('SELECT count(*) AS n FROM schedule_plan').get().n, state); assert.equal(a.poll(), null, 'no job and no reservation');
    // The refusal used up nothing: with what is offered now the same request is an order.
    const now = { ...order, selected: [seen(f, channel, id).pick] }, plan = f.api('/patches', now).id;
    assert.equal(f.api('/patches', now).id, plan); assert.equal(refused(() => f.api('/patches', order)), 409, 'one request, one selection');
    rescan(before); assert.equal(f.api('/patches', now).id, plan, 'the same answer again, bound to nothing else');
    assert.equal(f.db.prepare('SELECT count(*) AS n FROM schedule_plan').get().n, state + 1);
  }
});

test('K03-T2 K03-T4: all hosts or none, and a made-up or foreign selection orders nothing', t => {
  const f = setup(t, { hosts: ['one', 'two'] }), one = f.agent('one'), two = f.agent('two'); one.poll(); two.poll();
  const picks = ['one', 'two'].map(h => seen(f, 'linux', 'openssl', h).pick); assert.notEqual(picks[0].candidate, picks[1].candidate);
  const place = selected => refused(() => f.api('/patches', { channel: 'linux', package: 'openssl', when: 'now', selected, requestId: crypto.randomUUID(), parallel: 1 }));
  const none = () => assert.equal(f.db.prepare('SELECT count(*) AS n FROM schedule_plan').get().n, 0);
  two.updates = [{ ...offer('openssl', '2'), source: 'other' }]; f.api('/inventory/rescan', { host: 'two', channel: 'linux' }); two.poll();
  assert.equal(place(picks), 409); none();
  for (const bad of [undefined, '', 'x', 'A'.repeat(64), 'f'.repeat(63), { a: 1 }]) assert.equal(place([{ ...picks[0], candidate: bad }]), 400, String(bad));
  for (const bad of ['f'.repeat(64), picks[1].candidate]) assert.equal(place([{ ...picks[0], candidate: bad }]), 409);
  assert.equal(place([{ ...picks[0], version: '3' }]), 409); none();
  assert.equal(place([picks[0]]), 200);
});

test('K03-T3: the page says which hosts take an exact offer, and Alpine takes none', t => {
  const f = setup(t, { hosts: ['one', 'two', 'three', 'four'] }), agents = [f.agent('one'), f.agent('two', 'linux', { capable: false }), f.agent('three'), f.agent('four', 'linux', { capable: false })];
  for (const a of agents) a.poll();
  f.db.exec("UPDATE runner_inventory SET payload=json_set(payload,'$.system.os','Alpine Linux v3.23') WHERE host IN ('three','four')");
  const rows = f.get('/patches/hosts', { channel: 'linux', package: 'openssl' }).hosts.map(h => [h.host, h.selectable, h.exact, h.reason]);
  assert.deepEqual(rows, [['four', true, false, ''], ['one', true, true, ''], ['three', false, true, 'Alpine Linux cannot install one chosen version. Order the latest allowed version instead.'], ['two', true, false, '']]);
  assert.equal(refused(() => choose(f, 'openssl', '2', { host: 'three' })), 409);
  const text = readFileSync(new URL('../public/patchhantering.js', import.meta.url), 'utf8') + readFileSync(new URL('../public/scheman.js', import.meta.url), 'utf8');
  assert.doesNotMatch(text, /install the version offered when the job runs/); assert.match(text, /orders exactly the offers shown here/); assert.match(text, /candidate:intent===.latest.\?host\.latestId:host\.candidateId/);
  assert.match(text, /An older agent cannot check this itself/); assert.match(text, /They do not change during the run/); assert.match(text, /All updates: whatever the host offers when it starts/);
});

// --- K04–K10: rollouts, limits and what the history says ----------------------------------------------------
const gate = (f, plan) => f.db.prepare('SELECT state FROM pilot_gate WHERE run_id=?').get(f.run(plan))?.state;
// The next complete contact of an agent, with a new inventory.
const scanned = (f, a, updates, installed, more = {}) => { a.updates = updates; a.installed = installed; Object.assign(a, more); f.advance(sec); f.api('/inventory/rescan', { host: a.host, channel: a.channel }); a.poll(); };
const rollout = (t, { channel = 'linux', updates = [offer('openssl')], packages = 'openssl', result = DONE, pilots = ['one'], hosts = ['one', 'two'], ...more } = {}) => {
  const f = setup(t, { hosts, os: channel === 'linux' ? 'Linux' : 'Windows' }), all = hosts.map(h => f.agent(h, channel));
  for (const a of all) { a.updates = updates; a.poll(); } more.before?.(f, all);
  const plan = f.order(channel, hosts, { packages, pilots, intent: more.intent }); f.due();
  const jobs = pilots.map((p, i) => { const job = all[i].take(); assert.ok(job); f.advance(sec); all[i].report(job, result); return job; });
  return { f, plan, all, one: all[0], rest: all.at(-1), jobs };
};
const held = (r, why) => { assert.equal(r.rest.poll(), null, 'no other host gets the job'); assert.equal(gate(r.f, r.plan), 'pending');
  if (why) assert.match(r.f.view(r.plan, r.rest.host).wait.detail, why); };
const closed = r => { r.f.advance(60 * minute); r.f.get(''); assert.equal(gate(r.f, r.plan), 'paused'); assert.equal(r.f.row(r.plan, r.rest.host).state, 'action');
  assert.match(JSON.parse(r.f.row(r.plan, r.rest.host).report).message, /^Rollout paused\. Pilot host one was not verified before the start window closed: .+\. Review pilot results/); };
const freed = r => { assert.equal(gate(r.f, r.plan), 'released'); assert.ok(r.rest.take()); assert.equal(r.f.events('pilot verified').length, 1); };

test('K04: a pilot is verified by what is installed, never by an offer that has gone (S03)', t => {
  for (const [what, installed, why] of [['the old version', listed('openssl', '1'), /does not show openssl 2 as installed/], ['nothing', [], /does not show/], ['a later version', listed('openssl', '3'), /does not show/],
    ['another package', listed('openssl-libs', '2'), /does not show/], ['one of two architectures', [...listed('openssl:amd64', '2'), ...listed('openssl:i386', '1')], /does not show/]]) {
    const r = rollout(t); scanned(r.f, r.one, [], installed); held(r, why); closed(r); assert.equal(r.rest.poll(), null, what);
  }
  for (const installed of [listed('openssl', '2'), [...listed('openssl:amd64', '2'), ...listed('openssl:i386', '2')], listed('openssl.x86_64', '2')]) { const r = rollout(t); held(r); scanned(r.f, r.one, [], installed); freed(r); }
  // Still offered, although the version is there; and a job that says that there was nothing to do.
  { const r = rollout(t); scanned(r.f, r.one, [offer('openssl', '3', '2')], listed('openssl', '2')); held(r, /still offers openssl/); }
  for (const [version, ok] of [['2', true], ['1', false]]) { const r = rollout(t, { result: { state: 'noop', message: 'No package versions changed.' } }); scanned(r.f, r.one, [], listed('openssl', version)); if (ok) freed(r); else held(r); }
});

test('K04: a Windows pilot needs every UpdateID and revision, under whatever label (S03-WU, S03-WG)', t => {
  const both = (rev, more = {}) => ({ ...offer('KB5000001', rev), id: 'KB5000001, KB5000002', name: 'Combined', ...more }), row = (id, identity) => ({ id, name: id, installed: id, identity });
  const wu = updates => rollout(t, { channel: 'windows-update', packages: 'KB5000001', updates });
  { const r = wu([both('5')]); scanned(r.f, r.one, [both('5')], []); held(r, /still offers KB5000001, KB5000002/); closed(r); }
  { const r = wu([both('5')]); scanned(r.f, r.one, [], [row('KB5000001', guid('KB5000001') + '.4')]); held(r, /does not show/); }
  { const r = wu([both('5')]); scanned(r.f, r.one, [], []); held(r, /does not show/); }
  { const r = wu([both('5')]); scanned(r.f, r.one, [], [row('KB5000001, KB5000002', guid('KB5000001') + '.5')]); freed(r); }
  const second_ = offer('KB5000001', '1'); second_.identity = guid('KB99') + '.1'; const two = [offer('KB5000001', '5'), second_];
  { const r = wu(two); scanned(r.f, r.one, [], [row('KB5000001', two[0].identity)]); held(r, /does not show/); scanned(r.f, r.one, [], two.map(u => row('KB5000001', u.identity))); freed(r); }
  const app = installed => { const r = rollout(t, { channel: 'winget', packages: 'App.One', updates: [offer('App.One')] }); scanned(r.f, r.one, [], installed); return r; };
  for (const bad of [listed('App.One', '1'), listed('App.One', '2', { latestSource: 'private' }), listed('App.One', '2', { latestSource: '' }), [...listed('App.One', '2'), ...listed('App.One', '2')]]) held(app(bad), /does not show/);
  freed(app(listed('App.One', '2')));
});

test('K04: only a complete inventory from after the job counts, and nothing may be open on the pilot', t => {
  const good = listed('openssl', '2');
  { const r = rollout(t); r.one.failScan = true; scanned(r.f, r.one, [], good); held(r, /no complete inventory from after/); r.one.failScan = false; r.f.advance(minute); scanned(r.f, r.one, [], good); freed(r); }
  for (const part of ["'$.truncated',json('true')", "'$.installedPackages.total',9", "'$.installedPackages.state','partial'"]) {
    const r = rollout(t); r.f.db.exec("CREATE TRIGGER part AFTER UPDATE OF payload ON runner_inventory WHEN new.host='one' AND json_array_length(new.payload,'$.updates')=0 BEGIN UPDATE runner_inventory SET payload=json_set(new.payload," + part + ") WHERE host='one'; END"); scanned(r.f, r.one, [], good); held(r); }
  { const r = rollout(t); r.one.hold = { code: 'OUTCOME_UNKNOWN', since: 1 }; scanned(r.f, r.one, [], good); held(r, /local hold/); r.one.hold = null; r.one.raw(); r.f.get(''); freed(r); }
  // A restart that the job needs has to come after it.
  { const r = rollout(t, { result: { ...DONE, reboot: true } }); scanned(r.f, r.one, [], good); held(r, /has not restarted/);
    scanned(r.f, r.one, [], good, { boot: r.f.row(r.plan).finished - 1 }); held(r, /has not restarted/); r.f.advance(sec); scanned(r.f, r.one, [], good, { boot: r.f.row(r.plan).finished + 1 }); freed(r); }
  // In the same instant is not after it.
  { const r = rollout(t); scanned(r.f, r.one, [], good); r.f.db.prepare("UPDATE pilot_gate SET state='pending'").run(); r.f.db.prepare("UPDATE runner_inventory SET received=? WHERE host='one'").run(r.f.row(r.plan).finished); r.f.get(''); held(r, /no complete inventory/); }
  // What nobody wrote down cannot be verified: no silent exception for an older agent or an older database.
  { const r = rollout(t); r.f.db.exec("UPDATE ops_expected SET payload='{}'"); scanned(r.f, r.one, [], good); held(r, /not known exactly/); }
  { const r = rollout(t); r.f.db.exec('DELETE FROM ops_expected'); scanned(r.f, r.one, [], good); held(r, /not known exactly/); closed(r); }
});

test('K04: the intention of a pilot outlives other jobs and a restart, and goes when the gate has closed', t => {
  const r = rollout(t, { updates: [offer('openssl'), offer('curl')] }), kept = () => r.f.schedule.ops.expected('one', r.f.run(r.plan));
  scanned(r.f, r.one, [offer('curl')], listed('openssl', '1')); r.f.advance(66 * sec);
  const other = r.f.order('linux', ['one'], { packages: 'curl' }); r.f.due(); const job = r.one.take(); assert.deepEqual(job.versions, { curl: '2' }); r.f.restart();
  assert.deepEqual(kept(), { openssl: from('openssl') }); r.f.advance(sec); r.one.report(job, DONE); held(r, /no complete inventory/);
  scanned(r.f, r.one, [], [...listed('openssl', '2'), ...listed('curl', '2')]); freed(r); assert.equal(r.f.row(other).state, 'installed');
  r.f.advance(66 * sec); scanned(r.f, r.one, [offer('vim')], []); r.f.order('linux', ['one'], { packages: 'vim' }); r.f.due(); assert.ok(r.one.take()); assert.equal(kept(), null);
  // Several pilots: the last one decides, and once.
  const m = rollout(t, { hosts: ['one', 'two', 'three'], pilots: ['one', 'two'] }); scanned(m.f, m.all[0], [], listed('openssl', '2')); held(m, /Pilot host two/);
  scanned(m.f, m.all[1], [], listed('openssl', '2')); assert.equal(gate(m.f, m.plan), 'released'); m.f.get(''); m.f.restart(); m.f.get(''); assert.equal(m.f.events('pilot verified').length, 2); assert.ok(m.rest.take());
  // A failed one stops the rest at once, whatever the others prove.
  const b = setup(t, { hosts: ['one', 'two', 'three'] }), agents = b.hosts.map(h => b.agent(h.id)); agents.forEach(a => a.poll()); const plan = b.order('linux', ['one', 'two', 'three'], { pilots: ['one', 'two'] }); b.due();
  const jobs = [agents[0].take(), agents[1].take()]; b.advance(sec); agents[0].report(jobs[0], DONE); agents[1].report(jobs[1], { state: 'failed', message: 'x' }); scanned(b, agents[0], [], listed('openssl', '2'));
  assert.equal(gate(b, plan), 'paused'); assert.equal(agents[2].poll(), null); assert.match(JSON.parse(b.row(plan, 'three').report).message, /pilot host two failed/);
});

test('K07: a pilot for everything leaves only what was excepted when it started (S04)', t => {
  const except = (f, pkg, channel = 'linux', expires = f.now + 5 * minute) => f.api('/exceptions', { channel, package: pkg, group: 'QA', reason: 'x', expires });
  const bulk = (more = {}) => rollout(t, { packages: '', updates: [offer('openssl'), offer('curl')], before: f => except(f, 'openssl'), result: { ...DONE, changes: did(['curl', '2']) }, ...more });
  const curl = listed('curl', '2');
  { const r = bulk(); assert.deepEqual(r.jobs[0].excluded, ['openssl']); assert.deepEqual(r.f.schedule.ops.expected('one', r.f.run(r.plan)), [['curl', '2']]);
    r.f.advance(6 * minute); scanned(r.f, r.one, [offer('openssl')], curl); freed(r); } // the exception has ended since; it was in force for this job
  { const r = bulk(); scanned(r.f, r.one, [offer('openssl'), offer('curl')], curl); held(r, /still offers curl/); } // held by the package manager, or not installed
  { const r = bulk(); scanned(r.f, r.one, [offer('openssl'), offer('new')], curl); held(r, /still offers new/); }
  { const r = bulk(); except(r.f, 'new'); scanned(r.f, r.one, [offer('openssl'), offer('new')], curl); held(r, /still offers new/); } // a later exception widens nothing
  { const r = bulk(); scanned(r.f, r.one, [offer('openssl')], listed('curl', '1')); held(r, /does not show curl 2/); closed(r); } // withdrawn, or only in part
  { const r = bulk({ result: NOTHING }); scanned(r.f, r.one, [offer('openssl')], []); held(r); scanned(r.f, r.one, [offer('openssl')], curl); freed(r); }
  // The job met a later version than the inventory before it: the agent's list and the inventory have to say the same.
  for (const [said, ok] of [['3', true], ['4', false], ['2', false]]) { const r = bulk({ result: { ...DONE, changes: did(['curl', said]) } }); scanned(r.f, r.one, [offer('openssl')], listed('curl', '3')); if (ok) freed(r); else held(r, /does not show/); }
  // Nothing was due, and offers that nobody can identify.
  { const r = rollout(t, { packages: '', updates: [], result: NOTHING }); scanned(r.f, r.one, [], []); freed(r); }
  { const r = rollout(t, { packages: '', updates: [offer('curl', '')] }); scanned(r.f, r.one, [], curl); held(r, /not known exactly/); }
  // Windows: one excepted KB of an update keeps the whole update out, as on the host. An agent without attempts too.
  const multi = { ...offer('KB5000001', '5'), id: 'KB5000001, KB5000002' }, other = offer('KB5000003', '1'), row = u => ({ id: u.id, name: u.id, installed: u.id, identity: u.identity });
  for (const restricted of [false, true]) { const r = rollout(t, { channel: 'windows-update', packages: '', updates: [multi, other], result: { ...DONE, changes: did(['KB5000003', other.identity]) }, before: (f, all) => { except(f, 'KB5000002', 'windows-update'); all[0].restricted = restricted; } });
    scanned(r.f, r.one, [multi], [row(other)]); freed(r); }
  // Each attempt of a pilot takes what is offered then, but nothing that was excepted before.
  { const f = setup(t, { hosts: ['one', 'two'] }), a = f.agent('one'), b = f.agent('two'); a.updates = [offer('openssl'), offer('curl')]; a.poll(); b.poll(); except(f, 'openssl', 'linux', f.now + 100 * sec);
    const plan = f.order('linux', ['one', 'two'], { packages: '', pilots: ['one'] }); f.due(); a.busy(); f.toNext(plan); f.advance(2 * minute); a.updates = [offer('openssl'), offer('curl', '3')];
    const job = a.take(); assert.deepEqual(job.excluded, ['openssl']); assert.deepEqual(f.schedule.ops.expected('one', f.run(plan)), [['curl', '3']]); f.advance(sec); a.report(job, { ...DONE, changes: did(['curl', '3']) }); scanned(f, a, [offer('openssl')], listed('curl', '3')); assert.ok(b.take()); }
});

test('K05: a host never has more than a hundred waiting jobs, whatever makes them (S01)', t => {
  const waiting = (f, host = 'one') => f.db.prepare("SELECT count(*) AS n FROM schedule_result WHERE state='waiting' AND host=?").get(host).n;
  for (const [n, extra] of [[99, 0], [100, 0], [101, 1], [103, 3]]) {
    const f = setup(t, { hosts: ['one', 'two'] }), a = f.agent('one'), b = f.agent('two'); a.poll(); b.poll();
    const plans = Array.from({ length: n }, (_, i) => f.order('linux', i === n - 1 ? ['one', 'two'] : ['one'], { packages: 'p' + i })); f.due();
    assert.equal(waiting(f), Math.min(n, 100)); assert.equal(waiting(f, 'two'), 1, 'another host goes on');
    assert.deepEqual(plans.map(p => f.row(p).state), [...Array(n - extra).fill('waiting'), ...Array(extra).fill('action')], 'the oldest stay');
    if (extra) { const row = f.row(plans.at(-1)); assert.equal(JSON.parse(row.report).code, 'QUEUE_LIMIT'); assert.equal(row.attempt_count, 0); assert.equal(f.events('queue full').length, extra); assert.match(f.view(plans.at(-1)).report.message, /All 100 places in the queue/); }
    f.restart(); f.get(''); assert.equal(waiting(f), Math.min(n, 100));
  }
  // Recurring, dynamic, edited and immediate orders, both channels of one computer, and a scan that only reads.
  const f = setup(t, { os: 'Windows' }); f.agent('one', 'windows-update'); f.agent('one', 'winget');
  const group = { scope: 'group', dynamic: true, group: 'QA', site: '', env: '' }, day = 24 * 60 * minute;
  for (let i = 0; i < 60; i++) { f.order('windows-update', ['one'], { packages: 'KB500000' + i % 10, repeat: 'daily', window: 720 }); f.order('winget', ['one'], { packages: 'p' + i, repeat: 'daily', window: 720, ...group }); }
  const moved = f.order('winget', ['one'], { packages: 'moved', wall: wallTime(f.now + 30 * minute) }), p = f.get('/plan', { id: moved });
  f.api('/edit', { id: moved, revision: p.revision, name: p.name, action: 'winget', packages: 'moved', scope: 'selected', targets: ['one'], wall: wallTime(f.now + minute), repeat: 'once', window: 60, parallel: 1, all: true });
  f.due(); assert.equal(waiting(f), 100); assert.equal(f.row(moved).state, 'action');
  assert.equal(refused(() => f.api('/install-all', { host: 'one', channel: 'winget', confirmed: true })), 409);
  f.now += 3 * day; f.get(''); assert.ok(waiting(f) <= 100, 'after three days without the server');
  // Room is made by an end, not by a reservation and not by a start.
  const g = setup(t), a = g.agent('one'); a.updates = Array.from({ length: 100 }, (_, i) => offer('p' + i)); a.poll();
  for (let i = 0; i < 100; i++) g.order('linux', ['one'], { packages: 'p' + i, window: 720 }); g.due(); const job = a.poll(); assert.ok(job);
  const more = () => refused(() => g.order('linux', ['one'])); assert.equal(more(), 409); assert.equal(a.claim(job), true); assert.equal(more(), 409, 'a running job keeps its place'); a.report(job, DONE); assert.equal(more(), 200);
}, { timeout: 60000 });

test('K05: a pilot that finds a full queue pauses the rollout', t => {
  const f = setup(t, { hosts: ['one', 'two'] }), b = f.agent('two'); f.agent('one'); b.poll();
  for (let i = 0; i < 100; i++) f.order('linux', ['one'], { packages: 'p' + i, window: 720 });
  const plan = f.order('linux', ['one', 'two'], { pilots: ['one'] }); f.due(); f.get('');
  assert.equal(gate(f, plan), 'paused'); assert.equal(b.poll(), null); assert.equal(f.row(plan, 'two').state, 'action');
});

test('K06: a host that ends without a start passes its turn, and one that still waits does not (S02)', t => {
  const start = (more = {}) => { const f = setup(t, { hosts: ['one', 'two', 'three'] }), all = f.hosts.map(h => f.agent(h.id)); all.forEach(a => a.poll()); more.before?.(f, all);
    const plan = f.order('linux', ['one', 'two', 'three'], { hostDelay: 5, ...more }); f.due(); return { f, plan, all }; };
  const next = ({ f, plan, all }, ended) => { assert.equal(all[1].poll(), null); assert.equal(f.view(plan, 'two').wait.until, ended + 5 * minute); f.now = ended + 5 * minute - 1; assert.equal(all[1].poll(), null); f.now = ended + 5 * minute; assert.ok(all[1].take()); };
  { const r = start(); r.all[0].permissions = { account: 'root', patch: false, bulk: false, reboot: false }; assert.equal(r.all[0].poll(), null); assert.equal(r.f.row(r.plan).state, 'action'); next(r, r.f.now); } // denied by the local policy
  { const r = start(); scanned(r.f, r.all[0], [], []); assert.equal(r.f.row(r.plan).state, 'action'); next(r, r.f.now); } // no update
  { const r = start(); const { id } = r.f.api('/host-removal', { host: 'one', confirmed: true }); assert.ok(id); assert.equal(r.f.row(r.plan).state, 'cancelled'); next(r, r.f.now); }
  { const r = start({ before: f => f.db.exec("INSERT INTO agent_uninstalled(host,channel,uninstalled_at) VALUES('one','linux',1)") }); assert.equal(r.f.row(r.plan).state, 'cancelled'); next(r, r.f.now); }
  // A reservation is no start; an agent without contact keeps the others waiting, and the page says for whom.
  { const r = start(); assert.ok(r.all[0].poll()); assert.equal(r.all[1].poll(), null); assert.match(r.f.view(r.plan, 'two').wait.detail, /^one has not started yet\.$/); r.f.advance(59 * minute); assert.equal(r.all[1].poll(), null); r.f.advance(minute); r.f.get(''); assert.equal(r.f.row(r.plan, 'two').state, 'missed'); }
  // The first claim counts, not the end; two in a row; and a restart of the server changes nothing.
  { const r = start(); const job = r.all[0].take(), at = r.f.now; r.f.advance(minute); r.all[0].report(job, { state: 'failed', message: 'x' }); r.f.restart(); next(r, at); assert.equal(r.f.view(r.plan, 'three').wait.until, r.f.now + 5 * minute); }
  // An outcome that nobody knows has had its turn on its host, and only there everything stops.
  { const r = start(); const at = r.f.now; r.all[0].report(r.all[0].take(), { state: 'unknown', code: 'OUTCOME_UNKNOWN', message: 'x' }); next(r, at); assert.equal(r.all[0].poll(), null); }
  // A pilot that ended without a start is no turn but a stop.
  { const r = start({ pilots: ['one'] }); r.all[0].permissions = { account: 'root', patch: false, bulk: false, reboot: false }; r.all[0].poll(); r.f.get(''); assert.equal(gate(r.f, r.plan), 'paused'); r.f.advance(6 * minute); assert.equal(r.all[1].poll(), null); }
});

test('K08: a retry gets another scan for whatever keeps it from starting, every five minutes and within its half hour (S05)', t => {
  for (const [what, broken] of [['truncated', { total: 2, truncated: true }], ['partial', { updateState: 'partial' }], ['more offers than rows', { total: 9 }]]) for (const recovers of [true, false]) {
    const f = setup(t), a = f.agent('one'); a.poll(); const plan = f.order('linux', ['one']); f.due(); a.busy(); const busyAt = f.now; f.toNext(plan);
    let scans = 0, last = 0;
    const cycle = more => { const reply = a.raw(); if (!reply.inventoryDue) return reply.job; if (f.row(plan).state === 'waiting') assert.ok(!last || f.now - last >= 5 * minute, 'no storm of scans'); last = f.now; scans++;
      f.call('poll', { inventoryStart: reply.inventoryAttempt }, a.token); return a.raw({ inventoryAttempt: reply.inventoryAttempt, inventory: { ...scan(), ...more } }).job; };
    f.advance(sec); assert.equal(cycle(broken), null, what);
    if (recovers) { f.advance(4 * minute); assert.equal(cycle({}), null); assert.equal(scans, 1); f.advance(minute); const job = cycle({}); assert.ok(job); assert.equal(job.deadline, busyAt + 30 * minute); assert.equal(a.claim(job), true); continue; }
    assert.equal(f.view(plan).wait.reason, 'inventory');
    while (f.row(plan).state === 'waiting') { f.advance(20 * sec); assert.equal(cycle(broken), null); }
    assert.ok(f.now - busyAt >= 30 * minute && f.now - busyAt < 31 * minute); assert.ok(scans >= 4 && scans <= 7, what + ' ' + scans);
    const report = JSON.parse(f.row(plan).report); assert.equal(report.code, 'RETRY_NOT_POSSIBLE'); assert.match(report.message, /no complete inventory after the busy answer/); assert.equal(f.row(plan).attempt_count, 1);
  }
});

test('K08: the end of the retries says what kept them from starting', t => {
  for (const [cause, reason] of [[() => {}, /not in contact/], [(f, a) => { a.hold = { code: 'OUTCOME_UNKNOWN', since: 1 }; }, /local hold/], [f => { f.db.prepare('INSERT OR REPLACE INTO ops_config VALUES(1,1,?)').run(JSON.stringify({ windows: [{ key: 'group', value: 'QA', start: '01:00', end: '01:01', days: [1] }] })); }, /no maintenance window/]]) {
    const f = setup(t), a = f.agent('one'); a.poll(); const plan = f.order('linux', ['one']); f.due(); a.busy(); f.toNext(plan); cause(f, a);
    if (!/contact/.test(String(reason))) { let scans = 0;
      for (let i = 0; i < 28; i++) { f.advance(minute); const before = f.db.prepare('SELECT received FROM runner_inventory').get().received; assert.equal(a.poll(), null); scans += f.db.prepare('SELECT received FROM runner_inventory').get().received !== before; }
      assert.equal(scans, a.hold ? 0 : 1, 'one complete inventory is enough'); } else f.advance(29 * minute);
    f.advance(2 * minute); f.get(''); const report = JSON.parse(f.row(plan).report); assert.equal(report.code, 'RETRY_NOT_POSSIBLE'); assert.match(report.message, reason);
  }
});

test('K09: a start without eligible hosts is part of the history (S06)', t => {
  const move = (f, change) => f.db.prepare('UPDATE rollout_workspace SET payload=? WHERE id=1').run(JSON.stringify({ hosts: f.hosts.map(h => ({ ...h, ...change })) }));
  const runs = f => f.db.prepare('SELECT * FROM schedule_run ORDER BY rowid').all(), day = 24 * 60 * minute;
  for (const change of [{ group: 'Other' }, { os: 'Windows' }]) {
    const f = setup(t), a = f.agent('one'); a.poll(); const plan = f.order('linux', ['one'], { repeat: 'daily', scope: 'group', dynamic: true, group: 'QA', site: '', env: '' });
    move(f, change); f.due();
    const [run] = f.get('').runs; assert.deepEqual([run.plan_id, run.total, run.waiting, run.issues], [plan, 0, 0, 0]); assert.equal(f.get('/result', { id: run.id }).rows.length, 0); assert.equal(a.poll(), null);
    move(f, {}); f.get(''); assert.equal(runs(f).length, 1); assert.equal(a.poll(), null, 'no job for a start that has passed');
    f.advance(day); f.restart(); f.get(''); assert.equal(runs(f).length, 2); assert.equal(f.db.prepare('SELECT count(*) AS n FROM schedule_result').get().n, 1);
  }
  // Once and fixed, with a host that was removed; and a pilot that is gone stops the rollout.
  const f = setup(t); f.agent('one'); const once = f.order('linux', ['one']), fixed = f.order('linux', ['one'], { repeat: 'daily' }); f.db.prepare('UPDATE rollout_workspace SET payload=? WHERE id=1').run('{"hosts":[]}'); f.due();
  assert.deepEqual(runs(f).map(r => r.plan_id), [once, fixed]); assert.equal(f.get('').plans.find(p => p.id === once).status, 'finished');
  // Days without the server: the missed start and the open one, no storm of the days between.
  f.advance(5 * day); f.get(''); assert.ok(runs(f).length <= 4);
  for (const gone of [['one'], ['one', 'two']]) { const g = setup(t, { hosts: ['one', 'two'] }), b = g.agent('two'); b.poll(); const plan = g.order('linux', ['one', 'two'], { pilots: ['one'], repeat: 'daily' });
    g.db.prepare('UPDATE rollout_workspace SET payload=? WHERE id=1').run(JSON.stringify({ hosts: g.hosts.filter(h => !gone.includes(h.id)) })); g.due();
    assert.equal(gate(g, plan), 'paused'); assert.equal(b.poll(), null); assert.equal(g.get('').plans.find(p => p.id === plan).next_due, null); }
  const text = readFileSync(new URL('../public/scheman.js', import.meta.url), 'utf8'); assert.match(text, /const state = runStatus\(r\)/);
  assert.equal(runStatus({total:0,gateState:null}), 'skipped'); assert.match(text, /Skipped · no eligible hosts/);
});

test('K10: the output of a package manager that has run is kept, cleaned, and never makes a retry (S07)', t => {
  const end = (result, take = a => a.take()) => { const f = setup(t), a = f.agent('one'); a.poll(); const plan = f.order('linux', ['one']); f.due(); const job = take(a); a.report(job, result); a.report(job, result); return { f, plan, report: JSON.parse(f.row(plan).report), state: f.row(plan).state }; };
  for (const [state, code] of [['action', 'VERSION_NOT_CONFIRMED'], ['failed', 'PACKAGE_MANAGER_FAILED'], ['unknown', 'OUTCOME_UNKNOWN']]) {
    const r = end({ state, code, message: 'x', packageOutput: 'E: Unable to correct problems <b>' }); assert.deepEqual([r.state, r.report.code, r.report.packageOutput], [state, code, 'E: Unable to correct problems <b>']); assert.notEqual(r.report.message, 'x', 'the text belongs to the code');
    assert.equal(r.f.attempts(r.plan).length, 1); }
  const secret = 'a'.repeat(64), dirty = 'Get https://user:pw@repo.invalid/x\nAuthorization: Bearer abcdefghijkl\nproxy_password=hunter2 next\n"api_key": "zzz zz"\ntoken: ' + secret + '\n\x1b[31mred\x1b[0m\u0007 end ' + secret;
  const clean = end({ state: 'failed', code: 'PACKAGE_MANAGER_FAILED', message: 'x', packageOutput: dirty }).report.packageOutput;
  for (const word of ['user:pw', 'repo.invalid', 'abcdefghijkl', 'hunter2', 'zzz', secret, '\x1b', '\u0007']) assert.ok(!clean.includes(word), word + ' in ' + clean); assert.match(clean, /red end/); assert.match(clean, / next\n/);
  assert.equal(end({ state: 'failed', code: 'PACKAGE_MANAGER_FAILED', message: 'x', packageOutput: 'y'.repeat(90000) }).report.packageOutput.length, 16000);
  assert.equal(end({ ...DONE, packageOutput: 'Setting up' }).report.packageOutput, 'Setting up');
  // A refusal has no output. If an agent sends some, it is said that it is not shown.
  const denied = end({ state: 'action', code: 'PATCH_NOT_ALLOWED', message: 'x', packageOutput: 'private' }); assert.deepEqual([denied.report.packageOutput, denied.report.outputWithheld], [undefined, true]);
  // Busy without output is retried. With output it contradicts itself: unknown, kept as evidence, never retried.
  { const f = setup(t), a = f.agent('one'); a.poll(); const plan = f.order('linux', ['one']); f.due(); a.busy(); assert.equal(f.row(plan).state, 'waiting'); }
  { const r = end({ ...SAFE, packageOutput: 'Unpacking' }); assert.deepEqual([r.state, r.report.code, r.report.packageOutput], ['unknown', 'OUTCOME_UNKNOWN', 'Unpacking']); }
  for (const part of [{ mutationStarted: undefined }, { retryDisposition: undefined }]) { const r = end({ ...SAFE, ...part }); assert.deepEqual([r.state, r.report.code], ['action', 'PACKAGE_MANAGER_BUSY'], 'a refusal that does not ask for a retry'); }
  assert.match(noOutput({ code: 'PACKAGE_MANAGER_BUSY' }), /was not started/); assert.match(noOutput(denied.report), /not shown here/); assert.match(noOutput({}), /No package manager output/);
});

test('A03 A04: only real dates and the offered recurrences make a schedule', t => {
  const f = setup(t), make = (wall, repeat = 'once') => refused(() => f.order('linux', ['one'], { wall, repeat }));
  for (const bad of ['2027-02-29T10:00', '2027-02-30T10:00', '2027-04-31T10:00', '2027-01-01T24:00', '2027-01-01T10:60', '2027-01-01', '', null, 5, '2026-11-30T10:00']) assert.equal(make(bad), 400, String(bad));
  for (const good of ['2028-02-29T00:00', '2027-01-01T00:00', '2026-12-31T23:59']) assert.equal(make(good), 200, good);
  for (const repeat of ['once', 'daily', 'weekly']) assert.equal(make('2027-01-04T02:00', repeat), 200); for (const repeat of ['monthly', 'hourly', '', null]) assert.equal(make('2027-01-04T02:00', repeat), 400);
  const g = setup(t), day = 24 * 60 * minute, start = g.now; const daily = g.order('linux', ['one'], { repeat: 'daily' }), weekly = g.order('linux', ['one'], { repeat: 'weekly' }); g.due();
  for (let i = 0; i < 15 * 24; i++) { g.advance(60 * minute); g.get(''); }
  const dues = plan => g.db.prepare('SELECT due FROM schedule_run WHERE plan_id=? ORDER BY due').all(plan).map(r => (r.due - start - minute) / day);
  assert.deepEqual(dues(daily), Array.from({ length: 16 }, (_, i) => i)); assert.deepEqual(dues(weekly), [0, 7, 14]);
});

test('A07: an edit changes later starts, never a job that already waits', t => {
  const f = setup(t, { hosts: ['one', 'two'] }), a = f.agent('one'), b = f.agent('two'); a.updates = b.updates = [offer('openssl'), offer('curl')]; a.poll(); b.poll();
  const plan = f.order('linux', ['one'], { repeat: 'daily' }); f.due(); const offered = a.poll(), before = f.db.prepare('SELECT packages,deadline,due FROM schedule_run').all();
  const p = f.get('/plan', { id: plan }), edit = { id: plan, name: 'other', action: 'linux', packages: 'curl', scope: 'selected', targets: ['two'], wall: wallTime(f.now + 60 * minute), repeat: 'daily', window: 30, parallel: 1, all: true };
  f.api('/edit', { ...edit, revision: p.revision }); assert.equal(refused(() => f.api('/edit', { ...edit, revision: p.revision })), 409, 'an old page');
  assert.deepEqual(f.db.prepare('SELECT packages,deadline,due FROM schedule_run').all(), before); assert.equal(b.poll(), null); assert.equal(a.claim(offered), true); assert.deepEqual([offered.packages, offered.versions], [['openssl'], { openssl: '2' }]);
  a.report(offered, DONE); f.advance(60 * minute); f.get(''); assert.deepEqual(b.take().versions, { curl: '2' }); assert.equal(a.poll(), null);
});

test('A21: a server clock that is set back or forward repeats no start and prolongs no offer', t => {
  const f = setup(t), a = f.agent('one'); a.poll(); const plan = f.order('linux', ['one'], { repeat: 'daily', window: 60 }); f.due(); const runs = () => f.db.prepare('SELECT due FROM schedule_run').all().length, at = f.now;
  const job = a.poll(), deadline = job.deadline; assert.ok(job);
  f.now = at - 120 * minute; f.get(''); assert.equal(runs(), 1); assert.equal(f.row(plan).state, 'waiting');
  f.now = at + sec; f.get(''); assert.equal(runs(), 1); const again = a.poll() ?? job; assert.equal(again.deadline, deadline); assert.equal(a.claim(again), true); a.report(again, DONE);
  f.now = at + 90 * minute; f.get(''); assert.equal(runs(), 1); f.now = at - 30 * minute; f.get(''); assert.equal(runs(), 1);
  // Forward past the window: a job that waited is missed and stays so when the clock is right again.
  const late = f.order('linux', ['one'], { wall: wallTime(f.now + minute) }); f.now += minute; f.get(''); f.now += 61 * minute; f.get(''); assert.equal(f.row(late).state, 'missed'); f.now -= 61 * minute; assert.equal(a.poll(), null); assert.equal(f.row(late).state, 'missed');
  f.now = at + 24 * 60 * minute; f.get(''); f.get(''); assert.equal(f.db.prepare('SELECT count(*) AS n FROM schedule_run WHERE plan_id=?').get(plan).n, 2);
});

// --- K11–K15: what a rollout proves, where an order comes from, and the places in the queue ---------------------
const wuRow = (id, identity) => ({ id, name: id || 'Update', installed: id || 'Update', identity });
const excepting = (f, pkg, channel = 'linux', expires = f.now + 5 * minute) => f.api('/exceptions', { channel, package: pkg, group: 'QA', reason: 'x', expires });
const many = (n, make) => Array.from({ length: n }, (_, i) => make(i));

test('K11: a pilot for all Windows updates is verified by the identity of every update, whatever its label (RNEW1)', t => {
  const multi = { ...offer('KB5000001', '5'), id: 'KB5000001, KB5000002', name: 'Combined' }, other = offer('KB5000003', '2'), plain = { ...offer('KB5000009', '3'), id: '', name: 'Without a number' };
  const bulk = (updates, more = {}) => rollout(t, { channel: 'windows-update', packages: '', updates, result: { ...DONE, installed: '', changes: did(...updates.map(u => [u.id, u.identity])) }, ...more });
  { const r = bulk([multi]); assert.deepEqual(r.f.schedule.ops.expected('one', r.f.run(r.plan)), [[multi.id, multi.identity]]); held(r); scanned(r.f, r.one, [], [wuRow(multi.id, multi.identity)]); freed(r); r.f.get(''); r.f.restart(); r.f.get(''); assert.equal(r.f.events('pilot verified').length, 1, 'once'); }
  { const r = bulk([multi]); scanned(r.f, r.one, [], [wuRow('KB5000002, KB5000001', multi.identity)]); freed(r); } // the same numbers in another order
  for (const [what, row] of [['another revision', wuRow(multi.id, guid('KB5000001') + '.4')], ['another UpdateID', wuRow(multi.id, guid('KB77') + '.5')], ['no identity', wuRow(multi.id, undefined)], ['the same identity with other numbers', wuRow('KB5000001', multi.identity)], ['only the title', { ...wuRow('KB5000008', guid('KB5000008') + '.1'), name: 'Combined' }]]) {
    const r = bulk([multi]); scanned(r.f, r.one, [], [row]); held(r, /does not show KB5000001, KB5000002/); closed(r); assert.equal(r.rest.poll(), null, what); }
  { const r = bulk([multi, other, plain]); scanned(r.f, r.one, [], [wuRow(multi.id, multi.identity), wuRow('', plain.identity)]); held(r, /does not show KB5000003/); scanned(r.f, r.one, [], [wuRow(multi.id, multi.identity), wuRow('', plain.identity), wuRow(other.id, other.identity)]); freed(r); }
  { const r = bulk([multi]); scanned(r.f, r.one, [multi], [wuRow(multi.id, multi.identity)]); held(r, /still offers KB5000001, KB5000002/); }
  { const r = bulk([plain]); scanned(r.f, r.one, [], [wuRow('', guid('KB5000009') + '.2')]); held(r, /does not show/); }
  // An exception for one of the numbers keeps the whole update out, on the host and here. For all of them too.
  for (const kbs of [['KB5000002'], ['KB5000001', 'KB5000002']]) for (const restricted of [false, true]) { const r = bulk([multi, other], { before: (f, all) => { kbs.forEach(kb => excepting(f, kb, 'windows-update')); all[0].restricted = restricted; }, result: { ...DONE, changes: did([other.id, other.identity]) } });
    assert.deepEqual(r.f.schedule.ops.expected('one', r.f.run(r.plan)), [[other.id, other.identity]]); scanned(r.f, r.one, [multi], [wuRow(other.id, other.identity)]); freed(r); }
  { const r = bulk([multi, other], { before: f => excepting(f, 'KB5000002', 'windows-update') }); scanned(r.f, r.one, [multi], [wuRow(multi.id, multi.identity), wuRow(other.id, other.identity)]); held(r, /in spite of an exception/); }
  // An agent of 3.3.0 reports no identities and no list: nothing is guessed from KB numbers or titles.
  { const bare = { ...multi, identity: undefined }, r = bulk([bare], { before: (f, all) => { all[0].capable = false; }, result: DONE }); scanned(r.f, r.one, [], [wuRow(multi.id, undefined)]); held(r, /not known exactly/); closed(r); }
});

test('K12: the whole pilot host has to be at rest when the gate opens (RNEW2)', t => {
  const good = listed('openssl', '2'), base = (more = {}) => rollout(t, { hosts: ['one', 'two', 'three'], pilots: ['one', 'two'], updates: [offer('openssl'), offer('curl')], ...more });
  const also = r => { r.f.advance(66 * sec); const plan = r.f.order('linux', ['one'], { packages: 'curl' }); r.f.due(); return plan; };
  const second = r => scanned(r.f, r.all[1], [offer('curl')], good), first = r => { scanned(r.f, r.all[0], [offer('curl')], good); held(r, /Pilot host two/); };
  // Running, then ended: only an inventory that began after its end counts, and it is asked for without waiting for the next interval.
  { const r = base(); first(r); const other = also(r), job = r.one.take(); assert.ok(job); second(r); held(r, /another job of it is offered, running/); r.f.advance(sec); r.one.report(job, DONE); r.f.get(''); held(r, /no complete inventory|has ended since/);
    r.one.failScan = true; r.f.advance(sec); r.one.poll(); held(r); r.one.failScan = false; r.f.advance(5 * minute); scanned(r.f, r.one, [], [...good, ...listed('curl', '2')]); freed({ ...r, f: { ...r.f, events: kind => r.f.events(kind).slice(1) } }); assert.equal(r.f.row(other).state, 'installed'); }
  // A host that cannot scan is asked every five minutes, not at every contact.
  { const r = base(); first(r); also(r); const job = r.one.take(); second(r); r.f.advance(sec); r.one.report(job, DONE); let asked = 0;
    for (let i = 0; i < 36; i++) { const { inventoryDue, inventoryAttempt } = r.one.raw(); if (inventoryDue) { asked++; r.f.call('poll', { inventoryStart: inventoryAttempt }, r.one.token); r.one.raw({ inventoryAttempt, inventoryFailure: 'locked' }); } r.f.advance(20 * sec); } assert.ok(asked >= 2 && asked <= 4, 'scans in twelve minutes: ' + asked); assert.equal(gate(r.f, r.plan), 'pending'); }
  // Offered without a claim blocks until the offer lapses. A job that only waits blocks nobody.
  { const r = base(); first(r); also(r); const job = r.one.poll(); assert.ok(job); second(r); held(r, /offered/); assert.equal(r.f.row(r.plan, 'three').state, 'waiting'); r.f.advance(2 * minute + sec); r.f.get(''); assert.equal(gate(r.f, r.plan), 'released'); assert.equal(r.one.claim(job), false); }
  { const r = base(); first(r); const other = also(r); second(r); assert.equal(gate(r.f, r.plan), 'released'); assert.equal(r.f.row(other).state, 'waiting'); }
  // Unknown blocks for good, a safe refusal of a busy package manager does not: it has changed nothing.
  { const r = base(); first(r); also(r); r.one.report(r.one.take(), { state: 'unknown', code: 'OUTCOME_UNKNOWN', message: 'x' }); second(r); held(r, /not verified/); r.f.advance(60 * minute); r.f.get(''); assert.equal(gate(r.f, r.plan), 'paused'); }
  { const r = base(); first(r); const other = also(r); r.one.busy(); assert.equal(r.f.row(other).state, 'waiting'); second(r); assert.equal(gate(r.f, r.plan), 'released'); }
  // A restart that another job needs, or one that runs. A hold.
  { const r = base(); first(r); also(r); const job = r.one.take(); r.f.advance(sec); r.one.report(job, { ...DONE, reboot: true }); second(r); const all = [...good, ...listed('curl', '2')]; scanned(r.f, r.one, [], all); held(r, /has not restarted/); r.f.advance(minute); scanned(r.f, r.one, [], all, { boot: r.f.now - sec }); assert.equal(gate(r.f, r.plan), 'released'); }
  { const r = base(); first(r); r.f.advance(66 * sec); r.f.order('reboot', ['one']); r.f.due(); const job = r.one.take(); assert.equal(job.action, 'reboot'); second(r); held(r, /running/); r.f.advance(minute); r.one.report(job, { state: 'verified', message: 'x' }); r.f.get(''); held(r); scanned(r.f, r.one, [offer('curl')], good, { boot: r.f.now }); assert.equal(gate(r.f, r.plan), 'released'); }
  { const r = base(); first(r); r.one.hold = { code: 'OUTCOME_UNKNOWN', since: 1 }; r.one.raw(); second(r); held(r, /local hold/); }
  // Reading, and what other hosts do, are not in the way.
  { const r = base(); first(r); r.f.db.prepare("INSERT INTO schedule_result (run_id,host,hostname,channel,state,started) SELECT id,'one','one','trivy','running',1 FROM schedule_run WHERE 0").run(); const o = r.f.order('linux', ['three'], { packages: 'curl' }); r.f.due(); assert.ok(r.rest.take()); assert.equal(r.f.row(o, 'three').state, 'running'); second(r); assert.equal(gate(r.f, r.plan), 'released'); }
  // The other channel of a Windows computer. An inventory that began before that job ended proves nothing any more.
  const f = setup(t, { hosts: ['one', 'two', 'three'], os: 'Windows' }), wu = f.hosts.map(h => f.agent(h.id, 'windows-update')), app = f.agent('one', 'winget'), kb = offer('KB5000001', '5'), row = [wuRow(kb.id, kb.identity)];
  wu.forEach(a => { a.updates = [kb]; a.poll(); }); app.updates = [offer('App.One')]; app.poll(); const plan = f.order('windows-update', ['one', 'two', 'three'], { packages: 'KB5000001', pilots: ['one', 'two'] }); f.due(); const jobs = [wu[0].take(), wu[1].take()]; f.advance(sec); wu[0].report(jobs[0], DONE); wu[1].report(jobs[1], DONE); scanned(f, wu[0], [], row);
  f.order('winget', ['one'], { packages: 'App.One' }); f.due(); f.api('/inventory/rescan', { host: 'one', channel: 'windows-update' }); const due = wu[0].raw(); assert.equal(f.call('poll', { inventoryStart: due.inventoryAttempt }, wu[0].token).inventoryStartAccepted, true);
  const job = app.take(); assert.ok(job); scanned(f, wu[1], [], row); assert.equal(gate(f, plan), 'pending'); f.advance(sec); app.report(job, DONE); f.advance(sec);
  f.call('poll', { inventoryAttempt: due.inventoryAttempt, inventoryAttemptProtocol: true, agentVersion: '3.4.1', agentApi: 1, reserveJob: true, inventory: { ...scan([], row), updateIdentities: true } }, wu[0].token);
  assert.equal(gate(f, plan), 'pending'); assert.match(f.view(plan, 'three').wait.detail, /another job of it has ended since its last inventory began/); f.advance(sec); f.get(''); wu[0].poll(); assert.equal(gate(f, plan), 'released', 'the server asked for the next one itself');
});

test('K12: an open gate is for one run, and stays open when unrelated work follows', t => {
  const f = setup(t, { hosts: ['one', 'two'] }), a = f.agent('one'), b = f.agent('two'); a.updates = b.updates = [offer('openssl'), offer('curl')]; a.poll(); b.poll();
  const plan = f.order('linux', ['one', 'two'], { pilots: ['one'], repeat: 'daily' }); f.due(); const gates = () => f.db.prepare('SELECT state FROM pilot_gate ORDER BY rowid').all().map(g => g.state);
  const job = a.take(); f.advance(sec); a.report(job, DONE); scanned(f, a, [offer('curl')], listed('openssl', '2')); assert.deepEqual(gates(), ['released']);
  f.advance(66 * sec); f.order('linux', ['one'], { packages: 'curl' }); f.due(); assert.ok(a.take()); assert.ok(b.take(), 'later work on the pilot does not close it again'); assert.deepEqual(gates(), ['released']);
  f.now += 24 * 60 * minute; f.get(''); assert.deepEqual(gates(), ['released', 'pending'], 'the next start has a gate of its own'); assert.equal(f.db.prepare('SELECT count(*) AS n FROM schedule_run WHERE plan_id=?').get(plan).n, 2); assert.equal(b.poll(), null);
});

test('K13: an order is for the version from its source, from the page to the claim (RNEW3)', t => {
  const at = (source, more = {}) => ({ ...offer('openssl'), source, ...more }), start = how => { const f = setup(t), a = f.agent('one'); a.updates = [at('repo-one')]; a.poll(); const plan = how === 'page' ? choose(f, 'openssl', '2') : f.order('linux', ['one'], { window: 120 }); if (how === 'page') f.get(''); else f.due(); return { f, a, plan }; };
  for (const how of ['page', 'schedule']) {
    { const { f, a, plan } = start(how), job = a.poll(); assert.deepEqual([job.versions, job.sources], [{ openssl: '2' }, { openssl: 'openssl\trepo-one\t' }]); f.advance(3 * minute); scanned(f, a, [at('repo-one')], []); f.advance(3 * minute); const again = a.take(); assert.deepEqual(again.sources, job.sources, 'unchanged'); a.report(again, DONE); assert.equal(f.row(plan).state, 'installed'); }
    // After the reservation has lapsed, at the claim, and at a retry: the same version from elsewhere starts nothing.
    { const { f, a, plan } = start(how); assert.ok(a.poll()); f.advance(3 * minute); scanned(f, a, [at('repo-two')], []); assert.equal(a.poll(), null); assert.deepEqual(ended(f, plan), ['action', 'CANDIDATE_CHANGED', 1]); assert.match(f.events('job ended')[0].message, /openssl 2, repo-one\./); assert.equal(f.row(plan).attempt_count, 0); }
    { const { f, a, plan } = start(how), job = a.poll(); f.db.prepare("UPDATE runner_inventory SET payload=json_set(payload,'$.updates[0].source','repo-two')").run(); assert.equal(a.claim(job), false); assert.equal(a.poll(), null); assert.equal(ended(f, plan)[1], 'CANDIDATE_CHANGED'); }
    { const { f, a, plan } = start(how); a.busy(); a.updates = [at('repo-two')]; f.toNext(plan); f.advance(2 * minute); assert.equal(a.poll(), null); assert.deepEqual(ended(f, plan), ['action', 'CANDIDATE_CHANGED', 1]); }
  }
  // An alias is a name that anybody can give: the fingerprint of the address belongs to it. An unknown one is not the known one.
  const x = 'a'.repeat(32), y = 'b'.repeat(32), bound = (before, after) => { const f = setup(t), a = f.agent('one'); a.updates = before; a.poll(); const plan = choose(f, 'openssl', '2'); f.get(''); const job = a.poll(); assert.ok(job); f.advance(3 * minute); scanned(f, a, after, []); f.advance(3 * minute); return a.take() ? 'same' : ended(f, plan)[1]; };
  assert.equal(bound([at('main', { origin: x })], [at('main', { origin: x })]), 'same'); assert.equal(bound([at('main', { origin: x })], [at('main', { origin: y })]), 'CANDIDATE_CHANGED'); assert.equal(bound([at('main', { origin: x })], [at('main')]), 'CANDIDATE_CHANGED');
  const arch = (name, source = 'main') => at(source, { name: 'openssl (' + name + ')' }), two = [arch('amd64'), arch('i386')];
  assert.equal(bound(two, [...two].reverse()), 'same'); assert.equal(bound(two, [arch('amd64')]), 'CANDIDATE_CHANGED'); assert.equal(bound([arch('amd64')], two), 'CANDIDATE_CHANGED'); assert.equal(bound(two, [arch('amd64'), arch('i386', 'other')]), 'CANDIDATE_CHANGED');
  // The page: another source is another offer. Without a source there is no order for an agent that promises exactly this one.
  { const f = setup(t), a = f.agent('one'); a.updates = [at('repo-one')]; a.poll(); const { pick } = seen(f, 'linux', 'openssl'); scanned(f, a, [at('repo-two')], []); assert.equal(refused(() => f.api('/patches', { channel: 'linux', package: 'openssl', when: 'now', selected: [pick], requestId: crypto.randomUUID(), parallel: 1 })), 409); }
  { const f = setup(t, { hosts: ['one', 'two'] }), a = f.agent('one'), b = f.agent('two', 'linux', { capable: false }); a.updates = b.updates = [at('')]; a.poll(); b.poll(); const row = seen(f, 'linux', 'openssl'); assert.equal(row.selectable, false); assert.match(row.reason, /does not identify/);
    const plan = f.order('linux', ['one', 'two']); f.due(); assert.equal(a.poll(), null); assert.equal(ended(f, plan)[1], 'CANDIDATE_UNCLEAR'); const job = b.take(); assert.ok(job, 'an older agent works as before'); assert.deepEqual([job.versions, job.sources], [undefined, undefined]); }
  // The other channels have their source in the version already, and a job for everything has neither.
  { const f = setup(t, { os: 'Windows' }), a = f.agent('one', 'winget'); a.updates = [offer('App.One')]; a.poll(); choose(f, 'App.One', '2', { channel: 'winget' }); f.get(''); const job = a.poll(); assert.deepEqual([job.versions, job.sources], [{ 'App.One': '2\nwinget' }, undefined]); }
  { const f = setup(t), a = f.agent('one'); a.poll(); f.order('linux', ['one'], { packages: '' }); f.due(); assert.deepEqual([a.poll()].map(j => [j.versions, j.sources]), [[undefined, undefined]]); }
});

test('K14: a running job keeps its place, so its return never makes one waiting job too many (RNEW4)', t => {
  const count = (f, host = 'one') => f.db.prepare("SELECT sum(state='waiting') AS waiting,sum(state='running') AS running FROM schedule_result WHERE host=? AND channel<>'trivy'").get(host), full = f => { const n = count(f); assert.ok(n.waiting <= 100 && n.waiting + n.running <= 100, JSON.stringify(n)); return n.waiting; };
  const start = (n, more = {}) => { const f = setup(t, more), a = f.agent('one', more.channel); a.poll(); more.before?.(f, a); const first = f.order(a.channel, ['one'], { window: 720 }); f.due(); const job = a.take(); assert.ok(job); const rest = many(n, i => f.order('linux', ['one'], { packages: 'p' + i, window: 720 })); f.due(); return { f, a, first, job, rest }; };
  for (const [n, waiting] of [[98, 99], [99, 100], [100, 100], [101, 100]]) {
    const { f, a, first, job, rest } = start(n); assert.equal(full(f), Math.min(n, 99)); a.report(job, SAFE); assert.equal(full(f), waiting); assert.equal(f.row(first).state, 'waiting', 'the older job keeps its turn');
    assert.deepEqual(rest.map(p => f.row(p).state), [...Array(Math.min(n, 99)).fill('waiting'), ...Array(Math.max(0, n - 99)).fill('action')]); assert.equal(f.events('queue full').length, Math.max(0, n - 99)); if (n > 99) assert.equal(f.view(rest.at(-1)).report.code, 'QUEUE_LIMIT');
    if (n >= 99) { assert.equal(refused(() => f.order('linux', ['one'])), 409); assert.match(f.view(first).wait.full ? 'full' : '', /full/); }
    // Every further attempt, a restart of the server and a lapsed offer keep the rule and the order.
    f.restart(); for (let i = 0; i < 2; i++) { f.toNext(first); f.advance(2 * minute); assert.ok(a.poll()); assert.equal(full(f), waiting); f.advance(2 * minute + sec); const again = a.take(); assert.ok(again); full(f); a.report(again, SAFE); assert.equal(full(f), waiting); }
    f.advance(31 * minute); f.get(''); assert.equal(f.row(first).state, 'action'); assert.equal(full(f), waiting - 1); assert.equal(refused(() => f.order('linux', ['one'])), 200, 'its end makes room');
  }
  // Cancelled while it runs, and retries turned off or on meanwhile: no place is given away that could be needed.
  { const { f, a, first, job } = start(99); f.api('/cancel', { id: first }); a.report(job, SAFE); assert.equal(f.row(first).state, 'action'); assert.equal(full(f), 99); }
  for (const [before, after, state] of [[0, 0, 'action'], [0, 5, 'waiting'], [5, 0, 'action']]) { const set = (f, busyRetries) => f.db.prepare('INSERT OR REPLACE INTO ops_config VALUES(1,1,?)').run(JSON.stringify({ busyRetries }));
    const { f, a, first, job } = start(100, { before: f => set(f, before) }); set(f, after); a.report(job, SAFE); assert.equal(f.row(first).state, state); full(f); }
  // An agent without attempts never comes back, so nothing is kept for it. Recurring starts, both channels of a computer, another host.
  { const f = setup(t), a = f.agent('one', 'linux', { capable: false }); a.poll(); f.order('linux', ['one'], { window: 720 }); f.due(); assert.ok(a.take()); many(101, i => f.order('linux', ['one'], { packages: 'p' + i, window: 720 })); f.due(); assert.equal(count(f).waiting, 100); }
  { const f = setup(t, { os: 'Windows', hosts: ['one', 'two'] }), a = f.agent('one', 'winget'); f.agent('one', 'windows-update').poll(); a.updates = [offer('App.One')]; a.poll(); const first = f.order('winget', ['one'], { packages: 'App.One', window: 720 }); f.due(); const job = a.take(); assert.ok(job);
    many(60, i => { f.order('windows-update', ['one'], { packages: 'KB500000' + i % 10, repeat: 'daily', window: 720 }); f.order('winget', ['one', 'two'], { packages: 'p' + i, repeat: 'daily', window: 720 }); }); f.due(); assert.equal(full(f), 99); assert.equal(count(f, 'two').waiting, 0 + f.db.prepare("SELECT count(*) AS n FROM schedule_result WHERE host='two'").get().n); a.report(job, SAFE); assert.equal(full(f), 100); assert.equal(f.row(first).state, 'waiting'); f.now += 24 * 60 * minute; f.get(''); full(f); }
});

test('K14: a queue that is too long from an earlier version is worked off, never cut', t => {
  const f = setup(t), a = f.agent('one'); a.updates = many(120, i => offer('p' + i)); a.poll(); const plans = many(100, i => f.order('linux', ['one'], { packages: 'p' + i, window: 720 })); f.due(); const job = a.take(); assert.ok(job);
  // What a version without the limit left behind: more waiting jobs than places, beside one that runs.
  for (let i = 0; i < 7; i++) { const id = crypto.randomUUID(); f.db.prepare("INSERT INTO schedule_run (id,plan_id,due,deadline,name,action,packages,parallel,host_delay_minutes) SELECT ?1,plan_id,due+1+?2,deadline,'old '||?2,action,packages,parallel,0 FROM schedule_run LIMIT 1").run(id, i); f.db.prepare("INSERT INTO schedule_result (run_id,host,hostname,channel,state) VALUES (?,'one','one','linux','waiting')").run(id); }
  const waiting = () => f.db.prepare("SELECT count(*) AS n FROM schedule_result WHERE state='waiting'").get().n; f.restart(); f.get(''); assert.equal(waiting(), 106); assert.equal(f.row(plans[0]).state, 'running');
  assert.equal(refused(() => f.order('linux', ['one'])), 409); const row = f.view(plans[1]); assert.deepEqual(row.wait.full, { waiting: 106, limit: 100, over: true }); assert.match(jobWait(row, String).text, /more jobs than its queue allows: 106 waiting, the limit is 100\. All of them are kept/);
  a.report(job, SAFE); assert.equal(waiting(), 107); assert.equal(f.row(plans[0]).state, 'waiting', 'its retry is not lost'); for (const plan of plans.slice(1, 8)) f.api('/cancel', { id: plan }); assert.equal(waiting(), 100); assert.equal(refused(() => f.order('linux', ['one'])), 409); f.api('/cancel', { id: plans[9] }); assert.equal(refused(() => f.order('linux', ['one'])), 200); assert.equal(f.events('queue full').length, 0);
});

test('K15: a pilot for everything is verified only with everything that its job really changed (RNEW5)', t => {
  const bulk = (changes, more = {}) => rollout(t, { packages: '', updates: [offer('curl')], result: { ...DONE, installed: 'curl 1 → 2\nvim 1 → 2', changes }, ...more }), good = [...listed('curl', '2'), ...listed('vim', '2')];
  const all = did(['curl', '2'], ['vim', '2']);
  { const r = bulk(all); assert.deepEqual(r.f.schedule.ops.expected('one', r.f.run(r.plan)), [['curl', '2']]); scanned(r.f, r.one, [], [...listed('curl', '2'), ...listed('vim', '1')]); held(r, /does not show vim 2/); scanned(r.f, r.one, [], good); freed(r); }
  for (const [what, changes, installed, why] of [
    ['nothing expected, vim changed', did(['curl', '2'], ['vim', '3']), good, /does not show vim 3/], ['removed', did(['curl', '2'], ['vim', '']), listed('curl', '2'), /removed vim/], ['listed and gone', all, listed('curl', '2'), /does not show vim 2/],
    ['an expected update is missing', did(['vim', '2']), [...listed('curl', '1'), ...listed('vim', '2')], /does not show curl 2/], ['a dependency too old', did(['curl', '2'], ['libcurl4:amd64', '2']), [...listed('curl', '2'), ...listed('libcurl4:amd64', '1')], /does not show libcurl4:amd64 2/],
    ['another architecture', did(['curl', '2'], ['libcurl4:i386', '2']), [...listed('curl', '2'), ...listed('libcurl4:amd64', '2')], /does not show libcurl4:i386 2/], ['only text for people', undefined, good, /did not list/], ['cut off', { complete: false }, good, /could not list everything/], ['cut off, with rows', { ...all, complete: false }, good, /could not list everything/],
    ['more rows than allowed', { complete: true, rows: many(501, i => ({ id: 'p' + i, to: '2' })) }, good, /could not list everything/], ['a row without a name', did(['curl', '2'], ['', '2']), good, /could not list everything/], ['twice', did(['curl', '2'], ['curl', '2']), good, /could not list everything/],
    ['a name that is none', did(['curl', '2'], ['<b>', '2']), good, /could not list everything/], ['an endless version', did(['curl', '2'.repeat(361)]), good, /could not list everything/], ['no list', { complete: true, rows: 'curl' }, good, /could not list everything/], ['no rows at all', did(), good, /contradict/]]) {
    const r = bulk(changes); scanned(r.f, r.one, [], installed); held(r, why); closed(r); assert.equal(r.rest.poll(), null, what); assert.equal(r.f.attempts(r.plan).length, 1, 'never a retry'); }
  // Nothing was expected and something changed; new packages that came along; a job that says it did nothing.
  { const r = bulk(did(['vim', '2']), { updates: [] }); assert.deepEqual(r.f.schedule.ops.expected('one', r.f.run(r.plan)), []); scanned(r.f, r.one, [], listed('vim', '1')); held(r, /vim 2/); scanned(r.f, r.one, [], listed('vim', '2')); freed(r); }
  { const r = bulk(did(['curl', '2'], ['libnew', '1'])); scanned(r.f, r.one, [], [...listed('curl', '2'), ...listed('libnew', '1')]); freed(r); }
  { const r = bulk(all, { result: { ...NOTHING, changes: all } }); scanned(r.f, r.one, [], good); held(r, /contradict/); }
  // Two architectures of one package: the list has to name both when the versions are not the expected ones.
  { const both = v => [...listed('curl:amd64', '3'), ...listed('curl:i386', v)], r = bulk(did(['curl:amd64', '3'])); scanned(r.f, r.one, [], both('1')); held(r, /does not show curl 2/); } { const r = bulk(did(['curl:amd64', '3'], ['curl:i386', '3'])); scanned(r.f, r.one, [], [...listed('curl:amd64', '3'), ...listed('curl:i386', '3')]); freed(r); }
  // An exception, a restart, an incomplete list of installed packages, a hold, and an older agent.
  { const r = bulk(all, { before: f => excepting(f, 'vim') }); scanned(r.f, r.one, [], good); held(r, /changed vim in spite of an exception/); } { const r = bulk(did(['curl', '2'], ['vim:amd64', '2']), { before: f => excepting(f, 'vim') }); scanned(r.f, r.one, [], good); held(r, /in spite of an exception/); }
  { const r = bulk(all, { result: { ...DONE, changes: all, reboot: true } }); scanned(r.f, r.one, [], good); held(r, /has not restarted/); scanned(r.f, r.one, [], good, { boot: r.f.now }); freed(r); }
  { const r = bulk(did(), { updates: [], result: NOTHING }); r.f.db.exec("CREATE TRIGGER part AFTER UPDATE OF payload ON runner_inventory WHEN new.host='one' BEGIN UPDATE runner_inventory SET payload=json_set(new.payload,'$.installedPackages.total',9) WHERE host='one'; END"); scanned(r.f, r.one, [], []); held(r, /does not list all installed/); }
  { const r = rollout(t, { packages: '', updates: [offer('curl')], before: (f, agents) => { agents[0].capable = false; } }); scanned(r.f, r.one, [], good); held(r, /did not list/); closed(r); }
  // WinGet: the source belongs to the version. Windows Update: the identity, not the number.
  const app = (row, installed) => { const r = rollout(t, { channel: 'winget', packages: '', updates: [offer('App.One')], result: { ...DONE, changes: did(['App.One', '2', 'winget'], row) } }); scanned(r.f, r.one, [], [...listed('App.One', '2'), ...installed]); return r; };
  freed(app(['App.Two', '5', 'winget'], listed('App.Two', '5'))); held(app(['App.Two', '5', 'winget'], listed('App.Two', '5', { latestSource: 'private' })), /App\.Two/); held(app(['App.Two', '5', 'winget'], listed('App.Two', '4')), /App\.Two/); held(app(['App.Two', '5'], listed('App.Two', '5')), /could not list everything/); held(app(['app.one', '2', 'winget'], []), /could not list everything/);
  // The expected program came from another catalog: it is there, and still not what the job was for.
  { const r = rollout(t, { channel: 'winget', packages: '', updates: [offer('App.One')], result: { ...DONE, changes: did(['App.One', '3', 'private']) } }); scanned(r.f, r.one, [], listed('App.One', '3', { latestSource: 'private' })); held(r, /does not show App\.One 2, winget/); }
  const kb = offer('KB5000001', '5'), late = guid('KB5000007') + '.3', wu = (rows, installed) => { const r = rollout(t, { channel: 'windows-update', packages: '', updates: [kb], result: { ...DONE, changes: did(['KB5000001', kb.identity], ...rows) } }); scanned(r.f, r.one, [], [wuRow('KB5000001', kb.identity), ...installed]); return r; };
  freed(wu([['KB5000007', late]], [wuRow('KB5000007', late)])); held(wu([['KB5000007', late]], [wuRow('KB5000007', guid('KB5000007') + '.2')]), /KB5000007/); held(wu([['KB5000007', 'title only']], []), /could not list everything/);
  // Named packages: the order is what they are verified against; what the list adds has to be there as well. "Busy" with a list contradicts itself.
  { const r = rollout(t, { result: { ...DONE, changes: did(['openssl', '2'], ['libssl', '2']) } }); scanned(r.f, r.one, [], [...listed('openssl', '2'), ...listed('libssl', '1')]); held(r, /libssl 2/); scanned(r.f, r.one, [], [...listed('openssl', '2'), ...listed('libssl', '2')]); freed(r); }
  { const f = setup(t), a = f.agent('one'); a.poll(); const plan = f.order('linux', ['one'], { packages: '' }); f.due(); a.report(a.take(), { ...SAFE, changes: did() }); assert.equal(f.row(plan).state, 'unknown'); }
  { const r = bulk(all); const shown = r.f.view(r.plan).report; assert.deepEqual(shown.changes, { complete: true, count: 2 }, 'the pages get a count'); }
});


// --- N: the latest allowed version, exact versions, everything ------------------------------------------------
const got = (...rows) => rows.map(([id, state, from, to]) => ({ id, state, ...(from ? { from } : {}), ...(to ? { to } : {}) }));
const newest = (f, pkg, { host = 'one', channel = 'linux', when = 'now', id, ...more } = {}) => { const row = seen(f, channel, pkg, host);
  return f.api('/patches', { channel, package: pkg, when, intent: 'latest', selected: [{ host, version: row.version, candidate: row.latestId || '0'.repeat(64) }], requestId: id ?? crypto.randomUUID(), parallel: 1, ...more }).id; };
const current = (id, version = '2') => listed(id, version, { current: true });

test('N01 N02: "latest" takes a newer version from the approved source, "exact" does not', t => {
  for (const [how, version, ok] of [['latest', '2', true], ['latest', '3', true], ['exact', '2', true], ['exact', '3', false]]) for (const channel of ['linux', 'winget', 'windows-update']) {
    const f = setup(t, { os: channel === 'linux' ? 'Linux' : 'Windows' }), a = f.agent('one', channel), pkg = { linux: 'openssl', winget: 'App.One', 'windows-update': 'KB5000001' }[channel]; a.updates = [offer(pkg)]; a.poll();
    const plan = how === 'latest' ? newest(f, pkg, { channel }) : choose(f, pkg, seen(f, channel, pkg).version, { channel }); f.get('');
    scanned(f, a, [offer(pkg, version)], []); f.advance(3 * minute); const job = a.take(), what = how + ' ' + version + ' ' + channel;
    if (!ok) { assert.equal(job, null, what); assert.deepEqual(ended(f, plan), ['action', 'CANDIDATE_CHANGED', f.attempts(plan).length], what); continue; }
    assert.equal(job.intent, how, what); if (how === 'exact') { assert.ok(job.versions[pkg]); assert.equal(Boolean(job.sources), channel === 'linux'); }
    else { assert.equal(job.versions, undefined, 'the host finds the version'); assert.deepEqual(job.sources, { [pkg]: { linux: 'openssl\twinget\t', winget: 'winget', 'windows-update': guid(pkg) }[channel] }); }
    a.report(job, { ...DONE, outcomes: got([pkg, 'updated', '1', version]), changes: channel === 'linux' ? did([pkg, version]) : channel === 'winget' ? did([pkg, version, 'winget']) : did([pkg, guid(pkg) + '.' + version]) });
    assert.equal(f.row(plan).state, 'installed'); if (channel === 'linux') assert.deepEqual(f.view(plan).report.outcomes, got([pkg, 'updated', '1', version]), 'the version that was really installed'); }
});

test('N03 N16: "latest" stops at another source, architecture or product, wherever that shows', t => {
  const x = 'a'.repeat(32), y = 'b'.repeat(32), at = (source, more = {}) => ({ ...offer('openssl', '3'), source, ...more }), one = [{ ...offer('openssl'), source: 'updates,security', origin: x }];
  const start = (how, before = one) => { const f = setup(t), a = f.agent('one'); a.updates = before; a.poll(); const plan = how === 'page' ? newest(f, 'openssl') : f.order('linux', ['one'], { intent: 'latest', window: 120 }); if (how === 'page') f.get(''); else f.due(); return { f, a, plan }; };
  for (const how of ['page', 'schedule']) for (const [what, after, ok] of [['one of the same repositories', [at('updates', { origin: x })], true], ['the same repository under another name', [at('renamed', { origin: x })], true], ['one more repository beside it', [at('updates,extra', { origin: x + ',' + y })], true],
    ['another address under the same name', [at('updates,security', { origin: y })], false], ['the address is no longer known', [at('updates,security')], false], ['another repository', [at('extra', { origin: y })], false], ['another architecture', [at('updates', { origin: x, name: 'openssl (i386)' })], false], ['a second architecture', [at('updates', { origin: x }), at('updates', { origin: x, name: 'openssl (i386)' })], false], ['no source', [at('')], false]]) {
    { const { f, a, plan } = start(how); assert.ok(a.poll(), what); f.advance(3 * minute); scanned(f, a, after, listed('openssl', '1')); f.advance(3 * minute); const job = a.take(); assert.equal(Boolean(job), ok, how + ': ' + what); if (!ok) { assert.match(ended(f, plan)[1], /^(SOURCE_CHANGED|PACKAGE_STATUS_UNKNOWN)$/, what); assert.equal(f.row(plan).attempt_count, 0); assert.match(f.view(plan).report.message, /Nothing was started/); } }
    { const { f, a, plan } = start(how); a.busy(); a.updates = after; a.installed = listed('openssl', '1'); f.toNext(plan); f.advance(2 * minute); assert.equal(Boolean(a.poll()), ok, 'retry, ' + how + ': ' + what); if (!ok) assert.equal(f.attempts(plan).length, 1); } }
  // Never step by step: a repository that was seen beside the approved one is not approved by that.
  { const { f, a, plan } = start('page'); assert.ok(a.poll()); f.advance(3 * minute); scanned(f, a, [at('updates,extra', { origin: x + ',' + y })], []); f.advance(3 * minute); const job = a.poll(); assert.equal(job.sources.openssl, 'openssl\tupdates,security\t' + x); f.advance(3 * minute); scanned(f, a, [at('extra', { origin: y })], []); f.advance(3 * minute); assert.equal(a.take(), null); assert.equal(ended(f, plan)[1], 'SOURCE_CHANGED'); }
  // Between the offer and the claim, with a restart of the server.
  { const { f, a, plan } = start('page'), job = a.poll(); f.db.prepare("UPDATE runner_inventory SET payload=json_set(payload,'$.updates[0].origin',?)").run(y); f.restart(); assert.equal(a.claim(job), false); assert.equal(a.poll(), null); assert.equal(ended(f, plan)[1], 'SOURCE_CHANGED'); }
  // Without an address on either side the name of the repository has to be the same.
  { const { f, a } = start('page', [{ ...offer('openssl'), source: 'main' }]); scanned(f, a, [at('main')], []); f.advance(3 * minute); assert.ok(a.take()); } { const { f, a, plan } = start('page', [{ ...offer('openssl'), source: 'main' }]); scanned(f, a, [at('other')], []); f.advance(3 * minute); assert.equal(a.take(), null); assert.equal(ended(f, plan)[1], 'SOURCE_CHANGED'); }
  // WinGet: the catalog. Windows Update: another revision is the same update, another UpdateID is not (N12).
  for (const [channel, pkg, before, after, ok] of [['winget', 'App.One', [offer('App.One')], [{ ...offer('App.One', '3'), source: 'private' }], false], ['windows-update', 'KB5000001', [offer('KB5000001')], [offer('KB5000001', '7')], true], ['windows-update', 'KB5000001', [offer('KB5000001')], [{ ...offer('KB5000001'), identity: guid('KB9') + '.1' }], false],
    ['windows-update', 'KB5000001', [offer('KB5000001')], [offer('KB5000001', '7'), { ...offer('KB5000001'), identity: guid('KB9') + '.1' }], false]]) {
    const f = setup(t, { os: 'Windows' }), a = f.agent('one', channel); a.updates = before; a.poll(); const plan = newest(f, pkg, { channel }); f.get(''); scanned(f, a, after, []); f.advance(3 * minute); assert.equal(Boolean(a.take()), ok, channel); if (!ok) assert.equal(ended(f, plan)[1], 'SOURCE_CHANGED'); }
  // One of two updates of a KB is installed meanwhile: that is progress, not another product. Gone without a trace is not.
  for (const [rows, ok] of [[[wuRow('KB5000001', guid('KB8') + '.1')], true], [[], false]]) { const f = setup(t, { os: 'Windows' }), a = f.agent('one', 'windows-update'), two = { ...offer('KB5000001'), identity: guid('KB8') + '.1' }; a.updates = [offer('KB5000001'), two]; a.poll(); newest(f, 'KB5000001', { channel: 'windows-update' }); f.get(''); scanned(f, a, [offer('KB5000001')], rows); f.advance(3 * minute); assert.equal(Boolean(a.take()), ok); }
});

test('N04 N05: nothing turns into "latest" by itself, and an older agent never gets it', t => {
  const f = setup(t, { hosts: ['one', 'two', 'three'] }), a = f.agent('one'), old = f.agent('two', 'linux', { capable: false }), early = f.agent('three'); early.noIntent = true; for (const x of [a, old, early]) x.poll();
  const intent = plan => f.db.prepare('SELECT intent FROM schedule_plan WHERE id=?').get(plan).intent;
  // A request without the field is what it was before; a contradiction is refused as a whole.
  assert.equal(intent(f.order('linux', ['one'])), 'exact'); assert.equal(intent(f.order('linux', ['one'], { packages: '' })), 'all'); assert.equal(intent(f.order('reboot', ['one'])), 'none');
  for (const bad of [{ packages: '', intent: 'latest' }, { packages: '', intent: 'exact' }, { packages: 'curl', intent: 'all' }, { packages: 'curl', intent: 'everything' }, { packages: 'curl', intent: null }, { packages: 'curl', intent: '' }]) assert.equal(refused(() => f.order('linux', ['one'], bad)), bad.intent === null ? 200 : 400, JSON.stringify(bad));
  assert.equal(refused(() => f.api('/plans', { name: 'x', action: 'linux', targets: ['one'], window: 60, parallel: 1, wall: wallTime(f.now + minute), repeat: 'once', scope: 'selected', packages: '', intent: 'all' })), 400, '"all" needs its confirmation as well');
  // Agents. The page says beforehand which hosts can take it.
  const row = seen(f, 'linux', 'openssl', 'two'); assert.equal(row.selectable, true, 'an exact order as before'); assert.equal(row.latestId, ''); assert.match(row.latestReason, /older than 3\.4\.1/); assert.equal(refused(() => newest(f, 'openssl', { host: 'two' })), 409);
  const plan = f.order('linux', ['one', 'two', 'three'], { intent: 'latest' }); f.due(); f.db.prepare("UPDATE schedule_result SET state='cancelled' WHERE run_id<>?").run(f.run(plan));
  for (const [agent, host] of [[old, 'two'], [early, 'three']]) { assert.equal(agent.poll(), null); assert.deepEqual([f.row(plan, host).state, JSON.parse(f.row(plan, host).report).code], ['action', 'INTENT_UNSUPPORTED']); assert.equal(f.row(plan, host).attempt_count, 0); }
  assert.equal(a.poll().intent, 'latest');
  // Editing keeps what was approved until a person chooses something else, and then nothing of the old choice is left.
  const g = setup(t), b = g.agent('one'); b.poll(); const order = choose(g, 'openssl', '2', { when: 'scheduled', wall: wallTime(g.now + 60 * minute) }), read = () => g.get('/plan', { id: order });
  const edit = more => { const p = read(); g.api('/edit', { id: order, revision: p.revision, name: p.name, action: 'linux', packages: 'openssl', scope: 'selected', targets: ['one'], wall: wallTime(g.now + 90 * minute), repeat: 'once', window: 60, parallel: 1, all: true, ...more }); return read(); };
  assert.deepEqual([edit({}).intent, read().targets[0].version], ['exact', from('openssl')]); const changed = edit({ intent: 'latest' }); assert.deepEqual([changed.intent, changed.targets[0].version], ['latest', undefined]); assert.equal(edit({}).intent, 'latest', 'and that is kept as well'); assert.equal(edit({ packages: '', intent: undefined }).intent, 'all'); assert.equal(edit({}).intent, 'exact', 'never back to "latest" by itself');
});

test('N04: a waiting job from before the upgrade keeps its contract, or asks for a review', t => {
  const start = (ordered, capable, version = '2') => { const f = setup(t), a = f.agent('one', 'linux', { capable }); a.poll(); const plan = f.order('linux', ['one']); f.due(); f.db.prepare('INSERT INTO ops_expected(host,run,payload,ordered) VALUES(?,?,?,?)').run('one', f.run(plan), JSON.stringify({ openssl: version }), ordered); f.restart(); return { f, a, plan, job: a.poll() }; };
  { const { f, plan, a, job } = start(0, false); assert.ok(job, 'an older agent, bound by 3.4.0: as before'); assert.equal(job.versions, undefined); assert.equal(a.claim(job), true); assert.equal(f.row(plan).attempt_count, 0); }
  { const { f, plan, job } = start(0, false, '1'); assert.equal(job, null, 'and as before not when the offer has changed'); assert.equal(ended(f, plan)[1], 'CANDIDATE_CHANGED'); }
  { const { job } = start(0, true); assert.deepEqual([job.intent, job.versions, job.sources], ['exact', { openssl: '2' }, { openssl: 'openssl\twinget\t' }], 'the agent was upgraded: bound anew, with its source'); }
  { const { f, plan, job } = start(1, true); assert.equal(job, null, 'an exact order that does not say from where'); assert.deepEqual(ended(f, plan), ['action', 'CANDIDATE_UNCLEAR', 0]); }
});

test('N05: an upgraded agent is asked for a new inventory before a job relies on the old one', t => {
  const f = setup(t), a = f.agent('one', 'linux', { capable: false }), received = () => f.db.prepare('SELECT received FROM runner_inventory').get().received, x = 'a'.repeat(32); a.poll(); const at = received(); f.advance(minute); a.poll(); assert.equal(received(), at, 'the same version: no extra scan');
  const plan = f.order('linux', ['one'], { intent: 'latest' }); f.due(); a.capable = true; a.updates = [{ ...offer('openssl'), origin: x }]; const job = a.poll(); assert.equal(received(), f.now); assert.deepEqual(job.sources, { openssl: 'openssl\twinget\t' + x }); assert.equal(f.row(plan).state, 'waiting');
  f.advance(minute); a.raw(); f.restart(); a.raw(); assert.equal(f.db.prepare('SELECT scan_requested FROM runner_inventory').get().scan_requested, null, 'once');
  // A failed scan is not asked for again at every contact.
  const g = setup(t), b = g.agent('one', 'linux', { capable: false }); b.poll(); g.advance(sec); b.capable = true; b.failScan = true; b.poll(); g.advance(sec); assert.equal(b.raw().inventoryDue, false);
});

test('N06: each selected package is looked at before anything starts, and missing offers are no proof', t => {
  const state = (updates, installed, more = {}) => { const f = setup(t), a = f.agent('one'); a.updates = updates; a.installed = installed; a.poll(); more.before?.(f); const plan = f.order('linux', ['one'], { packages: 'openssl\ncurl', intent: 'latest' }); f.due(); const job = a.poll(), r = f.row(plan); return { f, a, plan, job, state: r.state, report: JSON.parse(r.report ?? '{}') }; };
  // One is offered, the other proven current: both go to the host, which looks again. It never becomes "everything".
  { const r = state([offer('openssl')], [...listed('openssl', '1'), ...current('curl')]); assert.deepEqual([r.job.packages, r.job.intent, r.job.sources], [['openssl', 'curl'], 'latest', { openssl: 'openssl\twinget\t', curl: '' }]); }
  { const r = state([], [...current('openssl'), ...current('curl')]); assert.deepEqual(r.job.sources, { openssl: '', curl: '' }); assert.equal(r.a.claim(r.job), true); r.a.report(r.job, { state: 'noop', message: 'current', changes: did(), outcomes: got(['openssl', 'current', '2', '2'], ['curl', 'current', '2', '2']) }); assert.equal(r.f.row(r.plan).state, 'noop'); assert.equal(r.f.view(r.plan).report.outcomes.length, 2); }
  for (const [what, updates, installed, code, said] of [['not installed', [offer('openssl')], listed('openssl', '1'), 'PACKAGE_NOT_INSTALLED', ['curl', 'missing']], ['no offer and no proof', [offer('openssl')], [...listed('openssl', '1'), ...listed('curl', '1')], 'PACKAGE_STATUS_UNKNOWN', ['curl', 'unknown', '1']], ['one architecture is not proven', [offer('openssl')], [...listed('openssl', '1'), ...current('curl:amd64', '1'), ...listed('curl:i386', '1')], 'PACKAGE_STATUS_UNKNOWN', ['curl', 'unknown', '1']], ['nothing offered at all', [], [...listed('openssl', '1'), ...listed('curl', '1')], 'PACKAGE_STATUS_UNKNOWN', ['curl', 'unknown', '1']],
    ['locked on the host', [offer('openssl'), offer('curl')], [...listed('openssl', '1'), ...listed('curl', '1', { held: true })], 'PACKAGE_HELD', ['curl', 'held', '1', '2']], ['no source', [offer('openssl'), { ...offer('curl'), source: '' }], [...listed('openssl', '1'), ...listed('curl', '1')], 'PACKAGE_STATUS_UNKNOWN', ['curl', 'unknown', '1', '2']]]) {
    const r = state(updates, installed); assert.equal(r.job, null, what); assert.deepEqual([r.state, r.report.code], ['action', code], what); assert.deepEqual(r.report.outcomes.find(o => o.id === 'curl'), got(said)[0], what); assert.equal(r.f.attempts(r.plan).length, 0); }
  { const r = state([offer('openssl'), offer('curl')], [], { before: f => excepting(f, 'curl') }); assert.equal(r.job, null); assert.equal(r.state, 'action'); assert.match(r.report.message, /exception/); }
  // A current package that gets an offer while the job waits is bound to its source then, not before.
  { const r = state([offer('openssl')], [...listed('openssl', '1'), ...current('curl')]); r.f.advance(3 * minute); scanned(r.f, r.a, [offer('openssl'), offer('curl', '3')], [...listed('openssl', '1'), ...current('curl')]); r.f.advance(3 * minute); const job = r.a.poll(); assert.deepEqual(job.sources, { openssl: 'openssl\twinget\t', curl: 'curl\twinget\t' }); r.f.db.prepare("UPDATE runner_inventory SET payload=json_set(payload,'$.updates[1].source','private')").run(); assert.equal(r.a.claim(job), false); }
});

test('N10 N24: what became of each package is kept, checked and shown, and a part of an order is never tried again', t => {
  const f = setup(t), a = f.agent('one'); a.updates = [offer('openssl'), offer('curl')]; a.poll(); const plan = f.order('linux', ['one'], { packages: 'openssl\ncurl', intent: 'latest' }); f.due(); const job = a.take(), outcomes = got(['openssl', 'updated', '1', '2'], ['curl', 'unchanged', '1', '1']);
  a.report(job, { state: 'action', code: 'PARTIAL_RESULT', message: 'x', installed: 'openssl 1 → 2', changes: did(['openssl', '2']), outcomes }); const row = f.view(plan); assert.deepEqual([row.state, row.report.code, row.report.outcomes, row.report.changes], ['action', 'PARTIAL_RESULT', outcomes, { complete: true, count: 1 }]); assert.match(row.report.message, /Only a part/);
  f.advance(30 * minute); assert.equal(a.poll(), null); assert.equal(f.attempts(plan).length, 1);
  assert.deepEqual(packageLines(row.report), ['openssl · updated · 1 → 2', 'curl · not updated · 1']);
  for (const bad of [got(['other', 'updated', '1', '2']), got(['openssl', 'updated'], ['openssl', 'updated']), [{ id: 'openssl', state: '<b>' }], 'openssl', Array(51).fill(outcomes[0])]) { const g = setup(t), b = g.agent('one'); b.poll(); const p = g.order('linux', ['one']); g.due(); b.report(b.take(), { ...DONE, outcomes: bad }); assert.equal(g.view(p).report.outcomes, undefined); assert.equal(g.row(p).state, 'installed'); }
  // The host has more to say than the server knew. Nothing was started, so nothing is hidden and nothing is repeated.
  for (const code of ['SOURCE_CHANGED', 'PACKAGE_NOT_INSTALLED', 'PACKAGE_HELD', 'PACKAGE_STATUS_UNKNOWN', 'PLAN_NOT_ALLOWED']) { const g = setup(t), b = g.agent('one'); b.poll(); const p = g.order('linux', ['one'], { intent: 'latest' }); g.due(); b.report(b.take(), { state: 'action', code, message: 'x' }); assert.deepEqual(ended(g, p), ['action', code, 1]); assert.match(g.view(p).report.message, /Nothing was started/); assert.equal(b.poll(), null); }
});

test('N24: the report says what was approved and what became of each package, and holds no fingerprint', async t => {
  const f = setup(t), a = f.agent('one'), x = 'a'.repeat(32); a.updates = [{ ...offer('openssl'), origin: x }, offer('curl')]; a.poll(); const plan = f.order('linux', ['one'], { packages: 'openssl\ncurl', intent: 'latest' }); f.due();
  a.report(a.take(), { state: 'action', code: 'PARTIAL_RESULT', message: 'x', changes: did(['openssl', '2']), outcomes: got(['openssl', 'updated', '1', '2'], ['curl', 'unchanged', '1', '1']) }); assert.equal(f.row(plan).state, 'action');
  const service = reports(f.db, f.schedule.reportInventory, {}, () => f.now);
  const { id } = await service.api('/api/reports', 'POST', { name: 'Weekly', recipients: [] }), pdf = await service.api('/api/reports/pdf', 'GET', {}, new URLSearchParams({ id })), bytes = Buffer.from(pdf);
  let text = ''; for (let at = bytes.indexOf('stream\n'); at >= 0; at = bytes.indexOf('stream\n', at + 7)) { if (bytes.subarray(at - 3, at).toString() === 'end') continue; try { text += inflateSync(bytes.subarray(at + 7, bytes.indexOf('endstream', at))).toString('latin1'); } catch {} }
  text = [...text.matchAll(/<([0-9A-Fa-f]+)> Tj/g)].map(m => Buffer.from(m[1], 'hex').toString('latin1')).join(' ').replace(/\s+/g, ' ');
  assert.match(text, /openssl, curl \(latest allowed version\)/); assert.match(text, /Only a part of the selected packages/); assert.match(text, /openssl . updated . 1 .{1,3} 2; curl . not updated . 1/); assert.ok(!text.includes(x));
});

test('N22 N23: a recurring "latest" is fixed anew for each start, and one request is one order', t => {
  const f = setup(t), a = f.agent('one'); a.updates = [{ ...offer('openssl'), source: 'one' }]; a.poll(); const plan = f.order('linux', ['one'], { intent: 'latest', repeat: 'daily', window: 60 }), kept = () => f.db.prepare('SELECT payload FROM ops_expected').all().map(r => JSON.parse(r.payload)); f.due();
  const first = a.take(); assert.deepEqual(first.sources, { openssl: 'openssl\tone\t' }); a.report(first, { ...DONE, outcomes: got(['openssl', 'updated', '1', '2']), changes: did(['openssl', '2']) });
  f.advance(24 * 60 * minute); scanned(f, a, [{ ...offer('openssl', '3', '2'), source: 'two' }], listed('openssl', '2')); f.get(''); const second = a.take() ?? (f.advance(3 * minute), a.take()); assert.deepEqual(second.sources, { openssl: 'openssl\ttwo\t' }, 'a start of its own'); assert.equal(kept().length, 1); assert.deepEqual(f.db.prepare('SELECT DISTINCT intent FROM schedule_run WHERE plan_id=?').all(plan).map(r => r.intent), ['latest']);
  // The same request twice is one order, also when a newer version has come. Anything else under its number is refused.
  const g = setup(t), b = g.agent('one'); b.poll(); const id = crypto.randomUUID(), row = seen(g, 'linux', 'openssl'), send = more => g.api('/patches', { channel: 'linux', package: 'openssl', when: 'now', intent: 'latest', selected: [{ host: 'one', version: '2', candidate: row.latestId }], requestId: id, parallel: 1, ...more });
  const made = send({}).id; assert.equal(send({}).id, made); for (const more of [{ intent: 'exact' }, { intent: undefined }, { parallel: 2 }, { selected: [{ host: 'one', version: '2', candidate: row.candidateId }] }, { package: 'curl' }]) assert.equal(refused(() => send(more)), 409, JSON.stringify(more)); assert.equal(g.db.prepare('SELECT count(*) AS n FROM schedule_plan').get().n, 1);
  // A newer version from the same source leaves the open page valid for "latest" and not for "exact". Another source ends both.
  const h = setup(t), c = h.agent('one'); c.poll(); const page = seen(h, 'linux', 'openssl'), press = (intent, candidate) => refused(() => h.api('/patches', { channel: 'linux', package: 'openssl', when: 'now', intent, selected: [{ host: 'one', version: '2', candidate }], requestId: crypto.randomUUID(), parallel: 1 }));
  scanned(h, c, [offer('openssl', '3')], []); assert.equal(press('exact', page.candidateId), 409); assert.equal(press('latest', page.latestId), 200); assert.equal(press('latest', page.candidateId), 409, 'one fingerprint is not the other'); scanned(h, c, [{ ...offer('openssl', '3'), source: 'private' }], []); assert.equal(press('latest', page.latestId), 409);
});

test('N14 N15: a pilot of "latest" is verified by the version that its host really installed', t => {
  const go = (result, more = {}) => rollout(t, { intent: 'latest', result: { ...DONE, ...result }, ...more }), said = v => ({ outcomes: got(['openssl', 'updated', '1', v]), changes: did(['openssl', v]) });
  { const r = go(said('3')); held(r); scanned(r.f, r.one, [], listed('openssl', '2')); held(r, /does not show openssl 3/); scanned(r.f, r.one, [], listed('openssl', '3')); freed(r); }
  { const r = go({}); scanned(r.f, r.one, [], listed('openssl', '2')); held(r, /did not list/); closed(r); } { const r = go({ changes: did(['openssl', '2']) }); scanned(r.f, r.one, [], listed('openssl', '2')); held(r, /did not confirm openssl/); }
  { const r = go({ outcomes: got(['openssl', 'unchanged', '1', '1']), changes: did(['curl', '2']) }); scanned(r.f, r.one, [], [...listed('openssl', '1'), ...listed('curl', '2')]); held(r, /did not confirm openssl/); } { const r = go({ ...said('2'), changes: { complete: false } }); scanned(r.f, r.one, [], listed('openssl', '2')); held(r, /could not list everything/); }
  { const r = go({ state: 'noop', outcomes: got(['openssl', 'current', '2', '2']), changes: did() }); scanned(r.f, r.one, [], listed('openssl', '2')); freed(r); } { const r = go(said('3')); scanned(r.f, r.one, [offer('openssl', '4')], listed('openssl', '3')); held(r, /still offers openssl/); }
  const wu = (rows, installed) => { const r = go({ changes: did(...rows) }, { channel: 'windows-update', packages: 'KB5000001', updates: [offer('KB5000001', '5')] }); scanned(r.f, r.one, [], installed); return r; }, id = v => guid('KB5000001') + '.' + v;
  freed(wu([['KB5000001', id(6)]], [wuRow('KB5000001', id(6))])); held(wu([['KB5000001', id(6)]], [wuRow('KB5000001', id(5))]), /does not show/); held(wu([['KB5000001', guid('KB9') + '.1']], [wuRow('KB5000001', guid('KB9') + '.1')]), /does not show/);
  { const r = go({ outcomes: got(['App.One', 'updated', '1', '3']), changes: did(['App.One', '3', 'winget']) }, { channel: 'winget', packages: 'App.One', updates: [offer('App.One')] }); scanned(r.f, r.one, [], listed('App.One', '3', { latestSource: 'private' })); held(r, /does not show/); scanned(r.f, r.one, [], listed('App.One', '3')); freed(r); }
});

test('N25 (simulated): orders in quick succession on two Linux hosts and both channels of a computer, with everything in between', t => {
  const f = setup(t, { hosts: ['l1', 'l2', 'w1'], managed: { w1: 'Windows' } }), l1 = f.agent('l1'), l2 = f.agent('l2'), wu = f.agent('w1', 'windows-update'), app = f.agent('w1', 'winget'), all = [l1, l2, wu, app];
  l1.updates = l2.updates = ['a', 'b', 'c', 'd'].map(n => offer('pkg-' + n)); wu.updates = [offer('KB5000001'), offer('KB5000002')]; app.updates = [offer('App.One'), offer('App.Two')]; all.forEach(a => a.poll());
  const plans = [], put = (host, channel, pkg, intent) => { plans.push([host, channel, pkg, intent, intent === 'latest' ? newest(f, pkg, { host, channel }) : choose(f, pkg, seen(f, channel, pkg, host).version, { host, channel })]); f.advance(12 * sec); };
  // Ten orders within two minutes. Another program uses APT on the first host meanwhile and ends normally.
  put('l1', 'linux', 'pkg-a', 'latest'); put('l1', 'linux', 'pkg-b', 'exact'); put('l1', 'linux', 'pkg-c', 'latest'); put('l1', 'linux', 'pkg-d', 'latest'); put('l2', 'linux', 'pkg-a', 'exact'); put('l2', 'linux', 'pkg-b', 'latest');
  put('w1', 'windows-update', 'KB5000001', 'latest'); put('w1', 'winget', 'App.One', 'exact'); put('w1', 'winget', 'App.Two', 'latest'); put('w1', 'windows-update', 'KB5000002', 'exact');
  const free = f.now + 4 * minute, starts = [], state = p => f.row(p[4], p[0]).state, kb = v => did([v[0], guid(v[0]) + '.' + v[1]]); f.restart(); f.get(''); f.api('/cancel', { id: plans[3][4] });
  const publish = (a, id, v) => { a.updates = a.updates.map(u => (u.id === id ? { ...offer(id, v) } : u)); }; let changed = false;
  for (let i = 0; i < 90 && plans.some(p => ['waiting', 'running'].includes(state(p))); i++) {
    if (!changed && i === 3) { changed = true; for (const [id, a] of [['pkg-b', l1], ['pkg-c', l1], ['pkg-b', l2]]) publish(a, id, '3'); publish(app, 'App.Two', '3'); f.restart(); }
    for (const a of all) { const job = a.take(); if (!job) continue; const mine = plans.find(p => p[4] === f.db.prepare('SELECT r.plan_id FROM schedule_attempt x JOIN schedule_run r ON r.id=x.run_id WHERE x.attempt_id=?').get(job.id).plan_id);
      assert.ok(active(f).every(r => r.n === 1), 'one change at a time on a host'); assert.equal(job.intent, mine[3]);
      if (a === l1 && f.now < free) { a.report(job, SAFE); continue; }
      const id = job.packages[0], v = a.updates.find(u => u.id === id), to = v.candidate || v.identity.split('.')[1]; starts.push(mine); f.advance(5 * sec); assert.equal(all.filter(x => x.host === a.host).some(x => x !== a && x.poll()), false, 'the other channel waits');
      a.updates = a.updates.filter(u => u.id !== id); a.report(job, { ...DONE, outcomes: got([id, 'updated', '1', to]), changes: a === wu ? kb([id, to]) : a === app ? did([id, to, 'winget']) : did([id, to]) }); a.poll(); }
    f.advance(20 * sec); f.get(''); }
  assert.deepEqual(plans.map(state), ['installed', 'action', 'installed', 'cancelled', 'installed', 'installed', 'installed', 'installed', 'installed', 'installed']);
  assert.equal(JSON.parse(f.row(plans[1][4], 'l1').report).code, 'CANDIDATE_CHANGED', 'exact does not follow a newer version'); assert.equal(f.view(plans[2][4], 'l1').report.outcomes[0].to, '3', '"latest" does');
  assert.equal(starts.length, 8, 'each order was carried out once'); for (const host of ['l1', 'l2', 'w1']) { const order = starts.filter(p => p[0] === host).map(p => plans.indexOf(p)); assert.deepEqual(order, [...order].sort((x, y) => x - y), 'the oldest first on ' + host); }
  const h = f.view(plans[0][4], 'l1').attempts.history; assert.ok(h.length >= 2 && h.length <= 6 && h.slice(0, -1).every(x => x.outcome === 'busy')); assert.ok(f.row(plans[4][4], 'l2').finished < f.row(plans[0][4], 'l1').finished, 'the other host did not wait');
});

// --- Every kind of order, host, answer and interruption together, against a model of the hosts ---------------
// The model knows what is really installed and what really runs. The rules are checked after every transition: each
// order, contact, claim, report, cancellation, change of a setting and restart of the server.
test('model: orders, hosts, answers, pilots, exceptions, holds and restarts in random order keep every rule', t => {
  const pick = (random, list) => list[Math.floor(random() * list.length)], kinds = new Set(), codes = new Set(), reached = {};
  const reach = what => { reached[what] = (reached[what] ?? 0) + 1; };
  // MODEL_SEEDS=1,2,3 repeats a failure or searches further.
  for (const seed of (process.env.MODEL_SEEDS ?? '1,42,341,2026').split(',').map(Number)) {
    let state = seed; const random = () => (state = (state * 48271) % 2147483647) / 2147483647, chance = p => random() < p, log = [];
    const hosts = ['l1', 'l2', 'l3', 'l4', 'w1', 'w2', 'w3'], managed = { w1: 'Windows', w2: 'Windows', w3: 'Windows' }, f = setup(t, { hosts, managed, jitter: random }), all = [];
    // One of the Windows updates has two KB numbers, and Windows can name them in any order.
    const ids = { linux: ['pkg-a', 'pkg-b', 'pkg-c'], 'windows-update': ['KB5000001', 'KB5000002', 'KB5000004, KB5000005'], winget: ['App.A', 'App.B', 'App.C'] };
    const kbs = id => id.split(', '), namesOf = channel => channel === 'windows-update' ? ids[channel].flatMap(kbs) : ids[channel], covers = (list, id) => kbs(id).some(name => list?.includes(name));
    for (const h of hosts) for (const channel of managed[h] ? ['windows-update', 'winget'] : ['linux']) {
      const a = f.agent(h, channel, { capable: !chance(0.12) }); if (chance(0.12)) a.restricted = true;
      a.has = Object.fromEntries([...ids[channel], 'lib-x'].map(id => [id, 1])); a.offers = Object.fromEntries(ids[channel].map(id => [id, 2])); a.source = Object.fromEntries(ids[channel].map(id => [id, 'main'])); all.push(a); }
    const identity = (id, v) => guid(id) + '.' + v, label = id => chance(0.5) ? id : kbs(id).reverse().join(', ');
    // What the scan of an agent shows: the truth, or a report that is cut off, incomplete or missing.
    const look = a => { const due = Object.keys(a.offers).filter(id => a.offers[id] > a.has[id]);
      a.updates = due.map(id => a.channel === 'windows-update' ? { ...offer('KB1'), id: label(id), identity: identity(id, a.offers[id]) } : { ...offer(id, String(a.offers[id]), String(a.has[id])), ...(a.channel === 'linux' ? { source: a.source[id] } : {}) });
      a.installed = Object.entries(a.has).flatMap(([id, v]) => a.channel === 'windows-update' ? (v > 1 ? [{ ...wuRow(id === 'lib-x' ? '' : label(id), identity(id, v)) }] : []) : listed(id, String(v), a.offers[id] > v || id === 'lab-x' ? {} : { current: true }));
      a.failScan = chance(0.04); };
    const cut = a => { if (!chance(0.04)) return; f.db.prepare("UPDATE runner_inventory SET payload=json_set(payload,'$.truncated',json('true')) WHERE host=? AND channel=?").run(a.host, a.channel); };
    const working = new Map(), bound = new Map(), firstExcluded = new Map(), guard = new Set(), ends = new Map(), gates = new Map(), group = { scope: 'group', dynamic: true, group: 'QA', site: '', env: '' };
    const q = f.db.prepare('SELECT q.run_id,q.host,q.channel,q.state,q.attempt_count,q.report,r.packages,r.action,r.deadline FROM schedule_result q JOIN schedule_run r ON r.id=q.run_id'), rows = () => q.all();
    const rule = (ok, what) => assert.ok(ok, 'seed ' + seed + ': ' + what + '\n' + log.slice(-12).join('\n'));
    const places = f.db.prepare("SELECT host,sum(state='waiting') AS waiting,sum(state='running' AND retry_protocol=1) AS kept FROM schedule_result WHERE channel<>'trivy' GROUP BY host"), states = f.db.prepare('SELECT run_id,state FROM pilot_gate'), results = f.db.prepare("SELECT run_id,host,state,attempt_count FROM schedule_result");
    const check = after => {
      for (const r of active(f)) rule(r.n === 1, 'one change at a time on ' + r.host + ' after ' + after);
      for (const r of places.all()) { rule(r.waiting <= 100 && r.waiting + r.kept <= 100, 'queue of ' + r.host + ' after ' + after + ': ' + JSON.stringify(r)); if (r.waiting === 100) reach('full queue'); }
      for (const r of results.all()) { const key = r.run_id + r.host; if (r.attempt_count > 6) rule(false, 'six attempts'); const end = ends.get(key);
        if (end) { if (end !== r.state) rule(false, 'an end stays: ' + end + ' became ' + r.state); } else if (!['waiting', 'running', 'unknown'].includes(r.state)) ends.set(key, r.state); }
      for (const g of states.all()) { const before = gates.get(g.run_id); if (before === g.state) continue; rule(before === undefined || before === 'pending', 'a gate moves once'); gates.set(g.run_id, g.state); if (g.state !== 'released') continue;
        // The gate has opened just now: every pilot really has all that its job was for and did, and nothing goes on there.
        const pilots = f.db.prepare('SELECT q.* FROM schedule_pilot p JOIN schedule_result q ON q.run_id=p.run_id AND q.host=p.host WHERE p.run_id=?').all(g.run_id); reach(pilots.length > 1 ? 'several pilots verified' : 'one pilot verified');
        for (const row of pilots) { const a = all.find(x => x.host === row.host && x.channel === row.channel), what = 'pilot ' + row.host + ': '; rule(['installed', 'noop'].includes(row.state), what + 'a good end');
          for (const [id, v] of Object.entries(a.truth[g.run_id].has)) rule(a.has[id] === v, what + `has ${id} ${a.has[id]}, not ${v}`);
          rule(!all.some(x => x.host === row.host && working.get(x) && !working.get(x).reported), what + 'nothing runs'); rule(!all.some(x => x.host === row.host && x.known?.hold), what + 'no hold');
          // The contact that opens a gate can offer the next job of that host in the same answer, after it.
          rule(f.db.prepare("SELECT count(*) AS n FROM schedule_result WHERE host=? AND run_id<>? AND (state IN ('running','unknown') OR state='waiting' AND reservation_expires>? AND ?)").get(row.host, g.run_id, f.now, Number(after !== 'contact')).n === 0, what + 'nothing is offered or running');
          if (a.truth[g.run_id].newest) reach('pilot of "latest" verified');
          if (a.truth[g.run_id].bulk || a.truth[g.run_id].newest) { rule(a.truth[g.run_id].complete, what + 'a complete list of changes'); reach('bulk pilot verified'); if (row.channel === 'windows-update' && a.truth[g.run_id].has['KB5000004, KB5000005']) reach('update with two numbers verified'); } } }
    };
    const step = (what, work) => { const result = work(); check(what); return result; };
    for (let turn = 0; turn < 600; turn++) {
      f.advance(pick(random, [5, 20, 60, 90]) * sec);
      if (turn < 480 && chance(0.14)) { const channel = pick(random, Object.keys(ids)), mine = all.filter(a => a.channel === channel).map(a => a.host), named = chance(0.5);
        const packages = named ? namesOf(channel).filter(() => chance(0.4)).join('\n') || namesOf(channel)[0] : '', some = mine.filter(() => chance(0.8)), targets = some.length ? some : mine;
        const more = { packages, window: pick(random, [30, 60, 120]), parallel: pick(random, [1, 2, 100]), hostDelay: pick(random, [0, 0, 3]), repeat: pick(random, ['once', 'once', 'daily']), ...(named && chance(0.6) ? { intent: 'latest' } : {}) };
        if (chance(0.5) && targets.length > 1) more.pilots = targets.slice(0, chance(0.7) && targets.length > 2 ? 2 : 1); else if (chance(0.2)) Object.assign(more, group, { repeat: 'daily' });
        try { step('order', () => f.order(channel, targets, more)); log.push('order ' + channel + ' ' + JSON.stringify([targets, more])); } catch (e) { rule(e.status === 409, e.message); } }
      // One host gets more jobs than its queue has places, while one of them runs or comes back.
      if ([150, 153, 156].includes(turn)) for (let i = 0; i < 60; i++) try { f.order('linux', ['l4'], { packages: pick(random, ids.linux), window: 120 }); } catch (e) { rule(e.status === 409, e.message); reach('order refused'); }
      if (chance(0.06)) { const a = pick(random, all), id = pick(random, ids[a.channel]); a.offers[id]++; } // published
      if (chance(0.01)) { const a = pick(random, all), id = pick(random, ids[a.channel]); if (a.offers[id] > a.has[id]) a.offers[id] = a.has[id]; } // withdrawn
      if (chance(0.03)) { const a = pick(random, all.filter(x => x.channel === 'linux')), id = pick(random, ids.linux); a.source[id] = pick(random, ['main', 'mirror']); } // the same version from elsewhere
      if (chance(0.01)) try { const channel = pick(random, Object.keys(ids)); step('exception', () => f.api('/exceptions', { channel, package: pick(random, namesOf(channel)), group: 'QA', reason: 'x', expires: f.now + 20 * minute })); } catch (e) { rule(e.status === 400 || e.status === 409, e.message); }
      if (chance(0.01)) { const plan = pick(random, f.get('').plans); if (plan && !plan.cancelled) { step('cancel', () => f.api('/cancel', { id: plan.id })); log.push('cancel'); } }
      if (chance(0.01)) { step('restart', () => { f.restart(); f.get(''); }); }
      if (chance(0.01)) f.db.prepare('INSERT OR REPLACE INTO ops_config VALUES(1,1,?)').run(JSON.stringify({ busyRetries: pick(random, [0, 1, 5, 5, 5]) }));
      if (chance(0.02)) { const a = pick(random, all); a.hold = a.hold ? null : { code: 'OUTCOME_UNKNOWN', since: 1 }; }
      if (chance(0.03)) { const a = chance(0.3) ? all.find(x => x.host === 'l4') : pick(random, all); a.occupied = f.now + pick(random, [10, 60]) * minute; } // another program uses the package manager
      if (chance(0.004)) f.advance(3 * 60 * minute);
      for (const a of all) {
        if (chance(0.3)) continue; const busy = working.get(a);
        if (busy) { if (busy.until > f.now) continue; busy.reported = true; const before = f.db.prepare("SELECT count(*) AS n FROM schedule_result WHERE host=? AND state='waiting'").get(a.host).n; step('report', () => a.report(busy.job, busy.result)); if (busy.result === SAFE && before === 99) reach('back to a full queue'); if (chance(0.3)) step('report again', () => a.report(busy.job, busy.result)); if (chance(0.9)) working.delete(a); continue; }
        if (chance(0.1)) f.api('/inventory/rescan', { host: a.host, channel: a.channel });
        look(a); a.known = { hold: a.hold }; const job = step('contact', () => a.poll()); cut(a); if (!job) continue;
        const run = f.db.prepare("SELECT q.run_id,q.attempt_count,q.first_busy_at,r.deadline FROM schedule_result q JOIN schedule_run r ON r.id=q.run_id WHERE q.host=? AND q.channel=? AND q.state IN ('waiting','running') AND (q.active_attempt_id=? OR q.run_id=?)").get(a.host, a.channel, job.id, job.id), key = run.run_id + a.host;
        const pilots = f.db.prepare('SELECT host FROM schedule_pilot WHERE run_id=?').all(run.run_id).map(p => p.host);
        if (pilots.length && !pilots.includes(a.host)) rule(f.db.prepare('SELECT state FROM pilot_gate WHERE run_id=?').get(run.run_id).state === 'released', 'nobody passes the gate');
        rule(!f.db.prepare('SELECT 1 FROM schedule_runner WHERE host=? AND local_hold IS NOT NULL').get(a.host), 'no offer beside a local hold');
        rule(job.deadline <= run.deadline && (run.first_busy_at === null || job.deadline <= run.first_busy_at + 30 * minute), 'both limits of the start');
        const newest = f.db.prepare('SELECT intent FROM schedule_run WHERE id=?').get(run.run_id).intent === 'latest'; rule(!newest || a.capable, 'no older agent gets "latest"'); rule(!a.capable || job.intent === (newest ? 'latest' : job.packages.length ? 'exact' : 'all'), 'the intent arrives as it was approved');
        if (newest) { rule(job.versions === undefined && job.packages.every(id => typeof job.sources[id] === 'string') && Object.keys(job.sources).length === job.packages.length, 'terms for every package'); const old = JSON.parse(bound.get(key) ?? '{}'); for (const id of job.packages) if (old[id]) rule(old[id] === job.sources[id], 'terms never change once they are fixed'); bound.set(key, JSON.stringify(job.sources)); }
        else if (job.packages.length && a.capable) { rule(job.packages.every(id => job.versions[id]) && Object.keys(job.versions).length === job.packages.length, 'every version'); rule(a.channel !== 'linux' || job.packages.every(id => job.sources[id]), 'every source'); const v = JSON.stringify([job.versions, job.sources]);
          rule((bound.get(key) ?? v) === v, 'the versions and sources never change'); bound.set(key, v); } else rule(job.versions === undefined && job.sources === undefined, 'no versions');
        rule((firstExcluded.get(key) ?? []).every(id => job.excluded?.includes(id)), 'an exception never ends within a run');
        if (chance(0.1)) continue; // lost
        if (chance(0.05)) f.advance(pick(random, [30, 125]) * sec);
        const count = () => f.db.prepare('SELECT attempt_count FROM schedule_result WHERE run_id=? AND host=?').get(run.run_id, a.host).attempt_count, before = count(), ok = step('claim', () => a.claim(job));
        if (job.attempt) rule(count() === before + Number(ok), 'only a claim is an attempt'); if (!ok) continue; if (chance(0.1)) rule(step('claim again', () => a.claim(job)), 'the lost answer to a claim again');
        rule(!guard.has(a.host + job.id), 'no ID twice'); guard.add(a.host + job.id); firstExcluded.set(key, job.excluded ?? []); log.push(`${a.host} ${a.channel} claims ${job.packages} ${JSON.stringify(job.versions)}`);
        if (a.channel === 'linux' && job.sources && chance(0.15)) { const id = pick(random, job.packages); if (chance(0.5)) a.source[id] = a.source[id] === 'main' ? 'mirror' : 'main'; else a.offers[id]++; } // after the claim
        // What the host does with it: the agent of 3.4.1 installs exactly the versions of the job, from their sources, or nothing.
        const all_ = !job.packages.length, wanted = ids[a.channel].filter(id => a.offers[id] > a.has[id] && (all_ || covers(job.packages, id)) && !covers(job.excluded, id)), answer = a.occupied > f.now ? 0 : 0.2 + random() * 0.8, until = f.now + random() * 4 * minute;
        const asked = n => ids[a.channel].find(id => kbs(id).includes(n)), version = id => job.versions ? Number(job.versions[kbs(id).find(n => job.versions[n])].split('\n')[0].split('.').at(-1)) : a.offers[id], differs = job.versions && (job.packages.some(n => !ids[a.channel].some(id => kbs(id).includes(n) && a.offers[id] > a.has[id])) || wanted.some(id => version(id) !== a.offers[id] || a.channel === 'linux' && job.sources[id] !== [id, a.source[id], ''].join('\t')))
          || newest && job.packages.some(n => wanted.includes(asked(n)) && !{ linux: () => job.sources[n] === [n, a.source[n], ''].join('\t'), winget: () => job.sources[n] === 'winget', 'windows-update': () => job.sources[n] === guid(asked(n)) }[a.channel]());
        const truth = (a.truth ??= {})[run.run_id] = { bulk: all_, newest, complete: true, has: {} }, install = (list, more = []) => { const changed = [...list.map(id => [id, version(id)]), ...more]; for (const [id, v] of changed) a.has[id] = truth.has[id] = v; return changed; };
        // The list of the agent: right, cut off, or none from an older one. Sometimes a package that nobody offered comes along.
        const told = changed => { if (!a.capable) return {}; if (chance(0.1)) { truth.complete = false; return { changes: { complete: false } }; }
          return { changes: did(...changed.map(([id, v]) => a.channel === 'windows-update' ? [id === 'lib-x' ? '' : label(id), identity(id, v)] : a.channel === 'winget' ? [id, String(v), 'winget'] : [id, String(v)])) }; };
        if (!a.capable) truth.complete = false;
        const ends_ = worked => newest ? { outcomes: job.packages.map(n => worked.includes(asked(n)) ? { id: n, state: 'updated', to: String(version(asked(n))) } : { id: n, state: 'current', to: String(a.has[asked(n)]) }) } : {}; if (newest) for (const n of job.packages) if (!wanted.includes(asked(n))) truth.has[asked(n)] = a.has[asked(n)];
        if (answer < 0.2) working.set(a, { job, until: f.now, result: SAFE });
        else if (differs) { working.set(a, { job, until: f.now, result: { state: 'action', code: newest ? 'SOURCE_CHANGED' : 'CANDIDATE_CHANGED', message: 'x' } }); reach(newest ? '"latest" refused on the host' : 'refused on the host'); }
        else if (answer < 0.27) { install(wanted.slice(0, 1)); working.set(a, { job, until, result: { state: 'failed', code: 'PACKAGE_MANAGER_FAILED', message: 'x', packageOutput: 'E: ' + answer } }); }
        else if (answer < 0.32) { const lie = wanted.map(id => [id, version(id)]); Object.assign(truth.has, Object.fromEntries(lie)); working.set(a, { job, until, result: { ...DONE, installed: '', ...told(lie), ...ends_(wanted) } }); if (wanted.length) reach('says so, but nothing happened'); }
        else if (!wanted.length) working.set(a, { job, until, result: { ...NOTHING, changes: undefined, ...told([]), ...ends_([]) } });
        else { const extra = all_ && chance(0.3) ? [['lib-x', a.has['lib-x'] + 1]] : []; if (extra.length) reach('something came along'); working.set(a, { job, until, result: { ...DONE, installed: '', ...told(install(wanted, extra)), ...ends_(wanted) } }); if (newest) reach('"latest" installed'); }
      }
      check('turn');
    }
    for (const a of all) a.hold = null;
    for (const p of f.get('').plans) if (!p.cancelled) f.api('/cancel', { id: p.id });
    for (let i = 0; i < 200; i++) { f.advance(minute); for (const a of all) { const w = working.get(a); if (w && w.until <= f.now) { a.report(w.job, w.result); working.delete(a); } else a.raw(); } } check('the end');
    rule(!rows().some(r => ['waiting', 'running'].includes(r.state)), 'every job has an end'); rule(rows().filter(r => r.state === 'action').every(r => JSON.parse(r.report).message), 'and a reason');
    for (const r of rows()) { kinds.add(r.state); if (r.attempt_count > 1 && r.state === 'installed') codes.add('installed after a retry'); codes.add(JSON.parse(r.report ?? '{}').code); }
  }
  if (process.env.MODEL_SEEDS) { console.log(JSON.stringify(reached), [...kinds], [...codes]); return; }
  for (const kind of ['installed', 'noop', 'failed', 'action', 'missed', 'cancelled']) assert.ok(kinds.has(kind), 'reached: ' + kind);
  for (const code of ['CANDIDATE_CHANGED', 'PACKAGE_MANAGER_FAILED', 'QUEUE_LIMIT', 'installed after a retry']) assert.ok(codes.has(code), 'reached: ' + code);
  for (const what of ['one pilot verified', 'several pilots verified', 'bulk pilot verified', 'update with two numbers verified', 'something came along', 'full queue', 'back to a full queue', 'order refused', 'refused on the host', '"latest" installed', '"latest" refused on the host', 'pilot of "latest" verified', 'says so, but nothing happened']) assert.ok(reached[what] > 0, 'reached: ' + what + ' ' + JSON.stringify(reached));
}, { timeout: 480000 });

for (const channel of ['linux','winget','windows-update']) test('Pilot requests fresh evidence after server-side noop on busy retry: '+channel,t=>{
  const hosts=['one','two'], f=setup(t,{hosts,os:channel==='linux'?'Linux':'Windows'});
  const a=f.agent('one',channel), b=f.agent('two',channel), wu=channel==='windows-update';
  const id=wu?'KB5000001':channel==='winget'?'App.One':'openssl', item=offer(id);
  a.updates=b.updates=[item]; a.poll(); b.poll();
  const plan=f.order(channel,hosts,{pilots:['one'],packages:id});
  f.due(); a.busy(); f.toNext(plan); f.advance(2*minute);
  a.updates=[]; a.installed=wu?[wuRow(id,item.identity)]:listed(id,'2');
  assert.equal(a.poll(),null); assert.equal(f.row(plan).state,'noop');
  f.advance(minute); assert.equal(b.poll(),null); assert.equal(gate(f,plan),'pending');
  assert.equal(a.raw().inventoryDue,true);
  f.advance(sec); assert.equal(a.poll(),null); f.advance(sec);
  assert.ok(b.take()); assert.equal(gate(f,plan),'released');
});

test('A pilot asks for a new inventory also when its first offer was never answered', t => {
  const f = setup(t, { hosts: ['one', 'two'] }), a = f.agent('one'), b = f.agent('two'); a.poll(); b.poll();
  const plan = f.order('linux', ['one', 'two'], { pilots: ['one'], packages: 'openssl' });
  // The offer is lost: the job is bound to a version, but no attempt has begun. Somebody else installs it meanwhile.
  f.due(); assert.ok(a.poll()); f.api('/inventory/rescan', { host: 'one', channel: 'linux' }); f.advance(3 * minute);
  a.updates = []; a.installed = listed('openssl', '2');
  assert.equal(a.poll(), null); assert.equal(f.row(plan).state, 'noop'); assert.equal(f.row(plan).attempt_count, 0);
  f.advance(minute); assert.equal(b.poll(), null); assert.equal(gate(f, plan), 'pending'); assert.equal(a.raw().inventoryDue, true);
  f.advance(sec); assert.equal(a.poll(), null); f.advance(sec); assert.ok(b.take()); assert.equal(gate(f, plan), 'released');
});

test('H01 H02 H07 Operations: a job keeps its result for ever, the Dashboard follows the inventory, and an unknown outcome needs somebody', t => {
  for (const state of ['action', 'failed', 'unknown']) {
    const f = setup(t), a = f.agent('one'); a.poll(); const plan = f.order('linux', ['one']); f.due();
    a.report(a.take(), { ...SAFE, code: undefined, retryDisposition: undefined, state });
    const scan = updates => { f.advance(minute); a.updates = updates; f.api('/inventory/rescan', { host: 'one', channel: 'linux' }); a.poll(); };
    const same = dashboard => {
      const h = f.schedule.ops.health()[0], card = f.get('/host-summary', { host: 'one' });
      assert.deepEqual([h.job, h.installation, card.installation.state, f.row(plan).state], [state, state, state, state]);
      assert.equal(h.matters.length, Number(state === 'unknown'));
      assert.ok(![h, card, card.installation].some(x => Object.keys(x).some(k => /resolved/i.test(k))), 'nothing says that a result is resolved');
      assert.equal(f.get('/rollout').statuses[0].state, state === 'unknown' ? 'Verification pending' : dashboard);
    };
    scan([offer('openssl')]); same('Action required');
    scan([]); same('Verified');
    f.advance(13 * 60 * minute); same('Awaiting inventory'); // too old to say anything about today
  }
});

test('Explicit cancellation closes a pending pilot without pausing a later edit', t=>{
  for (const started of [false,true]) {
    const f=setup(t,{hosts:['one','two']}), a=f.agent('one'); a.poll();
    const id=f.order('linux',['one','two'],{pilots:['one']}); f.due();
    const job=started?a.take():a.poll();
    f.api('/cancel',{id});
    const p=f.get('/plan',{id});
    assert.equal(gate(f,id),'cancelled');
    if(started){ assert.equal(f.row(id).state,'running'); a.report(job,{state:'failed',message:'aborted'}); }
    else assert.equal(a.claim(job),false);
    f.api('/edit',{id,revision:p.revision,reschedule:true,name:'Next',action:'linux',packages:'openssl',targets:['one','two'],scope:'selected',repeat:'once',wall:wallTime(f.now+90*minute),window:60,parallel:1});
    f.advance(61*minute);
    assert.equal(f.get('').plans[0].status,'active');
    assert.equal(f.row(id,'two').state,'cancelled');
  }
});

test('Missed recurring pilot during downtime pauses before a new open window can dispatch',t=>{
  for (const repeat of ['daily','weekly']) {
    const f=setup(t,{hosts:['one','two']}), a=f.agent('one'); a.poll();
    const id=f.order('linux',['one','two'],{pilots:['one'],repeat});
    f.advance(((repeat==='daily'?1:7)*1440+2)*minute); f.restart();
    const view=f.get('');
    assert.equal(view.runs.length,1);
    assert.equal(view.runs[0].gateState,'paused');
    assert.equal(view.plans[0].status,'paused');
    assert.equal(a.take(),null);
    assert.equal(f.row(id).state,'missed');
  }
});

test('Editing the name before a spring gap preserves the nominal time of the next daily start', {skip:process.env.PATCHPLAN_TIMEZONE!=='Europe/Stockholm'},t=>{
  const f=setup(t); f.now=Date.parse('2027-03-26T12:00Z');
  const id=f.order('linux',['one'],{repeat:'daily',wall:'2027-03-27T02:30'});
  f.now=Date.parse('2027-03-27T01:30Z');
  const p=f.get('/plan',{id});
  f.api('/edit',{id,revision:p.revision,name:'Renamed',action:'linux',packages:'openssl',scope:'selected',targets:['one'],repeat:'daily',wall:p.nextWall,window:60,parallel:1});
  f.now=Date.parse('2027-03-28T01:30Z');
  assert.equal(f.get('/plan',{id}).nextWall,'2027-03-29T02:30');
});

test('One-time plan indicates issues after missed or failed work',t=>{
  for (const missed of [false,true]) {
    const f=setup(t), a=f.agent('one'); a.poll();
    f.order('linux',['one']); f.due();
    if(missed) f.advance(61*minute);
    else a.report(a.take(),{state:'failed',message:'failed'});
    assert.equal(f.get('').plans[0].status,'issues');
  }
});

test('Clock rollback and a repeated start never block unrelated schedules',t=>{
  const f=setup(t,{hosts:['one','two']});
  const first=f.now+minute, id=f.order('linux',['one']); f.due();
  const old=f.run(id);
  f.advance(-2*minute);
  const p=f.get('/plan',{id});
  const result=refused(()=>f.api('/edit',{id,revision:p.revision,reschedule:true,name:'Again',action:'linux',packages:'openssl',scope:'selected',targets:['one'],repeat:'once',wall:wallTime(first),window:60,parallel:1}));
  assert.ok([200,409].includes(result));
  // Also cover a schedule already saved before this version.
  f.db.prepare('UPDATE schedule_plan SET next_due=? WHERE id=?').run(first,id);
  const other=f.order('linux',['two']);
  f.advance(2*minute); f.get('');
  assert.equal(f.run(id),old);
  assert.equal(f.row(other,'two').state,'waiting');
  assert.equal(result,409);
});

test('Restore ends pending pilot verification without changing claimed work to cancelled',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'pph-check-')); t.after(()=>rmSync(dir,{recursive:true,force:true}));
  mkdirSync(join(dir,'backups'));
  const f=setup(t,{hosts:['one','two']}), a=f.agent('one'); a.poll();
  const id=f.order('linux',['one','two'],{pilots:['one']}); f.due(); assert.ok(a.take());
  const name='patchplan-1700000000000-12345678-1234-1234-1234-123456789012.sqlite';
  await backup(f.db,join(dir,'backups',name));
  const copy=new DatabaseSync(await restore(dir,name,{tokens:'revoke'})); t.after(()=>copy.close());
  assert.equal(copy.prepare('SELECT state FROM pilot_gate').get().state,'cancelled');
  assert.deepEqual(copy.prepare('SELECT state FROM schedule_result ORDER BY host').all().map(row=>row.state),['unknown','cancelled']);
});

test('An inventory failure report does not dispatch a reboot that became due during the scan',t=>{
  for (const channel of ['linux','windows-update']) {
    const f=setup(t,{os:channel==='linux'?'Linux':'Windows'}), a=f.agent('one',channel);
    const id=f.order('reboot',['one']);
    const {inventoryAttempt}=a.raw();
    assert.ok(inventoryAttempt);
    assert.ok(f.call('poll',{inventoryStart:inventoryAttempt},a.token).inventoryStartAccepted);
    f.advance(minute);
    const failure={inventoryAttempt,inventoryFailure:'Local inventory could not complete'};
    const reply=channel==='linux'?f.call('poll',{...failure,agentVersion:'3.4.1',agentApi:1,localHold:null,trivyEvidence:true},a.token):a.raw(failure);
    assert.ok(reply.inventoryFailureRecorded);
    assert.equal(reply.job,null);
    assert.equal(f.row(id).state,'waiting');
    assert.equal(f.row(id).reservation_expires,null);
    assert.equal(f.get('/agents').runners[0].busyRetry,true);
    f.advance(sec); assert.equal(a.take()?.action,'reboot');
  }
});

test('Run status distinguishes a cancelled pilot, a paused empty rollout and ongoing work',()=>{
  const base={total:2,cancelled:1,gateState:'cancelled'};
  assert.equal(runStatus(base),'cancelled');
  assert.equal(runStatus({...base,running:1}),'running');
  assert.equal(runStatus({...base,issues:1}),'issues');
  assert.equal(runStatus({total:0,gateState:'paused'}),'paused');
  assert.equal(runStatus({total:0}),'skipped');
  assert.equal(runStatus({total:2,gateState:'released',cancelled:0}),'finished');
});

// --- 3.5.0: jobs, updates and matters to verify are three things (docs/MAINTENANCE.md) -----------------------------
//
// Every page is asked through the functions that it uses itself: the Dashboard and the host card through the API,
// Operations through ops.health() and the functions of public/model.js, the history through /jobs.
const states = (f, host = 'one') => {
  const health = f.schedule.ops.health(), restart = f.schedule.rebootRequiredHosts(), status = f.get('/rollout').statuses.find(s => s.host === host), card = f.get('/host-summary', { host });
  const said = list => list.map(m => m.channel + ' ' + m.action + ' ' + (m.code ?? m.state)), here = health.filter(r => r.id === host);
  assert.deepEqual(said(status.matters), said(card.matters), 'Dashboard and host card agree');
  assert.deepEqual(said(here.flatMap(r => r.matters)).sort(), said(card.matters).sort(), 'Operations agrees');
  const shown = scope => healthRows({ health, restart }, { scope, host }).length > 0;
  return { dashboard: status.state, verify: said(card.matters), healthy: shown('Healthy'), attention: shown('Needs attention'), failed: shown('Failed'), rows: here, card, status };
};
const jobs = (f, filter = {}) => f.get('/jobs', filter).rows;
const told = (f, filter) => jobs(f, filter).map(r => jobStatus(r.state, r)[0] + ': ' + (r.packages.join(' ') || r.action));
const rescan = (f, a) => { f.advance(2 * minute); f.api('/inventory/rescan', { host: a.host, channel: a.channel }); a.poll(); };
const failedRestart = (f, a) => { const plan = f.order('reboot', [a.host]); f.due(); a.report(a.take(), { state: 'failed', message: 'The restart could not be started.' }); return f.row(plan, a.host); };
// One job from order to result. The agent reports an inventory of its own after it.
const work = (f, a, pkg, result, action = a.channel) => { const plan = f.order(action, [a.host], { packages: pkg }); f.due(); let job = a.take(); if (!job) { f.advance(2 * minute); job = a.take(); } a.report(job, result); return f.row(plan, a.host); };
const refusal = (pkg, code = 'PACKAGE_HELD') => ({ state: 'action', code, message: 'preflight', outcomes: [{ id: pkg, state: 'held' }] });

test('H01 H02 REG344 a job that was refused stays in the history, and the update stays offered, whatever succeeds after it', t => {
  const f = setup(t), a = f.agent('one'); a.updates = [offer('zlib'), offer('ssl_client', '1.37.0-r24', '1.37.0-r18'), offer('openrc-user')]; a.poll();
  work(f, a, 'zlib', DONE); a.updates = a.updates.slice(1); f.advance(2 * minute);
  const second = work(f, a, 'ssl_client', refusal('ssl_client')); f.advance(2 * minute);
  work(f, a, 'openrc-user', DONE); a.updates = a.updates.slice(0, 1); rescan(f, a);
  const all = ['Completed: openrc-user', 'Blocked: ssl_client', 'Completed: zlib'];
  assert.deepEqual(told(f), all); assert.deepEqual(told(f, { state: 'blocked' }), ['Blocked: ssl_client']);
  let s = states(f); assert.deepEqual([s.dashboard, s.status.offers, s.healthy, s.verify], ['Action required', 1, false, []], 'the update is still offered');
  assert.equal(s.rows[0].failedAt, undefined);
  // Another job updates it along with its own package. The refused job has not become a success by that.
  a.updates = []; rescan(f, a); s = states(f);
  assert.deepEqual([s.dashboard, s.healthy, told(f), f.db.prepare('SELECT report FROM schedule_result WHERE run_id=?').get(second.run_id).report], ['Verified', true, all, second.report]);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM schedule_attempt WHERE run_id=?').get(second.run_id).n, 1, 'a refusal is not tried again');
});
test('H03 REVIEW344 nothing offered, and the package of a refused job is not installed: nobody says that it was installed', t => {
  const f = setup(t), a = f.agent('one'); a.updates = [offer('ssl_client')]; a.poll(); work(f, a, 'ssl_client', refusal('ssl_client'));
  a.updates = []; a.installed = [{ id: 'zlib', name: 'zlib', installed: '2' }]; rescan(f, a);
  const s = states(f); assert.deepEqual([told(f), s.dashboard, s.rows[0].offers], [['Blocked: ssl_client'], 'Verified', 0]);
  assert.doesNotMatch(JSON.stringify([s.status, s.card, s.rows]), /ssl_client|resolved/i);
});
for (const code of deviationCodes)
  test('H04 H05 H10 S16 S17 REVIEW344 ' + code + ': it has to be verified, whatever the inventories and the later jobs say', t => {
    const f = setup(t), a = f.agent('one'); a.updates = [offer('ssl_client')]; a.poll();
    const plan = work(f, a, 'ssl_client', { state: 'action', code, message: 'changed', outcomes: [{ id: 'ssl_client', state: 'updated', from: '1', to: '2' }] });
    a.updates = []; a.installed = [{ id: 'ssl_client', name: 'ssl_client', installed: '2' }]; rescan(f, a);
    const open = () => { const s = states(f); assert.deepEqual([s.verify, s.dashboard, s.healthy, s.attention, s.card.matters[0].run], [['linux linux ' + code], 'Action required', false, true, plan.run_id]); return s; };
    const s = open(); assert.equal(s.status.offers, 0, 'the number of updates is not touched');
    assert.match(s.status.error, /has to be verified on the host/); assert.match(matterLabel(s.card.matters[0]), /^Installation · verification deviation$/);
    a.updates = [offer('zlib')]; rescan(f, a); work(f, a, 'zlib', DONE); a.updates = []; a.boot = f.now; rescan(f, a); f.restart(); open();
    assert.deepEqual(told(f, { state: 'deviations' }), ['Result requires review: ssl_client']);
    assert.ok(f.schedule.ops.health()[0].openIssues.length, 'a page of 3.4.3 that is still open does not call the host healthy');
    // It is no stop: the next job is offered, and an update that is offered is still what the Dashboard names first.
    a.updates = [offer('curl')]; rescan(f, a); assert.match(f.get('/rollout').statuses[0].reason, /updates are available/); f.order('linux', ['one'], { packages: 'curl' }); f.due(); assert.ok(a.take());
  });
test('H06 REVIEW344 another update under the same KB: two jobs, two results', t => {
  const f = setup(t, { os: 'Windows' }), a = f.agent('one', 'windows-update'); a.updates = [offer('KB5000001', '7')]; a.poll();
  work(f, a, 'KB5000001', { state: 'failed', message: 'broken' }); a.updates = [{ ...offer('KB5000001'), identity: guid('KB99') + '.1' }]; rescan(f, a);
  work(f, a, 'KB5000001', DONE); a.updates = []; rescan(f, a);
  assert.deepEqual(told(f), ['Completed: KB5000001', 'Failed: KB5000001']); assert.deepEqual([states(f).healthy, states(f).failed], [true, true]); f.advance(7 * 24 * 60 * minute); rescan(f, a); assert.deepEqual([states(f).healthy, states(f).failed, told(f).length], [true, false, 2], 'a week later only the history names it');
});
const evidence = { // what the last inventory is like, and whether it says that the host has no updates
  'nothing offered': [{}, true], 'still offered': [{ updates: [offer('openssl')] }, false], 'from before the job': [{ before: true }, false], 'more than was sent': [{ sql: "payload=json_set(payload,'$.truncated',json('true'))" }, false],
  'partial check': [{ sql: "update_state='partial'" }, false], 'a later scan failed': [{ sql: 'scan_error_at=received+1' }, false], 'older than the job by a moment': [{ sql: 'received=(SELECT max(finished) FROM schedule_result)-1' }, false],
  'from an agent that has not been seen since': [{ seen: -1 }, false],
};
for (const state of ['failed', 'action', 'missed']) for (const [name, [how, clean]] of Object.entries(evidence))
  test('H07 H08 H20 a job that ended as ' + state + ' and an inventory: ' + name, t => {
    const f = setup(t), a = f.agent('one'); a.updates = [offer('openssl')]; a.poll();
    const plan = f.order('linux', ['one']); f.due();
    if (state === 'missed') { f.advance(61 * minute); f.get(''); } else a.report(a.take(), { state, message: 'broken' });
    if (!how.before) { a.updates = how.updates ?? []; rescan(f, a); }
    if (how.sql) f.db.exec('UPDATE runner_inventory SET ' + how.sql);
    if (how.seen) f.db.exec('UPDATE schedule_runner SET last_seen=(SELECT received FROM runner_inventory)-1');
    const before = JSON.stringify(f.row(plan)), s = states(f), as = clean || state === 'missed' && name.startsWith('older'); // a job that never started changed nothing
    assert.deepEqual([s.dashboard === 'Verified', s.verify], [as, []]); if (!how.seen) assert.equal(s.healthy, as);
    assert.deepEqual([s.rows[0].job, jobs(f).length], [state, 1]); assert.equal(JSON.stringify(f.row(plan)), before);
  });
test('H09 D09 two Windows channels, a restart and a failed one: each says its own, and only a boot answers for a restart', t => {
  const f = setup(t, { os: 'Windows' }), w = f.agent('one', 'winget'), u = f.agent('one', 'windows-update');
  w.updates = [offer('App.One')]; u.updates = [offer('KB5000001')]; u.boot = f.now - 60 * minute; w.poll(); u.poll();
  work(f, u, 'KB5000001', { ...DONE, reboot: true }); u.updates = []; rescan(f, u); rescan(f, w);
  const list = () => f.schedule.rebootRequiredHosts();
  failedRestart(f, u); rescan(f, u);
  assert.deepEqual([states(f).dashboard, list(), states(f).status.offers], ['Restart required', ['one'], 1], 'neither the failed restart nor a clean inventory is a restart');
  w.updates = []; rescan(f, w); assert.deepEqual([states(f).dashboard, states(f).healthy], ['Restart required', false]);
  u.boot = f.now; rescan(f, u);
  const s = states(f); assert.deepEqual([s.dashboard, list(), s.healthy, s.failed], ['Verified', [], true, true]);
  assert.deepEqual(told(f, { state: 'failed' }), ['Failed: reboot'], 'the failed restart stays in the history');
});
test('H13 an unknown outcome and a running job: no boot, inventory, later job or removed agent lifts them', t => {
  const f = setup(t, { os: 'Windows' }), u = f.agent('one', 'windows-update'), w = f.agent('one', 'winget');
  u.updates = [offer('KB5000001')]; w.updates = [offer('App.One')]; u.poll(); w.poll();
  f.order('winget', ['one'], { packages: 'App.One' }); f.due();
  const job = w.take(); let s = states(f); assert.deepEqual([s.dashboard, s.healthy, s.verify], ['Maintenance in progress', false, []]);
  w.report(job, { state: 'unknown', message: 'lost' }); u.updates = []; w.updates = []; u.boot = f.now; rescan(f, u); rescan(f, w);
  s = states(f); assert.deepEqual([s.dashboard, s.verify, s.healthy, s.attention], ['Verification pending', ['winget winget unknown'], false, true]);
  const next = f.order('windows-update', ['one'], { packages: 'KB5000001' }); f.due();
  assert.equal(u.poll(), null, 'nothing starts on the host'); assert.equal(f.row(next).state, 'waiting');
  f.api('/runner', { host: 'one', channel: 'winget', revoke: true });
  s = states(f); assert.deepEqual([s.dashboard, s.healthy, s.attention, s.rows.map(r => [r.channel, r.contact, r.job])],
    ['Verification pending', false, true, [['windows-update', 'Reporting', 'None'], ['winget', 'Missing', 'unknown']]]);
});
test('D05 H21 the release of an unknown outcome: only with a fresh inventory and an attestation, and the job keeps what was known', t => {
  const f = setup(t), a = f.agent('one'); a.poll(); const row = work(f, a, 'openssl', { state: 'unknown', message: 'lost' }); a.hold = { code: 'OUTCOME_UNKNOWN', since: f.now, job: row.run_id };
  const release = (extra = {}) => refused(() => f.api('/release', { id: row.run_id, host: 'one', state: 'unknown', confirmed: true, attestation: { noActiveMutation: true, packageStateChecked: true, note: 'dpkg --audit is clean' }, ...extra }));
  assert.equal(release(), 400, 'no inventory since'); rescan(f, a);
  assert.equal(release({ attestation: { noActiveMutation: true, packageStateChecked: true, note: 'ok' } }), 400); assert.equal(states(f).verify.length, 1);
  assert.equal(release(), 200); assert.equal(release(), 400, 'once');
  const after = f.db.prepare('SELECT state,report FROM schedule_result WHERE run_id=?').get(row.run_id), report = JSON.parse(after.report);
  assert.deepEqual([after.state, report.message, report.operatorAttestation.previousState, states(f).verify], ['action', 'lost', 'unknown', []]);
  assert.ok(f.db.prepare('SELECT local_hold FROM schedule_runner').get().local_hold, 'the hold on the host is not the business of the server');
});
test('D08 a late report and an inventory from before the end of a job prove nothing', t => {
  const f = setup(t), a = f.agent('one', 'linux', { capable: false }); a.updates = [offer('openssl')]; a.poll();
  const plan = f.order('linux', ['one']); f.due(); const job = a.take(); f.advance(minute);
  f.db.prepare("UPDATE runner_inventory SET received=?,total=0,payload=json_set(payload,'$.updates',json('[]'))").run(f.now); f.advance(minute); // an inventory that ran beside the job
  a.report(job, DONE); let s = states(f); assert.deepEqual([s.dashboard, s.healthy], ['Awaiting inventory', false]);
  a.report(job, { state: 'failed', message: 'late' }); assert.equal(f.row(plan).state, 'installed'); assert.deepEqual(told(f), ['Completed: openssl']);
  a.updates = []; rescan(f, a); s = states(f); assert.equal(s.dashboard, 'Verified');
});
test('H10 H12 the words for a result say only what its report proves', () => {
  const say = (state, job) => jobStatus(state, job)[0];
  for (const code of refusalCodes) assert.equal(say('action', { started: 1, code }), 'Blocked', code);
  for (const code of ['PARTIAL_RESULT', 'VERSION_NOT_CONFIRMED', ...deviationCodes]) assert.equal(say('action', { started: 1, report: { code } }), 'Result requires review', code);
  assert.deepEqual([say('action', { started: null }), say('action', { started: 1 }), say('action'), say('action', { started: 1, code: 'NEW_CODE' }), say('failed', { started: 1, code: 'PACKAGE_HELD' })], ['Blocked', 'Action required', 'Action required', 'Action required', 'Failed']);
  assert.deepEqual(['installed', 'verified', 'noop', 'unknown', 'missed', 'cancelled', 'waiting', 'running'].map(s => say(s, { started: 1 })),
    ['Completed', 'Completed · restart verified', 'Completed · no changes needed', 'Unknown · verification required', 'Blocked · start window missed', 'Cancelled', 'Queued', 'Running']);
  assert.ok(!refusalCodes.some(code => deviationCodes.includes(code) || ['OUTCOME_UNKNOWN', 'PACKAGE_MANAGER_FAILED', 'LOCAL_OPERATION_FAILED', 'RESTART_FAILED'].includes(code)));
});
test('H11 H19 hundreds of random histories: every filter gives what a plain reading of all rows gives, page by page, also for equal times and while jobs end', () => {
  let n = 99; const random = k => { n = (n * 1664525 + 1013904223) % 4294967296; return Math.floor(n / 4294967296 * k); }, one = a => a[random(a.length)];
  const f = setup(null, { hosts: ['a', 'b', 'c'], managed: { c: 'Windows' } }), q = sql => f.db.prepare(sql), lanes = [['a', 'linux'], ['b', 'linux'], ['c', 'windows-update'], ['c', 'winget']], all = [];
  const end = (i, at) => { const channel = one(['linux', 'windows-update', 'winget']), action = channel !== 'winget' && !random(4) ? 'reboot' : channel, due = f.now - random(300) * 60 * minute;
    q("INSERT INTO schedule_plan(id,name,action,packages,targets,wall,repeat,window_minutes,parallel,intent) VALUES(?,'p',?,'[]','[]','2026-01-01T00:00','once',60,1,?)").run('p' + i, action, action === 'reboot' ? 'none' : 'all');
    const packages = action === 'reboot' ? [] : one([[], ['openssl'], ['zlib', 'curl']]);
    q("INSERT INTO schedule_run(id,plan_id,due,deadline,name,action,packages,intent) VALUES(?,?,?,?,?,?,?,'none')").run('r' + i, 'p' + i, due, due, 'job ' + i % 7, action, JSON.stringify(packages));
    for (const [host, lane] of lanes) if (lane === channel && random(5)) {
      const state = one(['installed', 'noop', 'failed', 'action', 'action', 'missed', 'cancelled', 'unknown']), started = ['missed', 'cancelled'].includes(state) || state === 'action' && !random(3) ? null : due, finished = at ?? due + one([0, 0, minute]);
      const code = state === 'action' ? one([undefined, 'PACKAGE_HELD', 'PARTIAL_RESULT', 'LOCAL_POLICY_CHANGED']) : undefined, report = started === null ? null : JSON.stringify({ message: 'm' + i, code });
      const { lastInsertRowid } = q('INSERT INTO schedule_result(run_id,host,hostname,channel,state,started,finished,report) VALUES(?,?,?,?,?,?,?,?)').run('r' + i, host, 'Host ' + host, channel, state, started, finished, report);
      all.push({ id: Number(lastInsertRowid), host, channel, state, started, finished, code: report && code, text: ['Host ' + host, 'job ' + i % 7, JSON.stringify(packages), report ?? ''].join(' ').toLowerCase() });
    } };
  for (let i = 0; i < 400; i++) end(i);
  const plain = { all: () => true, completed: r => ['installed', 'noop', 'verified'].includes(r.state), failed: r => r.state === 'failed', unknown: r => r.state === 'unknown', cancelled: r => r.state === 'cancelled',
    blocked: r => jobStatus(r.state, r)[0].startsWith('Blocked'), review: r => r.state === 'action' && !jobStatus(r.state, r)[0].startsWith('Blocked'), deviations: r => r.state === 'action' && deviationCodes.includes(r.code) };
  const day = 24 * 60 * minute, when = { '': [0, Infinity], week: [f.now - 7 * day, f.now - 3 * day] };
  let pages = 0;
  for (const state of Object.keys(plain)) for (const host of ['', 'a', 'c']) for (const channel of ['', 'winget']) for (const search of ['', 'OPENSSL', 'job 3']) for (const [name, [from, to]] of Object.entries(when)) {
    const expected = all.filter(r => plain[state](r) && (!host || r.host === host) && (!channel || r.channel === channel) && r.text.includes(search.toLowerCase()) && r.finished >= from && r.finished <= to).sort((a, b) => b.finished - a.finished || b.id - a.id).map(r => r.id);
    const got = []; let before = '';
    do { const page = f.get('/jobs', { state, host, channel, q: search, ...(name ? { from, to } : {}), before }); pages++; assert.ok(page.rows.length <= 50);
      got.push(...page.rows.map(r => q('SELECT rowid AS id FROM schedule_result WHERE run_id=? AND host=?').get(r.run, r.host).id)); before = page.next; } while (before);
    assert.deepEqual(got, expected, [state, host, channel, search, name].join('|'));
  }
  assert.ok(pages > 300, String(pages));
  const first = f.get('/jobs'), known = [...all]; for (let i = 400; i < 420; i++) end(i, f.now); // jobs end while somebody reads
  const second = f.get('/jobs', { before: first.next }), key = r => r.run + r.host; assert.ok(!second.rows.some(r => first.rows.some(x => key(x) === key(r))));
  assert.deepEqual(second.rows.map(key), known.sort((a, b) => b.finished - a.finished || b.id - a.id).slice(50, 100).map(r => q('SELECT run_id||host AS k FROM schedule_result WHERE rowid=?').get(r.id).k));
  for (const wrong of [{ state: 'nonsense' }, { channel: 'trivy' }, { before: 'x' }, { from: 'abc' }]) assert.equal(refused(() => f.get('/jobs', wrong)), 400);
  // The matters are the same as a plain reading too, and the numbers of the week.
  const found = f.schedule.ops.matters(); for (const host of 'abc') assert.deepEqual((found.get(host) ?? []).length, all.filter(r => r.host === host && (r.state === 'unknown' || plain.deviations(r))).length);
  f.db.close();
});
test('P01 P02 no page and no timer reads the whole history, and more hosts need no more statements', () => {
  const statements = hosts => {
    const f = setup(null, { hosts: Array.from({ length: hosts }, (_, i) => 'h' + i) }), prepare = f.db.prepare.bind(f.db), seen = [];
    for (const { id } of f.hosts) { const a = f.agent(id); a.updates = []; a.poll(); }
    f.db.prepare = sql => { const statement = prepare(sql); return new Proxy(statement, { get: (s, k) => ['get', 'all', 'run'].includes(k) ? (...a) => { seen.push(sql); return s[k](...a); } : s[k] }); };
    f.restart();
    const parts = {};
    for (const [name, fn] of Object.entries({ health: () => f.schedule.ops.health(), rollout: () => f.get('/rollout'), restarts: () => f.schedule.rebootRequiredHosts(), timer: () => f.schedule.tick(),
      jobs: () => f.get('/jobs'), 'one host': () => f.get('/jobs', { host: 'h1', state: 'blocked' }), filters: () => { for (const state of ['completed', 'failed', 'unknown', 'cancelled', 'blocked', 'review', 'deviations']) f.get('/jobs', { state, q: 'x' }); f.schedule.ops.matters('h1'); f.schedule.ops.events.of('h1', 'linux', 'failed', 1); }, events: () => { f.schedule.ops.events.since(f.now - minute, [], 200); f.schedule.ops.events.unknown(); } })) {
      seen.length = 0; fn(); parts[name] = seen.length;
      for (const sql of new Set(seen)) for (const { detail } of prepare('EXPLAIN QUERY PLAN ' + sql).all()) {
        // An index that is read from end to end is the whole history too. Only the one of the deviations is small.
        if (/^SCAN (q|schedule_result)\b/.test(detail)) assert.match(detail, /USING (COVERING )?INDEX schedule_verify$/, name + ': ' + sql);
        // An update that starts from the runs would read every result of every run that has ended.
        if (/^\s*UPDATE schedule_result/.test(sql)) assert.doesNotMatch(detail, /^SEARCH schedule_result .*\(run_id=/, name + ': ' + sql);
      }
    }
    f.db.close(); return parts;
  };
  assert.deepEqual(statements(40), statements(3));
});

test('A backup from the middle of a vulnerability scan does not lock the host; an installation still has to be verified', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'pph-scan-')); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const scan = (run, host) => ["INSERT INTO schedule_plan(id,name,action,packages,targets,wall,repeat,window_minutes,parallel,intent) VALUES('" + run + "','Scan','trivy','[]','[]','2026-01-01T00:00','once',60,1,'none')",
    "INSERT INTO schedule_run(id,plan_id,due,deadline,name,action,intent) VALUES('" + run + "','" + run + "',1,1,'Scan','trivy','none')", "INSERT INTO schedule_result(run_id,host,hostname,channel,state,started) VALUES('" + run + "','" + host + "','" + host + "','trivy','running',1)"].join(';');
  const live = openDatabase(join(dir, 'patchplan-home.sqlite')), f = setup(null, { hosts: ['one', 'two'], db: live }), a = f.agent('one'), b = f.agent('two');
  a.poll(); b.poll(); f.order('linux', ['two']); f.due(); assert.ok(b.take()); live.exec(scan('s', 'one'));
  mkdirSync(join(dir, 'backups')); const name = 'patchplan-1700000000000-12345678-1234-1234-1234-123456789012.sqlite'; await backup(live, join(dir, 'backups', name));
  const file = await restore(dir, name, { tokens: 'keep' }), db = openDatabase(file); live.close(); t.after(() => db.close());
  const g = setup(null, { hosts: ['one', 'two'], db }), state = host => db.prepare('SELECT state,report FROM schedule_result WHERE host=? ORDER BY rowid').get(host);
  assert.deepEqual([state('one').state, JSON.parse(state('one').report).message], ['failed', 'The database was restored while this scan was running. Start a new scan.']);
  assert.equal(state('two').state, 'unknown', 'what may have changed the host is not settled by this');
  g.now = Date.now(); const one = g.agent('one'); one.poll(); const plan = g.order('linux', ['one']); g.due(); one.report(one.take(), DONE); assert.equal(g.row(plan).state, 'installed', 'the host works on');
  // A database that an earlier version restored: the timer of the server frees the host, and nothing else.
  db.exec(scan('old', 'one').replace("'trivy','running',1)", "'trivy','unknown',1)")); assert.equal(g.get('/rollout').statuses[0].state, 'Verification pending');
  g.schedule.tick(); assert.deepEqual([db.prepare("SELECT state FROM schedule_result WHERE run_id='old'").get().state, state('two').state], ['failed', 'unknown']);
  assert.notEqual(g.get('/rollout').statuses[0].state, 'Verification pending'); assert.equal(g.get('/rollout').statuses[1].state, 'Verification pending');
});

// The alerts of the server with the real hosts, the real table and a mail server that is only a function.
function mailing(t, f, to = 'a@example.org') {
  const dir = mkdtempSync(join(tmpdir(), 'pph-alerts-')); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const m = { to, sent: [], refuse: new Set(), mono: 0, during: () => {}, start() { m.service = service(f.db, dir, { rebootRequiredHosts: () => f.schedule.rebootRequiredHosts(), get ops() { return { ...f.schedule.ops, settings: () => ({ ...f.schedule.ops.settings(), backupHours: 0, alerts: m.to }) }; } },
    { notify: async (list, text) => { m.sent.push([list.join(' '), text]); await m.during(); return list.filter(x => !m.refuse.has(x)); } }, { monotonic: () => m.mono }); },
    async tick() { const n = m.sent.length; m.mono += minute; m.service.tick(); await m.service.stop(); return m.sent.slice(n); } };
  m.start(); return m;
}
const at = ms => new Intl.DateTimeFormat('en-GB', { timeZone: 'Europe/Stockholm', dateStyle: 'short', timeStyle: 'short' }).format(ms);
const alerted = f => JSON.parse(f.db.prepare("SELECT value FROM ops_state WHERE key='alerts'").get()?.value ?? 'null');
// A host that gives no alert but those of its jobs.
const quietHost = (t, channel = 'linux', options = {}) => { const f = setup(t, options), a = f.agent(options.hosts?.[0] ?? 'one', channel); a.updates = ['openssl', 'zlib', 'curl', 'a', 'b', 'c', 'old', 'lost', 'first', 'second', 'third'].map(n => offer(n)); a.boot = f.now - 60 * minute; a.poll(); return [f, a]; };
test('H16 D06 a job fails and the next one succeeds before the alerts are looked at: the failure is told, by its own name and time', async t => {
  const [f, a] = quietHost(t), m = mailing(t, f); assert.deepEqual(await m.tick(), []);
  const one = work(f, a, 'openssl', { state: 'failed', message: 'broken' }); f.advance(2 * minute);
  const two = work(f, a, 'zlib', refusal('zlib')); f.advance(2 * minute); work(f, a, 'curl', DONE); rescan(f, a);
  assert.deepEqual(await m.tick(), [['a@example.org', 'one · linux · Installation failed · linux openssl · ' + at(one.finished) + '\none · linux · Installation blocked · linux zlib · ' + at(two.finished)]]);
  a.boot = f.now; rescan(f, a); m.start(); f.restart(); assert.deepEqual([await m.tick(), await m.tick()], [[], []], 'once, also after a restart');
  assert.deepEqual([alerted(f).keys, alerted(f).jobs.open], [[], {}], 'nothing is left of what everybody has got');
});
test('D06 H17 jobs of one channel that ended alike in the same millisecond are different events', async t => {
  const [f, a] = quietHost(t), m = mailing(t, f); await m.tick();
  const rows = ['a', 'b'].map(p => { const r = work(f, a, p, { state: 'failed', message: 'broken' }); f.advance(2 * minute); return r; });
  f.db.prepare('UPDATE schedule_result SET finished=?').run(f.now); // the clock of a busy server, or one that was set back
  const sent = await m.tick(); assert.equal(sent[0][1].split('\n').length, 2); assert.deepEqual(['linux a', 'linux b'].map(n => sent[0][1].includes(n)), [true, true]);
  f.db.prepare("UPDATE schedule_result SET finished=? WHERE run_id=?").run(f.now - 1, rows[0].run_id);
  work(f, a, 'c', { state: 'failed', message: 'broken' }); f.db.prepare("UPDATE schedule_result SET finished=? WHERE run_id=(SELECT id FROM schedule_run WHERE name='linux c')").run(f.now);
  assert.match((await m.tick())[0][1], /linux c/);
});
test('H16 H17 one of two recipients is refused, later jobs succeed, the server restarts: only the missing one gets the message, unchanged', async t => {
  const [f, a] = quietHost(t), m = mailing(t, f, 'a@example.org,b@example.org'); await m.tick(); m.refuse.add('b@example.org');
  const row = failedRestart(f, a), said = 'one · linux · Restart failed · reboot openssl · ' + at(row.finished); rescan(f, a);
  m.during = () => { m.during = () => {}; a.boot = f.now + 1; rescan(f, a); };
  assert.deepEqual(await m.tick(), [['a@example.org b@example.org', said]]);
  const id = JSON.stringify(['one', 'linux', 'failed-' + row.finished, row.run_id]);
  assert.deepEqual([alerted(f).keys, alerted(f).missing, alerted(f).jobs.open], [[id], { 'b@example.org': [id] }, { [id]: said }]);
  m.start(); f.restart(); f.advance(3 * 60 * minute); rescan(f, a); work(f, a, 'zlib', DONE);
  assert.deepEqual(await m.tick(), [['b@example.org', said]]);
  m.refuse.clear(); m.to = 'a@example.org,b@example.org,c@example.org'; assert.deepEqual(await m.tick(), [['b@example.org c@example.org', said]], 'who is new gets what is still open');
  assert.deepEqual([await m.tick(), alerted(f).missing, alerted(f).keys], [[], undefined, []]);
  m.to = 'd@example.org'; assert.deepEqual(await m.tick(), [], 'a new list gets no history');
});
test('D07 a job from long ago ends after newer ones; the database refuses the receipt; the clock is set back: nothing is lost', async t => {
  const [f, a] = quietHost(t), m = mailing(t, f); await m.tick();
  const old = f.order('linux', ['one'], { packages: 'old', window: 600 }); f.due(); const job = a.take();
  f.advance(200 * minute); await m.tick(); a.report(job, { state: 'failed', message: 'late' });
  const log = t.mock.method(console, 'error', () => {}); t.mock.method(console, 'warn', () => {}); f.db.exec("CREATE TRIGGER full BEFORE INSERT ON ops_state BEGIN SELECT RAISE(ABORT,'full'); END");
  assert.match((await m.tick())[0][1], /linux old/); assert.deepEqual(await m.tick(), [], 'kept in memory'); assert.ok(log.mock.calls.length);
  f.db.exec('DROP TRIGGER full'); await m.tick(); m.start(); assert.deepEqual(await m.tick(), [], 'and saved later'); assert.equal(f.row(old).state, 'failed');
  f.now -= 30 * minute; assert.deepEqual(await m.tick(), []); f.db.prepare("INSERT INTO schedule_plan(id,name,action,packages,targets,wall,repeat,window_minutes,parallel,intent) VALUES('x','x','linux','[]','[]','2026-01-01T00:00','once',60,1,'all')").run();
  f.db.prepare("INSERT INTO schedule_run(id,plan_id,due,deadline,name,action,intent) VALUES('x','x',1,1,'back','linux','all')").run();
  f.db.prepare("INSERT INTO schedule_result(run_id,host,hostname,channel,state,started,finished) VALUES('x','one','one','linux','failed',?,?)").run(f.now, f.now); // a job by the corrected clock
  assert.match((await m.tick())[0][1], /· back ·/); assert.deepEqual(await m.tick(), []);
});
test('H17 thousands of failures: bounded messages, in order, none lost and none twice; nobody is flooded after an outage of the mail server', async t => {
  const [f] = quietHost(t, 'linux', { hosts: ['one', 'two'] }), m = mailing(t, f); await m.tick();
  f.db.prepare("INSERT INTO schedule_plan(id,name,action,packages,targets,wall,repeat,window_minutes,parallel,intent) VALUES('x','x','linux','[]','[]','2026-01-01T00:00','once',60,1,'all')").run();
  const add = (from, to) => { for (let i = from; i < to; i++) { f.db.prepare("INSERT INTO schedule_run(id,plan_id,due,deadline,name,action,intent) VALUES(?,'x',?,?,?,'linux','all')").run('x' + i, i, i, 'n' + i); for (const h of ['one', 'two'])
    f.db.prepare("INSERT INTO schedule_result(run_id,host,hostname,channel,state,started,finished) VALUES(?,?,?,'linux','failed',?,?)").run('x' + i, h, h, f.now, f.now + (i < 700 ? Math.floor(i / 300) : (i - 700) * minute)); } };
  add(0, 700); m.refuse.add('a@example.org');
  for (let i = 0; i < 4; i++) assert.equal((await m.tick())[0][1].split('\n').length, 200, 'no more than that while it cannot be delivered');
  assert.ok(JSON.stringify(alerted(f)).length < 120000); m.refuse.clear(); add(700, 900); f.advance(200 * minute); // and then one a minute for hours, while the first ones wait
  const lines = []; for (let i = 0; i < 12; i++) for (const [, text] of await m.tick()) lines.push(...text.split('\n'));
  assert.equal(lines.length, 1800); assert.equal(new Set(lines).size, 1800);
});
test('D09 H17 an unknown outcome, a pending restart and a silent agent are told to everybody who is new, as long as they last', async t => {
  const [f, a] = quietHost(t), m = mailing(t, f); await m.tick();
  const row = work(f, a, 'openssl', { state: 'unknown', message: 'lost' }); const said = 'one · linux · Installation unknown · verification required · linux openssl · ' + at(row.finished) + ' · Verify the host before it is released.';
  assert.deepEqual(await m.tick(), [['a@example.org', said]]); assert.deepEqual(await m.tick(), []);
  f.advance(50 * 60 * minute); m.to = 'a@example.org,b@example.org';
  assert.deepEqual(await m.tick(), [['a@example.org', 'one · linux · Offline'], ['b@example.org', 'one · linux · Offline\n' + said]]);
  rescan(f, a); assert.deepEqual(await m.tick(), []); assert.deepEqual(alerted(f).keys.length, 1);
});
test('H18 M08 the record of 3.4.3: what was told is not told again, what somebody lacks is still told, and no history is mailed', async t => {
  const [f, a] = quietHost(t); const old = work(f, a, 'old', { state: 'failed', message: 'broken' }); f.advance(3 * 24 * 60 * minute); rescan(f, a);
  const told = failedRestart(f, a); f.advance(2 * minute); const lacking = work(f, a, 'lost', { state: 'action', message: 'x' }); f.advance(2 * minute); const last = work(f, a, 'openssl', { state: 'unknown', message: 'x' });
  const key = r => JSON.stringify(['one', 'linux', r.state + '-' + r.finished]), gone = JSON.stringify(['one', 'linux', 'failed-5']), save = value => f.db.prepare("INSERT OR REPLACE INTO ops_state VALUES('alerts',?)").run(JSON.stringify(value));
  save({ to: 'a@example.org,b@example.org', keys: [key(told), key(lacking), key(last), gone], at: 7, missing: { 'b@example.org': [key(lacking), gone] } });
  for (const [k, v] of [['report.wanted', '{}'], ['confirmed', '["confirmed",1,2]']]) f.db.prepare('INSERT OR REPLACE INTO ops_state VALUES(?,?)').run(k, v); // what a test build of 3.4.4 left behind
  const m = mailing(t, f, 'a@example.org,b@example.org'), sent = await m.tick();
  assert.deepEqual(sent.map(s => s[0]), ['b@example.org']); assert.deepEqual(sent[0][1].split('\n').sort(), ['one · linux · A job ended as failed before the upgrade. Its result has changed since.', 'one · linux · Installation action required · linux lost · ' + at(lacking.finished)].sort());
  assert.deepEqual([await m.tick(), alerted(f).keys.length], [[], 1], 'only the unknown outcome goes on'); assert.equal(f.db.prepare('SELECT state FROM schedule_result WHERE run_id=?').get(old.run_id).state, 'failed');
  f.db.exec("DELETE FROM ops_state WHERE key='alerts'"); f.advance(60 * minute); const fresh = mailing(t, f); assert.deepEqual((await fresh.tick()).map(s => s[1].split('\n').length), [1], 'without a record: what lasts, and no history');
});
test('D09 the alerts are switched off for weeks and on again: no history, and what somebody still lacked is not forgotten', async t => {
  const [f, a] = quietHost(t), m = mailing(t, f); await m.tick(); m.refuse.add('a@example.org'); work(f, a, 'first', { state: 'failed', message: 'x' }); assert.equal((await m.tick()).length, 1);
  m.to = ''; await m.tick(); f.advance(60 * minute); work(f, a, 'second', { state: 'failed', message: 'x' }); await m.tick(); f.advance(14 * 24 * 60 * minute); rescan(f, a);
  m.to = 'a@example.org'; m.refuse.clear(); const sent = await m.tick(); assert.match(sent[0][1], /linux first/); assert.doesNotMatch(sent[0][1], /second/);
  work(f, a, 'third', { state: 'failed', message: 'x' }); assert.match((await m.tick())[0][1], /^one · linux · Installation failed · linux third/);
});
test('H23 D07 the history cannot be read for a while: earlier messages wait, and what happened meanwhile is told afterwards', async t => {
  const [f, a] = quietHost(t), m = mailing(t, f); await m.tick(); t.mock.method(console, 'error', () => {});
  const since = f.schedule.ops.events.since; f.schedule.ops.events.since = () => { throw Error('locked'); };
  work(f, a, 'openssl', { state: 'failed', message: 'x' }); for (let i = 0; i < 90; i++) { f.advance(minute); assert.deepEqual(await m.tick(), []); } assert.equal(m.service.status().mailError, true);
  f.schedule.ops.events.since = since; assert.match((await m.tick())[0][1], /linux openssl/); assert.equal(m.service.status().mailError, undefined);
});
