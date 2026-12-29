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
import { restore } from '../backup.mjs';
import { jobAttempts, jobWait, waitReasons } from '../public/model.js';

const sec = 1000, minute = 60 * sec;
const SAFE = { state: 'action', code: 'PACKAGE_MANAGER_BUSY', message: 'busy', installed: '', packageOutput: '', reboot: false,
  retryDisposition: 'SAFE_PRE_MUTATION_BUSY', mutationStarted: false };
const DONE = { state: 'installed', message: 'Package versions changed after the update.', installed: 'openssl 1 → 2' };
const EXHAUSTED = 'PACKAGE_MANAGER_BUSY_TIMEOUT';
// Windows Update names no version. The number then is the revision of an update of its own.
const guid = id => '00000000-0000-4000-8000-' + (id.match(/\d+/)?.[0] ?? '0').padStart(12, '0');
const offer = (id, candidate = '2', current = '1') => /^KB/.test(id) ? { id, name: 'Update ' + id, current: '', candidate: '', identity: guid(id) + '.' + candidate }
  : { id, name: id, current, candidate, source: 'winget' };
const scan = (updates = [offer('openssl')], installed = []) => ({ system: {}, updateState: 'ok', repoState: 'ok', repos: [], updates, total: updates.length,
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
      ...(a.capable ? { jobAttemptsV1: !a.restricted, jobVersionsV1: !a.testBuild } : {}), localHold: a.hold ?? null, ...(a.permissions ? { permissions: a.permissions } : {}) });
    a.raw = extra => f.call('poll', { ...base(), ...extra }, a.token);
    // The cycle of a real agent: contact, inventory if it is due, then perhaps a job in the same cycle.
    a.poll = () => {
      let reply = a.raw();
      if (reply.inventoryDue && !reply.job) {
        assert.equal(f.call('poll', { inventoryStart: reply.inventoryAttempt }, a.token).inventoryStartAccepted, true);
        reply = a.raw({ inventoryAttempt: reply.inventoryAttempt, ...(a.failScan ? { inventoryFailure: 'locked' } : { inventory: { ...scan(a.updates, a.installed), ...(channel === 'windows-update' && a.capable ? { updateIdentities: true } : {}) } }) });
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
  g.advance(sec); pilot.updates = []; pilot.poll();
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
  assert.deepEqual([second_.action, second_.packages, second_.deadline], [first.action, first.packages, deadline]);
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
  assert.deepEqual([g.row(long).state, JSON.parse(g.row(long).report).limit], ['action', 'time']);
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
  assert.equal(done.summary, 'Attempt 2/6'); assert.deepEqual(done.lines.map(l => l.split(' · ').slice(2).join(' · ')), ['Package manager busy · nothing was started', 'Installed']);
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
    assert.match(f.events('job ended')[0].message, /no longer offered: openssl 2\./);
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
    else { assert.equal(next, null, 'the run was bound when it was offered'); assert.equal(ended(f, plan)[1], 'CANDIDATE_CHANGED'); assert.match(f.events('job ended')[0].message, /openssl 2\./); }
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
  assert.deepEqual([f.schedule.ops.expected('one', f.run(first)), f.schedule.ops.expected('one', f.run(second_))], [{ openssl: '2' }, { curl: '7' }]);
  f.toNext(first); const again = a.take(); assert.deepEqual(again.versions, { openssl: '2' }); a.report(again, DONE); f.advance(66 * sec);
  const other = a.take(); assert.deepEqual(other.versions, { curl: '7' }); a.report(other, DONE);
  f.advance(66 * sec); f.api('/inventory/rescan', { host: 'one', channel: 'linux' }); a.poll();
  const plan = choose(f, 'openssl', '2', { when: 'scheduled', wall: wallTime(f.now + 60 * minute) });
  const edit = change => { const p = f.get('/plan', { id: plan }); f.api('/edit', { id: plan, revision: p.revision, name: p.name, action: 'linux', packages: 'openssl', scope: 'selected', targets: ['one'],
    wall: wallTime(f.now + 90 * minute), repeat: 'once', window: 60, parallel: 1, all: true, ...change }); return f.get('/plan', { id: plan }).targets; };
  assert.equal(edit({})[0].version, '2');
  assert.deepEqual(edit({ targets: ['one', 'two'] }).map(x => x.version), ['2', undefined], 'a new host has no approved version');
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
    assert.deepEqual(f.schedule.ops.expected('one', f.run(plan)), { openssl: '2' });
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
  assert.deepEqual(rows, [['four', true, false, ''], ['one', true, true, ''], ['three', false, true, 'Alpine Linux cannot install one chosen version. Schedule all updates for this host.'], ['two', true, false, '']]);
  assert.equal(refused(() => choose(f, 'openssl', '2', { host: 'three' })), 409);
  const text = readFileSync(new URL('../public/patchhantering.js', import.meta.url), 'utf8') + readFileSync(new URL('../public/scheman.js', import.meta.url), 'utf8');
  assert.doesNotMatch(text, /install the version offered when the job runs/); assert.match(text, /orders exactly the offers shown here/); assert.match(text, /candidate:host\.candidateId/);
  assert.match(text, /An older agent cannot check this itself/); assert.match(text, /They do not change during the run/); assert.match(text, /All updates: whatever the host offers when it starts/);
});
