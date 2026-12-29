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
import { jobAttempts, jobWait, noOutput, waitReasons } from '../public/model.js';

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

// --- K04–K10: rollouts, limits and what the history says ----------------------------------------------------
const gate = (f, plan) => f.db.prepare('SELECT state FROM pilot_gate WHERE run_id=?').get(f.run(plan))?.state;
// The next complete contact of an agent, with a new inventory.
const scanned = (f, a, updates, installed, more = {}) => { a.updates = updates; a.installed = installed; Object.assign(a, more); f.advance(sec); f.api('/inventory/rescan', { host: a.host, channel: a.channel }); a.poll(); };
const rollout = (t, { channel = 'linux', updates = [offer('openssl')], packages = 'openssl', result = DONE, pilots = ['one'], hosts = ['one', 'two'], ...more } = {}) => {
  const f = setup(t, { hosts, os: channel === 'linux' ? 'Linux' : 'Windows' }), all = hosts.map(h => f.agent(h, channel));
  for (const a of all) { a.updates = updates; a.poll(); } more.before?.(f, all);
  const plan = f.order(channel, hosts, { packages, pilots }); f.due();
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
    r.f.db.prepare("UPDATE runner_inventory SET payload=json_set(payload,'$.system.boot',?) WHERE host='one'").run(r.f.row(r.plan).finished - 1); r.f.get(''); held(r);
    r.f.db.prepare("UPDATE runner_inventory SET payload=json_set(payload,'$.system.boot',?) WHERE host='one'").run(r.f.row(r.plan).finished + 1); r.f.get(''); freed(r); }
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
  assert.deepEqual(kept(), { openssl: '2' }); r.f.advance(sec); r.one.report(job, DONE); held(r, /no complete inventory/);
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
  const bulk = (more = {}) => rollout(t, { packages: '', updates: [offer('openssl'), offer('curl')], before: f => except(f, 'openssl'), ...more });
  const curl = listed('curl', '2');
  { const r = bulk(); assert.deepEqual(r.jobs[0].excluded, ['openssl']); assert.deepEqual(r.f.schedule.ops.expected('one', r.f.run(r.plan)), [['curl', '2']]);
    r.f.advance(6 * minute); scanned(r.f, r.one, [offer('openssl')], curl); freed(r); } // the exception has ended since; it was in force for this job
  { const r = bulk(); scanned(r.f, r.one, [offer('openssl'), offer('curl')], curl); held(r, /still offers curl/); } // held by the package manager, or not installed
  { const r = bulk(); scanned(r.f, r.one, [offer('openssl'), offer('new')], curl); held(r, /still offers new/); }
  { const r = bulk(); except(r.f, 'new'); scanned(r.f, r.one, [offer('openssl'), offer('new')], curl); held(r, /still offers new/); } // a later exception widens nothing
  { const r = bulk(); scanned(r.f, r.one, [offer('openssl')], listed('curl', '1')); held(r, /does not show curl 2/); closed(r); } // withdrawn, or only in part
  { const r = bulk({ result: { state: 'noop', message: 'x' } }); scanned(r.f, r.one, [offer('openssl')], []); held(r); scanned(r.f, r.one, [offer('openssl')], curl); freed(r); }
  // The job met a later version than the inventory before it: the agent and the inventory have to say the same.
  for (const [said, ok] of [['curl 1 → 3', true], ['curl 1 → 4', false], ['', false]]) { const r = bulk({ result: { ...DONE, installed: said } }); scanned(r.f, r.one, [offer('openssl')], listed('curl', '3')); if (ok) freed(r); else held(r); }
  // Nothing was due, and offers that nobody can identify.
  { const r = rollout(t, { packages: '', updates: [], result: { state: 'noop', message: 'x' } }); scanned(r.f, r.one, [], []); freed(r); }
  { const r = rollout(t, { packages: '', updates: [offer('curl', '')] }); scanned(r.f, r.one, [], curl); held(r, /not known exactly/); }
  // Windows: one excepted KB of an update keeps the whole update out, as on the host. An agent without attempts too.
  const multi = { ...offer('KB5000001', '5'), id: 'KB5000001, KB5000002' }, other = offer('KB5000003', '1'), row = u => ({ id: u.id, name: u.id, installed: u.id, identity: u.identity });
  for (const restricted of [false, true]) { const r = rollout(t, { channel: 'windows-update', packages: '', updates: [multi, other], before: (f, all) => { except(f, 'KB5000002', 'windows-update'); all[0].restricted = restricted; } });
    scanned(r.f, r.one, [multi], [row(other)]); freed(r); }
  // Each attempt of a pilot takes what is offered then, but nothing that was excepted before.
  { const f = setup(t, { hosts: ['one', 'two'] }), a = f.agent('one'), b = f.agent('two'); a.updates = [offer('openssl'), offer('curl')]; a.poll(); b.poll(); except(f, 'openssl', 'linux', f.now + 100 * sec);
    const plan = f.order('linux', ['one', 'two'], { packages: '', pilots: ['one'] }); f.due(); a.busy(); f.toNext(plan); f.advance(2 * minute); a.updates = [offer('openssl'), offer('curl', '3')];
    const job = a.take(); assert.deepEqual(job.excluded, ['openssl']); assert.deepEqual(f.schedule.ops.expected('one', f.run(plan)), [['curl', '3']]); f.advance(sec); a.report(job, DONE); scanned(f, a, [offer('openssl')], listed('curl', '3')); assert.ok(b.take()); }
});

test('K05: a host never has more than a hundred waiting jobs, whatever makes them (S01)', t => {
  const waiting = (f, host = 'one') => f.db.prepare("SELECT count(*) AS n FROM schedule_result WHERE state='waiting' AND host=?").get(host).n;
  for (const [n, extra] of [[99, 0], [100, 0], [101, 1], [103, 3]]) {
    const f = setup(t, { hosts: ['one', 'two'] }), a = f.agent('one'), b = f.agent('two'); a.poll(); b.poll();
    const plans = Array.from({ length: n }, (_, i) => f.order('linux', i === n - 1 ? ['one', 'two'] : ['one'], { packages: 'p' + i })); f.due();
    assert.equal(waiting(f), Math.min(n, 100)); assert.equal(waiting(f, 'two'), 1, 'another host goes on');
    assert.deepEqual(plans.map(p => f.row(p).state), [...Array(n - extra).fill('waiting'), ...Array(extra).fill('action')], 'the oldest stay');
    if (extra) { const row = f.row(plans.at(-1)); assert.equal(JSON.parse(row.report).code, 'QUEUE_LIMIT'); assert.equal(row.attempt_count, 0); assert.equal(f.events('queue full').length, extra); assert.match(f.view(plans.at(-1)).report.message, /already had 100 waiting jobs/); }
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
  // Room is made by an end, not by a reservation.
  const g = setup(t), a = g.agent('one'); a.updates = Array.from({ length: 100 }, (_, i) => offer('p' + i)); a.poll();
  for (let i = 0; i < 100; i++) g.order('linux', ['one'], { packages: 'p' + i, window: 720 }); g.due(); const job = a.poll(); assert.ok(job);
  assert.equal(refused(() => g.order('linux', ['one'])), 409); assert.equal(a.claim(job), true); g.order('linux', ['one']); assert.equal(refused(() => g.order('linux', ['one'])), 200);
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
  const text = readFileSync(new URL('../public/scheman.js', import.meta.url), 'utf8'); assert.match(text, /r\.total===0\?'skipped'/); assert.match(text, /Skipped · no eligible hosts/);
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

// --- Every kind of order, host, answer and interruption together, against a model of the hosts ---------------
// The model knows what is really installed. After every step the rules hold that the matrix of the review names.
test('model: orders, hosts, answers, pilots, exceptions, holds and restarts in random order keep every rule', t => {
  const pick = (random, list) => list[Math.floor(random() * list.length)], seen = new Set(), kinds = new Set(), codes = new Set();
  // MODEL_SEEDS=1,2,3 repeats a failure or searches further.
  for (const seed of (process.env.MODEL_SEEDS ?? '1,42,341,2026').split(',').map(Number)) {
    let state = seed; const random = () => (state = (state * 48271) % 2147483647) / 2147483647, chance = p => random() < p, log = [];
    const hosts = ['l1', 'l2', 'l3', 'w1', 'w2'], managed = { w1: 'Windows', w2: 'Windows' }, f = setup(t, { hosts, managed, jitter: random }), all = [];
    const ids = { linux: ['pkg-a', 'pkg-b', 'pkg-c'], 'windows-update': ['KB5000001', 'KB5000002', 'KB5000003'], winget: ['App.A', 'App.B', 'App.C'] };
    for (const h of hosts) for (const channel of managed[h] ? ['windows-update', 'winget'] : ['linux']) {
      const a = f.agent(h, channel, { capable: !chance(0.15) }); if (chance(0.15)) a.restricted = true;
      a.has = Object.fromEntries(ids[channel].map(id => [id, 1])); a.offers = Object.fromEntries(ids[channel].map(id => [id, 2])); all.push(a); }
    // What the scan of an agent shows: the truth, or a report that is cut off, incomplete or missing.
    const look = a => { const due = Object.keys(a.offers).filter(id => a.offers[id] > a.has[id]);
      a.updates = due.map(id => offer(id, String(a.offers[id]), String(a.has[id])));
      a.installed = Object.entries(a.has).flatMap(([id, v]) => a.channel === 'windows-update' ? (v > 1 ? [{ id, name: id, installed: id, identity: guid(id) + '.' + v }] : []) : listed(id, String(v)));
      a.failScan = chance(0.05); };
    const cut = a => { if (!chance(0.06)) return; f.db.prepare("UPDATE runner_inventory SET payload=json_set(payload,'$.truncated',json('true')) WHERE host=? AND channel=?").run(a.host, a.channel); };
    const working = new Map(), firstVersions = new Map(), firstExcluded = new Map(), guard = new Set(), ends = new Map(), group = { scope: 'group', dynamic: true, group: 'QA', site: '', env: '' };
    const rows = () => f.db.prepare('SELECT q.*,r.packages,r.action,r.deadline FROM schedule_result q JOIN schedule_run r ON r.id=q.run_id').all();
    const rule = (ok, what) => assert.ok(ok, 'seed ' + seed + ': ' + what + '\n' + log.slice(-12).join('\n'));
    const check = () => {
      for (const r of active(f)) rule(r.n === 1, 'one change at a time on ' + r.host);
      for (const r of f.db.prepare("SELECT host,count(*) AS n FROM schedule_result WHERE state='waiting' GROUP BY host").all()) rule(r.n <= 100, 'queue of ' + r.host);
      for (const r of rows()) { const key = r.run_id + r.host; rule(r.attempt_count <= 6, 'six attempts');
        if (ends.has(key)) rule(ends.get(key) === r.state, 'an end stays: ' + ends.get(key) + ' became ' + r.state); else if (!['waiting', 'running', 'unknown'].includes(r.state)) ends.set(key, r.state); }
      // A released gate: every pilot really has what its job was for.
      for (const g of f.db.prepare("SELECT p.*,r.packages FROM pilot_gate g JOIN schedule_pilot p ON p.run_id=g.run_id JOIN schedule_run r ON r.id=g.run_id WHERE g.state='released'").all()) if (!seen.has(seed + g.run_id + g.host)) {
        seen.add(seed + g.run_id + g.host); const row = f.db.prepare('SELECT * FROM schedule_result WHERE run_id=? AND host=?').get(g.run_id, g.host), a = all.find(x => x.host === g.host && x.channel === row.channel), truth = a.intent?.[g.run_id];
        rule(['installed', 'noop'].includes(row.state), 'a pilot with a good end'); for (const [id, v] of Object.entries(truth ?? {})) rule(a.has[id] === v, `pilot ${g.host} has ${id} ${a.has[id]}, not ${v}`); }
    };
    for (let step = 0; step < 600; step++) {
      f.advance(pick(random, [5, 20, 60, 90]) * sec);
      if (step < 480 && chance(0.12)) { const channel = pick(random, Object.keys(ids)), mine = all.filter(a => a.channel === channel).map(a => a.host), named = chance(0.65);
        const packages = named ? ids[channel].filter(() => chance(0.5)).join('\n') || ids[channel][0] : '', many = mine.filter(() => chance(0.8)), targets = many.length ? many : mine;
        const more = { packages, window: pick(random, [5, 30, 120]), parallel: pick(random, [1, 2, 100]), hostDelay: pick(random, [0, 0, 3]), repeat: pick(random, ['once', 'once', 'daily']) };
        if (chance(0.3) && targets.length > 1) more.pilots = [targets[0]]; else if (chance(0.2)) Object.assign(more, group, { repeat: 'daily' });
        try { f.order(channel, targets, more); log.push('order ' + channel + ' ' + JSON.stringify([targets, more])); } catch (e) { rule(e.status === 409, e.message); } }
      if (chance(0.06)) { const a = pick(random, all), id = pick(random, ids[a.channel]); a.offers[id]++; } // published
      if (chance(0.01)) { const a = pick(random, all), id = pick(random, ids[a.channel]); if (a.offers[id] > a.has[id]) a.offers[id] = a.has[id]; } // withdrawn
      if (chance(0.01)) try { const channel = pick(random, Object.keys(ids)); f.api('/exceptions', { channel, package: pick(random, ids[channel]), group: 'QA', reason: 'x', expires: f.now + 20 * minute }); } catch (e) { rule(e.status === 400 || e.status === 409, e.message); }
      if (chance(0.01)) { const plan = pick(random, f.get('').plans); if (plan && !plan.cancelled) { f.api('/cancel', { id: plan.id }); log.push('cancel'); } }
      if (chance(0.01)) f.restart();
      if (chance(0.02)) { const a = pick(random, all); a.hold = a.hold ? null : { code: 'OUTCOME_UNKNOWN', since: 1 }; }
      if (chance(0.02)) pick(random, all).occupied = f.now + pick(random, [10, 60]) * minute; // another program uses the package manager
      if (chance(0.004)) f.advance(3 * 60 * minute);
      for (const a of all) {
        if (chance(0.3)) continue; const busy = working.get(a);
        if (busy) { if (busy.until > f.now) continue; a.report(busy.job, busy.result); if (chance(0.3)) a.report(busy.job, busy.result); if (chance(0.9)) working.delete(a); continue; }
        if (chance(0.1)) f.api('/inventory/rescan', { host: a.host, channel: a.channel });
        look(a); const job = a.poll(); cut(a); if (!job) continue;
        const run = f.db.prepare("SELECT q.run_id,q.attempt_count,q.first_busy_at,r.deadline FROM schedule_result q JOIN schedule_run r ON r.id=q.run_id WHERE q.host=? AND q.channel=? AND q.state IN ('waiting','running') AND (q.active_attempt_id=? OR q.run_id=?)").get(a.host, a.channel, job.id, job.id), key = run.run_id + a.host;
        const pilots = f.db.prepare('SELECT host FROM schedule_pilot WHERE run_id=?').all(run.run_id).map(p => p.host);
        if (pilots.length && !pilots.includes(a.host)) rule(f.db.prepare('SELECT state FROM pilot_gate WHERE run_id=?').get(run.run_id).state === 'released', 'nobody passes the gate');
        rule(!f.db.prepare('SELECT 1 FROM schedule_runner WHERE host=? AND local_hold IS NOT NULL').get(a.host), 'no offer beside a local hold');
        rule(job.deadline <= run.deadline && (run.first_busy_at === null || job.deadline <= run.first_busy_at + 30 * minute), 'both limits of the start');
        if (job.packages.length && a.capable) { rule(job.packages.every(id => job.versions[id]) && Object.keys(job.versions).length === job.packages.length, 'every version'); const v = JSON.stringify(job.versions);
          rule((firstVersions.get(key) ?? v) === v, 'the versions never change'); firstVersions.set(key, v); } else rule(job.versions === undefined, 'no versions');
        rule((firstExcluded.get(key) ?? []).every(id => job.excluded?.includes(id)), 'an exception never ends within a run');
        if (chance(0.1)) continue; // lost
        if (chance(0.05)) f.advance(pick(random, [30, 125]) * sec);
        const count = () => f.db.prepare('SELECT attempt_count FROM schedule_result WHERE run_id=? AND host=?').get(run.run_id, a.host).attempt_count, before = count(), ok = a.claim(job);
        if (job.attempt) rule(count() === before + Number(ok), 'only a claim is an attempt'); if (!ok) continue; if (chance(0.1)) rule(a.claim(job), 'the lost answer to a claim again');
        rule(!guard.has(a.host + job.id), 'no ID twice'); guard.add(a.host + job.id); firstExcluded.set(key, job.excluded ?? []); log.push(`${a.host} ${a.channel} claims ${job.packages} ${JSON.stringify(job.versions)}`);
        // What the host does with it: the agent of 3.4.1 installs exactly the versions of the job or nothing.
        const wanted = (job.packages.length ? job.packages : Object.keys(a.offers)).filter(id => a.offers[id] > a.has[id] && !job.excluded?.includes(id)), answer = a.occupied > f.now ? 0 : random(), until = f.now + random() * 4 * minute;
        const version = id => a.capable && job.versions ? Number(job.versions[id].split('\n')[0].split('.').at(-1)) : a.offers[id];
        const install = list => { const lines = []; for (const id of list) { lines.push(`${id} ${a.has[id]} ${a.channel === 'linux' ? '→' : '->'} ${version(id)}`); a.has[id] = version(id); } return lines.join('\n'); };
        const intent = job.packages.length ? f.schedule.ops.expected(a.host, run.run_id) : Object.fromEntries(wanted.map(id => [id, a.offers[id]]));
        (a.intent ??= {})[run.run_id] = intent && Object.fromEntries(Object.entries(intent).map(([id, v]) => [id, typeof v === 'number' ? v : Number(v.split('\n')[0].split('.').at(-1))]));
        if (job.versions && job.packages.some(id => a.offers[id] <= a.has[id] || version(id) !== a.offers[id])) working.set(a, { job, until: f.now, result: { state: 'action', code: 'CANDIDATE_CHANGED', message: 'x' } });
        else if (answer < 0.2) working.set(a, { job, until: f.now, result: SAFE });
        else if (answer < 0.4) { install(wanted.slice(0, 1)); working.set(a, { job, until, result: { state: 'failed', code: 'PACKAGE_MANAGER_FAILED', message: 'x', packageOutput: 'E: ' + answer } }); }
        else if (answer < 0.45) working.set(a, { job, until, result: { ...DONE, installed: '' } }); // says so, but nothing happened
        else if (!wanted.length) working.set(a, { job, until, result: { state: 'noop', message: 'No package versions changed.' } });
        else working.set(a, { job, until, result: { ...DONE, installed: install(wanted) } });
      }
      if (step % 4 === 0) check();
    }
    for (const a of all) a.hold = null;
    for (const p of f.get('').plans) if (!p.cancelled) f.api('/cancel', { id: p.id });
    for (let i = 0; i < 200; i++) { f.advance(minute); for (const a of all) { const w = working.get(a); if (w && w.until <= f.now) { a.report(w.job, w.result); working.delete(a); } else a.raw(); } } check();
    rule(!rows().some(r => ['waiting', 'running'].includes(r.state)), 'every job has an end'); rule(rows().filter(r => r.state === 'action').every(r => JSON.parse(r.report).message), 'and a reason');
    for (const r of rows()) { kinds.add(r.state); if (r.attempt_count > 1 && r.state === 'installed') codes.add('installed after a retry'); codes.add(JSON.parse(r.report ?? '{}').code); }
  }
  if (process.env.MODEL_SEEDS) console.log('verified pilots', seen.size, [...kinds], [...codes]);
  if (process.env.MODEL_SEEDS) return;
  for (const kind of ['installed', 'noop', 'failed', 'action', 'missed', 'cancelled']) assert.ok(kinds.has(kind), 'reached: ' + kind);
  for (const code of ['CANDIDATE_CHANGED', 'PACKAGE_MANAGER_FAILED', 'RETRY_NOT_POSSIBLE', 'installed after a retry']) assert.ok(codes.has(code), 'reached: ' + code);
  assert.ok(seen.size >= 3, 'pilots were verified: ' + seen.size);
}, { timeout: 240000 });
