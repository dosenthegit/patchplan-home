// "Mark as reviewed" in Operations, To verify (3.5.0): an administrator states that one verification deviation has been
// checked on the host. The statement takes that one result off the list and changes nothing else. The IDs in the names
// are those of the acceptance matrix of this assignment. The requests over HTTPS are in scripts/browser-check.mjs.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync, backup } from 'node:sqlite';
import { test } from 'node:test';
import { Worker } from 'node:worker_threads';
import { inflateSync } from 'node:zlib';
import { restore } from '../backup.mjs';
import { openDatabase } from '../database.mjs';
import { bridge, project } from '../integration-export.mjs';
import { deviationCodes, healthRows, hostCount, matterNote, reviewableCodes } from '../public/model.js';
import { reports } from '../reports.mjs';
import { scheduler } from '../schedule.mjs';
import { DONE, mailing, minute, offer, setup } from './simulated-hosts.mjs';

const ADMIN = { id: 'admin', role: 'admin' }, [POLICY, SOURCE] = ['LOCAL_POLICY_CHANGED', 'SOURCE_NOT_CONFIRMED'], day = 1440 * minute;
const text = { [POLICY]: 'The package manager has run, and a package with an exception has changed.', [SOURCE]: 'The ordered version is installed, but not confirmed from the approved repository.' };
const deviation = (f, code = SOURCE, more = {}) => f.past({ report: { message: text[code], code, packageOutput: 'raw output', installed: 'openssl 1 → 2', outcomes: [{ id: 'openssl', state: 'updated' }] }, ...more });
const send = (f, body, principal = ADMIN, method = 'POST') => f.schedule.api('/api/schedule/review-deviation', method, body, undefined, new URLSearchParams(), '', true, principal);
const review = (f, item, more = {}, principal) => send(f, { ...item, confirmed: true, ...more }, principal);
const status = fn => { try { fn(); return 200; } catch (e) { return e.status ?? e; } };
const open = f => [...f.schedule.ops.matters()].flatMap(([host, list]) => list.map(m => [host, m.channel, m.kind, m.run].join(' '))).sort();
const saved = f => f.db.prepare("SELECT key,value FROM ops_state WHERE key LIKE 'review:%' ORDER BY key").all().map(r => ({ ...r }));
const audited = f => f.db.prepare("SELECT at,actor,role,method,path,status,subject FROM security_audit WHERE method='REVIEW' ORDER BY id").all().map(r => ({ ...r }));
// Every table as it is, but for what a review may write.
const world = f => JSON.stringify(f.db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all().map(({ name }) =>
  [name, f.db.prepare('SELECT * FROM "' + name + '"' + (name === 'ops_state' ? " WHERE key NOT LIKE 'review:%'" : name === 'security_audit' ? " WHERE method<>'REVIEW'" : '')).all()]), (k, v) => v instanceof Uint8Array ? Buffer.from(v).toString('hex') : v);
// A healthy host with an agent: nothing is offered and the inventory is new.
const quiet = (t, options) => { const f = setup(t, options); f.agents = f.hosts.map(h => { const a = f.agent(h.id, h.os === 'Linux' ? 'linux' : 'windows-update'); a.updates = []; a.boot = f.now - day; a.poll(); return a; }); return f; };
const healthy = f => hostCount(healthRows({ health: f.schedule.ops.health(), restart: f.schedule.rebootRequiredHosts() }, { scope: 'Healthy' }));

for (const [id, code] of [['VA01', POLICY], ['VA02', SOURCE]])
  test(id + ' VC08 VC10 ' + code + ': one review takes one result off the list; the result itself and everything else stay as they are', t => {
    const f = quiet(t), item = deviation(f, code), other = deviation(f, code), before = world(f);
    assert.equal(healthy(f), 0);
    const listed = f.schedule.ops.matters().get('one'); assert.deepEqual(listed.map(m => m.reviewable), [true, true]);
    f.advance(minute); const answer = review(f, item);
    assert.deepEqual(answer, { status: 'reviewed', reviewedAt: f.now, reviewedBy: 'admin' });
    assert.deepEqual(open(f), ['one linux deviation ' + other.run]); assert.equal(world(f), before);
    assert.equal(healthy(f), 0, 'the other one is still open');
    review(f, other); assert.deepEqual(open(f), []); assert.equal(healthy(f), 1); assert.equal(world(f), before);
    // The history tells the result and the review apart.
    const row = f.get('/jobs', { state: 'deviations' }).rows.find(r => r.run === item.run);
    assert.deepEqual([row.state, row.code, row.finished, row.message, row.review], ['action', code, item.finished, text[code], { at: answer.reviewedAt, by: 'admin' }]);
    const detail = f.get('/result', { id: item.run, host: 'one' }).rows[0]; assert.equal(detail.report.code, code); assert.equal(detail.report.packageOutput, 'raw output'); assert.equal(detail.review.by, 'admin');
    assert.equal(f.get('/jobs', {}).rows.length, 2);
  });

test('VA03 VD01 a database of 3.4.3 opens with its deviations open; nothing is written for them, and each can be reviewed', t => {
  const f = setup(t); const item = deviation(f, POLICY, { finished: f.now - 90 * day }); assert.deepEqual(saved(f), []); f.restart(); f.restart();
  assert.deepEqual(saved(f), []); assert.equal(f.db.prepare('PRAGMA user_version').get().user_version, 3); assert.deepEqual(open(f), ['one linux deviation ' + item.run]);
  assert.equal(review(f, item).status, 'reviewed'); assert.deepEqual(open(f), []);
});

test('VA04 a deviation without the time of its end stays on the list and cannot be reviewed', t => {
  const f = quiet(t), item = deviation(f, SOURCE, { finished: null }), [m] = f.schedule.ops.matters().get('one');
  assert.equal(m.reviewable, false); assert.match(matterNote(m), /cannot be marked as reviewed/); assert.equal(healthy(f), 0);
  for (const finished of [null, undefined, 0, '', f.now]) assert.ok([400, 409].includes(status(() => review(f, item, { finished }))));
  assert.deepEqual([open(f).length, saved(f), audited(f)], [1, [], []]);
});

test('VA05 only the two named codes: none of the others, and no future one either', t => {
  const f = setup(t); assert.deepEqual(reviewableCodes, [POLICY, SOURCE]); assert.ok(Object.isFrozen(reviewableCodes)); assert.notEqual(reviewableCodes, deviationCodes, 'a list of its own');
  for (const code of ['PARTIAL_RESULT', 'VERSION_NOT_CONFIRMED', 'PACKAGE_MANAGER_BUSY', 'PLAN_NOT_ALLOWED', 'OUTCOME_UNKNOWN', 'POLICY_DRIFT_2030', '', 'source_not_confirmed', SOURCE + ' ']) {
    const item = f.past({ report: { message: 'm', code } }); assert.ok([400, 409].includes(status(() => review(f, item))), code);
    for (const claimed of reviewableCodes) assert.equal(status(() => review(f, item, { code: claimed })), 409, code + ' as ' + claimed);
  }
  assert.deepEqual([saved(f), audited(f)], [[], []]);
});

test('VA06 VA14 VA18 an unknown outcome has its own release, with the same demands as before; a review of the deviation beside it frees nothing', t => {
  const f = setup(t), a = f.agent('one'), item = deviation(f); a.poll();
  const unknown = [undefined, SOURCE, POLICY].map(code => f.past({ state: 'unknown', report: { message: 'm', code } }));
  for (const u of unknown) for (const code of reviewableCodes) assert.equal(status(() => review(f, u, { code })), 409);
  assert.ok(f.schedule.ops.matters().get('one').filter(m => m.kind === 'unknown').every(m => m.reviewable !== true));
  assert.equal(review(f, item).status, 'reviewed'); assert.equal(open(f).filter(x => x.includes('unknown')).length, 3);
  f.order('linux', ['one']); f.due(); assert.ok(!a.poll(), 'no job for a host with an unknown outcome');
  const release = (u, attestation) => status(() => f.api('/release', { id: u.run, host: 'one', state: 'unknown', confirmed: true, attestation })), full = { noActiveMutation: true, packageStateChecked: true, note: 'Checked on the host itself' };
  assert.equal(release(unknown[0]), 400); assert.equal(release(unknown[0], { ...full, note: 'short' }), 400); assert.equal(release(unknown[0], { ...full, noActiveMutation: false }), 400);
  f.db.prepare("UPDATE runner_inventory SET received=1 WHERE host='one'").run(); assert.equal(release(unknown[0], full), 400, 'not without a new inventory');
  f.db.prepare("UPDATE runner_inventory SET received=? WHERE host='one'").run(f.now); assert.equal(release(unknown[0], full), 200);
  assert.equal(saved(f).length, 1, 'a release is no review'); assert.equal(audited(f).length, 1);
});

test('VA07 VA08 no other state, and no code that has to be guessed', t => {
  const f = setup(t); const before = () => [saved(f), audited(f)];
  for (const state of ['running', 'waiting', 'cancelled', 'failed', 'installed', 'missed', 'noop', 'verified']) { const item = f.past({ state, report: { code: SOURCE } }); assert.equal(status(() => review(f, item)), 409, state); f.db.prepare('DELETE FROM schedule_result WHERE run_id=?').run(item.run); }
  for (const report of ['{"code":"SOURCE_NOT_CONFIRMED"', 'null', '[]', '{}', '"SOURCE_NOT_CONFIRMED"', '{"message":"SOURCE_NOT_CONFIRMED"}', '{"code":["SOURCE_NOT_CONFIRMED"]}', '{"code":{"a":1}}', '{"code":7}', '{"code":null}']) {
    const item = f.past({ report }); assert.equal(status(() => review(f, { ...item, code: SOURCE })), 409, report); }
  assert.deepEqual(before(), [[], []]); assert.deepEqual(open(f), []);
});

test('VA09 VD02 nothing but a review takes a deviation off the list: no inventory, job, restart, time, server start or receipt; and nothing takes a review away', async t => {
  const f = quiet(t), [a] = f.agents, item = deviation(f, POLICY), m = mailing(t, f), still = what => assert.deepEqual(open(f), ['one linux deviation ' + item.run], what);
  await m.tick(); still('an alert was received'); f.advance(7 * 60 * minute); a.poll(); still('a clean inventory');
  a.updates = [offer('openssl')]; f.advance(7 * 60 * minute); a.poll(); f.order('linux', ['one']); f.due(); a.report(a.take(), DONE); a.updates = []; a.poll(); still('a job that succeeded');
  a.boot = f.now; f.advance(7 * 60 * minute); a.poll(); still('a boot'); f.advance(400 * day); f.restart(); still('a year'); a.token = f.agent('one').token; still('another credential');
  assert.equal(review(f, item).status, 'reviewed'); const kept = [saved(f), audited(f)], state = f.db.prepare("SELECT * FROM ops_state WHERE key NOT LIKE 'review:%' ORDER BY key").all();
  f.restart(); f.restart(); a.token = f.agent('one').token; assert.deepEqual([saved(f), audited(f)], kept); assert.deepEqual(f.db.prepare("SELECT * FROM ops_state WHERE key NOT LIKE 'review:%' ORDER BY key").all(), state); assert.deepEqual(open(f), []);
});

test('VA10 VA11 VA12 VA13 a review is for one result of one host: not for its twin, a later one, another host of the same run or the other channel', t => {
  const f = setup(t, { hosts: ['one', 'two', 'pc'], managed: { pc: 'Windows' } }), finished = f.now - minute, twin = { finished };
  const a = deviation(f, SOURCE, twin), b = deviation(f, SOURCE, twin); review(f, a); assert.deepEqual(open(f), ['one linux deviation ' + b.run]); review(f, b);
  const later = deviation(f, SOURCE, { finished: f.now }); assert.deepEqual(open(f), ['one linux deviation ' + later.run]); assert.equal(f.get('/jobs', { state: 'deviations' }).rows.length, 3); review(f, later);
  const shared = ['one', 'two'].map(host => deviation(f, POLICY, { run: 'shared', host })); review(f, shared[1]); assert.deepEqual(open(f), ['one linux deviation shared']); review(f, shared[0]);
  const windows = ['windows-update', 'winget'].map(channel => deviation(f, SOURCE, { host: 'pc', channel })); for (const c of ['windows-update', 'winget']) { const x = f.agent('pc', c); x.updates = []; x.poll(); }
  const verify = () => healthRows({ health: f.schedule.ops.health(), restart: [] }, { scope: 'To verify' });
  assert.deepEqual([verify().length, hostCount(verify())], [2, 1]); review(f, windows[0]); assert.deepEqual([verify().map(r => r.channel), hostCount(verify())], [['winget'], 1]);
});

test('VA15 VC09 a hold, a pending restart, a pilot that waits, old inventories and updates keep a host from being healthy, reviewed or not', t => {
  const f = quiet(t, { hosts: ['one', 'two'] }), [a] = f.agents, item = deviation(f);
  a.hold = { code: 'OUTCOME_UNKNOWN', since: 1 }; a.poll(); const before = f.db.prepare("SELECT local_hold FROM schedule_runner WHERE host='one'").get().local_hold; assert.ok(before); review(f, item); assert.deepEqual(open(f), []);
  a.updates = [offer('openssl')]; f.advance(7 * 60 * minute); a.poll(); assert.equal(f.db.prepare("SELECT local_hold FROM schedule_runner WHERE host='one'").get().local_hold, before);
  f.order('linux', ['one']); f.due(); assert.ok(!a.poll(), 'the local hold still stops the job'); const health = (change, restart = []) => { const rows = f.schedule.ops.health(); Object.assign(rows.find(r => r.id === 'one'), { reported: 0, offers: 0, overdue: 0, scan: 'Current', coverage: 'ok', contact: 'Reporting', job: 'installed' }, change); return healthRows({ health: rows, restart }, { scope: 'Healthy', host: 'one' }).length; };
  assert.equal(health({}), 1); for (const change of [{ contact: 'Offline' }, { scan: 'Stale' }, { reported: 2 }, { overdue: 1 }, { job: 'running' }]) assert.equal(health(change), 0, JSON.stringify(change)); assert.equal(health({}, ['one']), 0);
});

test('VA16 a review follows the ID of the host: a new name keeps it, and a new host with the old name inherits nothing', t => {
  const f = setup(t, { hosts: ['one', 'two'] }), item = deviation(f); review(f, item);
  const store = hosts => { f.db.prepare('UPDATE rollout_workspace SET payload=?,revision=revision+1').run(JSON.stringify({ hosts })); f.restart(); };
  store([{ ...f.hosts[0], name: 'renamed' }, f.hosts[1]]); assert.deepEqual(open(f), []);
  store([{ ...f.hosts[0], id: 'new-id' }, f.hosts[1]]); const again = deviation(f, SOURCE, { host: 'new-id' }); assert.deepEqual(open(f), ['new-id linux deviation ' + again.run]);
  assert.equal(status(() => review(f, item)), 404, 'the host is gone'); store(f.hosts); assert.equal(review(f, item).status, 'already_reviewed', 'and back with its history');
});

test('VA17 jobs that wait, retry or run while a deviation is reviewed: no command, time, attempt or reservation changes', t => {
  const f = setup(t, { hosts: ['one', 'two', 'three'] }), [a, b, c] = f.hosts.map(h => f.agent(h.id)); for (const x of [a, b, c]) x.poll();
  const items = f.hosts.map(h => deviation(f, POLICY, { host: h.id })); f.order('linux', ['one', 'two', 'three']); f.due(); a.take(); b.busy(); c.poll(); // running, in its pause, offered
  f.order('linux', ['one', 'two', 'three'], { repeat: 'daily', name: 'daily' }); const before = world(f); for (const i of items) review(f, i); assert.equal(world(f), before); assert.equal(saved(f).length, 3);
});

test('VB02 VB03 VB05 nobody but a signed-in administrator, and no other method; what exists is not told', t => {
  const f = setup(t), item = deviation(f);
  for (const p of [undefined, null, {}, { role: 'admin' }, { id: '', role: 'admin' }, { id: 7, role: 'admin' }, { id: 'x', role: 'viewer' }, { id: 'device:1', role: 'agent' }, { id: 'x', role: 'integration' }])
    for (const body of [{ ...item, confirmed: true }, { ...item, run: 'nothing', confirmed: true }, {}]) assert.equal(status(() => send(f, body, p ?? null)), 403);
  for (const method of ['GET', 'PUT', 'DELETE', 'PATCH']) assert.equal(status(() => send(f, { ...item, confirmed: true }, ADMIN, method)), 405);
  const { token } = (() => { const a = f.agent('one'); return a; })();
  assert.equal(status(() => f.schedule.api('/api/runner/review-deviation', 'POST', { ...item, confirmed: true }, 'Bearer ' + token, new URLSearchParams(), '', true)), 404);
  assert.deepEqual([saved(f), audited(f), open(f).length], [[], [], 1]);
});

test('VB06 VB07 VB08 exactly the fields of a review, each of its type, and a confirmation that is true', t => {
  const f = setup(t), item = deviation(f), good = { ...item, confirmed: true }, bad = [];
  for (const key of ['run', 'host', 'channel', 'code']) bad.push({ ...good, [key]: undefined }, { ...good, [key]: '' }, { ...good, [key]: 7 }, { ...good, [key]: [good[key]] }, { ...good, [key]: null }, { ...good, [key]: 'x'.repeat(201) }, { ...good, [key]: 'a\u0000' });
  for (const finished of [undefined, null, '1', String(item.finished), 1.5, -1, 0, NaN, 2 ** 60, true]) bad.push({ ...good, finished });
  for (const confirmed of [undefined, false, 1, 'true', null, [true], {}]) bad.push({ ...good, confirmed });
  for (const extra of [{ reviewedBy: 'x' }, { reviewedAt: 1 }, { role: 'admin' }, { state: 'installed' }, { version: 1 }, { Comment: 'x' }, { constructor: 1 }, JSON.parse('{"__proto__":{"confirmed":true}}')]) bad.push(Object.defineProperties({ ...good }, Object.getOwnPropertyDescriptors(extra)));
  for (const comment of [7, null, {}, ['x'], true]) bad.push({ ...good, comment });
  for (const body of [...bad, {}, [], null]) assert.equal(status(() => send(f, body)), 400, JSON.stringify(body));
  assert.deepEqual([saved(f), audited(f), open(f).length], [[], [], 1]);
});

test('VB09 VB10 another run, host or combination is not found; a result that has changed since the page was loaded is refused', t => {
  const f = setup(t, { hosts: ['one', 'two'] }), item = deviation(f), only = deviation(f, SOURCE, { host: 'two' });
  for (const wrong of [{ run: 'nothing' }, { host: 'nobody' }, { run: only.run }, { host: 'two' }]) assert.equal(status(() => review(f, item, wrong)), 404, JSON.stringify(wrong));
  for (const wrong of [{ channel: 'winget' }, { channel: 'windows-update' }, { code: POLICY }, { finished: item.finished + 1 }]) assert.equal(status(() => review(f, item, wrong)), 409, JSON.stringify(wrong));
  for (const change of ["state='unknown'", "state='noop'", 'finished=finished+1', 'finished=NULL', "channel='winget'", "report=json_set(report,'$.code','PARTIAL_RESULT')", 'report=NULL']) {
    f.db.exec('SAVEPOINT s; UPDATE schedule_result SET ' + change + " WHERE run_id='" + item.run + "'"); f.db.exec('RELEASE s');
    assert.equal(status(() => review(f, item)), 409, change); f.db.prepare('DELETE FROM schedule_result WHERE run_id=?').run(item.run); f.db.prepare('DELETE FROM schedule_run WHERE id=?').run(item.run); deviation(f, SOURCE, { run: item.run, finished: item.finished }); }
  assert.deepEqual([saved(f), audited(f), open(f).length], [[], [], 2]);
});

test('VB11 VB12 the comment: optional, trimmed, at most 500 characters, and nothing that only a terminal would understand', t => {
  const f = setup(t), put = comment => { const item = deviation(f), r = status(() => review(f, item, comment === undefined ? {} : { comment })); return r === 200 ? f.get('/result', { id: item.run, host: 'one' }).rows[0].review.comment : r; };
  for (const none of [undefined, '', '   ', ' \r\n\t ']) assert.equal(put(none), undefined);
  assert.equal(put('  Checked on the host  '), 'Checked on the host'); assert.equal(put('Källan är rätt · 源 · 👩‍👧'), 'Källan är rätt · 源 · 👩‍👧'); assert.equal(put('a\r\nb\rc\n\td'), 'a\nb\nc\n\td');
  assert.equal(put('<img src=x onerror=alert(1)>"\''), '<img src=x onerror=alert(1)>"\'');
  assert.equal(put(' ' + '👍'.repeat(500) + ' '), '👍'.repeat(500)); assert.equal(put('👍'.repeat(501)), 400); assert.equal(put('x'.repeat(501)), 400);
  for (const c of ['\u0000', '\u001b[31m', '\u007f', '\u0085', '\u202e', '\u2066', '\ud800']) assert.equal(put('a' + c + 'b'), 400, JSON.stringify(c));
});

test('VB13 VB14 VC14 the audit names who, when and which result, and never the comment; the list and the exports do not have it either', t => {
  const f = setup(t), item = deviation(f, POLICY), secret = 'only in the details'; f.advance(minute); review(f, item, { comment: secret });
  const [entry] = audited(f); assert.deepEqual({ ...entry, subject: JSON.parse(entry.subject) }, { at: f.now, actor: 'admin', role: 'admin', method: 'REVIEW', path: '/api/schedule/review-deviation', status: 200, subject: { run: item.run, host: 'one', channel: 'linux', code: POLICY, finished: item.finished } });
  const more = f.db.prepare("INSERT INTO security_audit(at,actor,role,method,path,status,subject) VALUES(1,'a','admin','POST','/x',200,'')"); for (let i = 0; i < 300; i++) more.run();
  f.restart(); assert.deepEqual(open(f), []); assert.equal(f.get('/jobs', {}).rows[0].review.by, 'admin');
  const spread = JSON.stringify([f.get('/jobs', {}), f.get('/rollout'), f.get('/host-summary', { host: 'one' }), f.get('/host-activity', { host: 'one' }), f.get('/result', { id: item.run }), f.get(''), f.schedule.ops.health(), f.schedule.reportInventory(), audited(f), project(f.db, f.schedule.ops, { hosts: ['one'], names: true, inventory: true })]);
  assert.ok(!spread.includes(secret)); assert.ok(JSON.stringify(f.get('/result', { id: item.run, host: 'one' })).includes(secret)); assert.ok(!JSON.stringify(project(f.db, f.schedule.ops, { hosts: ['one'], names: true, inventory: true })).includes('reviewed'));
});

test('VB15 VB20 the same review again, also after a lost answer: the first one stands, with its person, time and comment', t => {
  const f = setup(t), item = deviation(f); review(f, item, { comment: 'first' }); const kept = [saved(f), audited(f)], at = f.now; f.advance(minute);
  for (const [more, who] of [[{}, ADMIN], [{ comment: 'second' }, ADMIN], [{ comment: 'x' }, { id: 'other', role: 'admin' }]]) assert.deepEqual(review(f, item, more, who), { status: 'already_reviewed', reviewedAt: at, reviewedBy: 'admin' });
  assert.deepEqual([saved(f), audited(f)], kept); assert.equal(f.get('/result', { id: item.run, host: 'one' }).rows[0].review.comment, 'first');
  assert.equal(status(() => review(f, item, { finished: item.finished + 1 })), 409, 'and a wrong one is not answered with it');
});

test('VB23 the key of a review is the pair of run and host, whatever they contain', t => {
  const hosts = ['a', 'a","b', 'b', 'å/ø|:', "o'x", '源 👍', 'a\\', 'x:y', 'u\u2028v', 'del\u007f'.replace('\u007f', '')], f = setup(t, { hosts }), runs = ['r', 'r","a', 'b"', 'ü:1', 'x', "'); --"];
  const items = runs.flatMap(run => hosts.map(host => deviation(f, SOURCE, { run, host }))); let left = items.length;
  for (const i of items) { review(f, i); assert.equal(open(f).length, --left); }
  assert.deepEqual(saved(f).map(r => r.key), items.map(i => 'review:v1:' + JSON.stringify([i.run, i.host])).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))), 'the same text as JSON.stringify makes'); assert.equal(new Set(saved(f).map(r => r.key)).size, items.length);
});

test('VB21 a stored review that is damaged, from another version or about something else counts for nothing and is never replaced', t => {
  const f = quiet(t), item = deviation(f); review(f, item, { comment: 'kept' }); const [{ key, value }] = saved(f), good = JSON.parse(value), without = k => { const v = { ...good }; delete v[k]; return v; };
  assert.deepEqual(good, { version: 1, ...item, confirmed: true, reviewedAt: f.now, reviewedBy: 'admin', comment: 'kept' });
  const bad = ['', 'not json', '{"version":1', 'null', '[]', '7', JSON.stringify([good]), ...[{ ...good, version: 2 }, { ...good, version: '1' }, { ...good, version: true }, { ...good, run: 'x' }, { ...good, host: 'two' }, { ...good, channel: 'winget' }, { ...good, code: POLICY }, { ...good, finished: good.finished + 1 }, { ...good, finished: String(good.finished) },
    { ...good, confirmed: false }, { ...good, confirmed: 1 }, { ...good, confirmed: 'true' }, { ...good, reviewedAt: '1' }, { ...good, reviewedAt: 0 }, { ...good, reviewedBy: '' }, { ...good, reviewedBy: 7 }, { ...good, comment: 7 }, ...['version', 'run', 'host', 'channel', 'code', 'finished', 'confirmed', 'reviewedAt', 'reviewedBy'].map(without)].map(v => JSON.stringify(v)), null];
  const put = f.db.prepare('UPDATE ops_state SET value=? WHERE key=?'), events = audited(f);
  for (const v of bad) { put.run(v, key); const [m] = f.schedule.ops.matters().get('one') ?? []; assert.ok(m, 'open again: ' + v); assert.deepEqual([m.reviewable, m.reviewFault], [false, true], String(v)); assert.match(matterNote(m), /saved review .* cannot be read/i); assert.equal(healthy(f), 0);
    assert.equal(status(() => review(f, item)), 409, String(v)); assert.equal(saved(f)[0].value, v); assert.deepEqual(f.get('/jobs', {}).rows[0].review, { unreadable: true }); }
  put.run(Buffer.from(value), key); assert.equal(open(f).length, 1); assert.deepEqual(audited(f), events); put.run(value, key); assert.deepEqual(open(f), []); assert.equal(healthy(f), 1);
  f.db.exec("UPDATE schedule_result SET state='noop'"); assert.equal(f.get('/jobs', {}).rows[0].review, undefined, 'a result that is no deviation any more'); assert.deepEqual(open(f), []);
});

test('VB22 when the reviews cannot be read there is an error, never an empty list, a healthy host or a report', async t => {
  const f = quiet(t), item = deviation(f); review(f, item); const report = reports(f.db, f.schedule.reportInventory, {}, () => f.now);
  f.db.exec('ALTER TABLE ops_state RENAME TO ops_state_gone'); f.restart();
  for (const read of [() => f.schedule.ops.matters(), () => f.schedule.ops.matters('one'), () => f.schedule.ops.health(), () => f.get('/rollout'), () => f.get('/host-summary', { host: 'one' }), () => f.schedule.reportInventory(), () => f.get('/jobs', {})]) assert.throws(read, /ops_state/);
  const { id } = await report.api('/api/reports', 'POST', { name: 'Weekly', recipients: [] }); await assert.rejects(async () => report.api('/api/reports/pdf', 'GET', {}, new URLSearchParams({ id })), /ops_state/);
  assert.equal(status(() => review(f, item)), 503);
});

test('VB17 VB18 a review and its audit are saved together or not at all: writing either fails, the commit fails, the database is read only or there is no audit', t => {
  const f = setup(t), item = deviation(f), nothing = what => { assert.deepEqual([saved(f), audited(f), open(f).length], [[], [], 1], what); assert.equal(f.db.isTransaction, false, what); };
  for (const [what, sql] of [['the review', "BEFORE INSERT ON ops_state BEGIN SELECT RAISE(ABORT,'no'); END"], ['the audit', "BEFORE INSERT ON security_audit BEGIN SELECT RAISE(ABORT,'no'); END"], ['the audit, after the review', "AFTER INSERT ON security_audit BEGIN SELECT RAISE(FAIL,'no'); END"]]) {
    f.db.exec('CREATE TEMP TRIGGER broken ' + sql); assert.equal(status(() => review(f, item)), 503, what); nothing(what); f.db.exec('DROP TRIGGER broken'); }
  f.db.exec("CREATE TEMP TRIGGER silent BEFORE INSERT ON ops_state BEGIN SELECT RAISE(IGNORE); END"); assert.equal(status(() => review(f, item)), 503); nothing('nothing was written'); f.db.exec('DROP TRIGGER silent');
  const exec = f.db.exec.bind(f.db); f.db.exec = sql => { if (sql === 'COMMIT') throw Object.assign(Error('disk I/O error'), { code: 'ERR_SQLITE_ERROR' }); return exec(sql); }; assert.equal(status(() => review(f, item)), 503); f.db.exec = exec; nothing('the commit');
  f.db.exec('PRAGMA query_only=ON'); assert.equal(status(() => review(f, item)), 503); f.db.exec('PRAGMA query_only=OFF'); nothing('read only');
  const bare = scheduler(f.db, () => f.now, { agentRelease: '3.4.1', centralTrivy: true }); assert.equal(status(() => review({ schedule: bare }, item)), 503); nothing('a server without an audit');
  assert.equal(review(f, item).status, 'reviewed'); assert.equal(audited(f).length, 1);
});

// --- Files, connections and processes -----------------------------------------------------------------
const files = t => { const dir = mkdtempSync(join(tmpdir(), 'pph-review-')); t.after(() => rmSync(dir, { recursive: true, force: true })); return { dir, file: join(dir, 'patchplan-home.sqlite') }; };
test('VB16 VB18 two administrators at the same moment: one review, one entry in the audit, and the other one is told whose it is', async t => {
  const { file } = files(t), f = setup(t, { db: openDatabase(file) }), items = Array.from({ length: 20 }, () => deviation(f));
  const work = `const {workerData:w,parentPort:p}=require('node:worker_threads');(async()=>{const [{openDatabase},{scheduler},{security}]=await Promise.all([import(w.root+'database.mjs'),import(w.root+'schedule.mjs'),import(w.root+'home-access.mjs')]);
    const db=openDatabase(w.file),s=scheduler(db,Date.now,{agentRelease:'3.4.1',centralTrivy:true,audit:security(db,{PATCHPLAN_SECURITY_MODE:'home'}).record});p.postMessage('ready');p.once('message',()=>{
    p.postMessage(w.items.map(i=>s.api('/api/schedule/review-deviation','POST',{...i,confirmed:true,comment:w.who},undefined,new URLSearchParams(),'',true,{id:w.who,role:'admin'})));db.close();});})()`;
  const workers = ['anna', 'bo'].map(who => new Worker(work, { eval: true, workerData: { who, file, items, root: new URL('../', import.meta.url).href } })), next = w => new Promise((done, failed) => { w.once('message', done); w.once('error', failed); });
  await Promise.all(workers.map(next)); const answers = workers.map(next); for (const w of workers) w.postMessage('go'); const [a, b] = await Promise.all(answers);
  items.forEach((_, i) => { assert.deepEqual([a[i].status, b[i].status].sort(), ['already_reviewed', 'reviewed']); assert.equal(a[i].reviewedBy, b[i].reviewedBy); assert.equal(a[i].reviewedAt, b[i].reviewedAt); });
  assert.equal(saved(f).length, 20); assert.equal(audited(f).length, 20); assert.deepEqual(audited(f).map(r => r.actor).sort(), saved(f).map(r => JSON.parse(r.value).reviewedBy).sort()); assert.deepEqual(open(f), []);
  // Another program holds the database: an error after the usual wait, and then it works.
  const other = new DatabaseSync(file), late = deviation(f); f.db.exec('PRAGMA busy_timeout=50'); other.exec('BEGIN IMMEDIATE'); assert.equal(status(() => review(f, late)), 503); assert.deepEqual(open(f).length, 1); other.exec('ROLLBACK'); other.close(); assert.equal(review(f, late).status, 'reviewed');
});

test('VB19 the process is killed right before or right after the commit: no review, or a whole one with its audit', async t => {
  for (const when of ['before', 'after']) {
    const { file } = files(t), f = setup(null, { db: openDatabase(file) }), item = deviation(f); f.db.close();
    const code = `const [{openDatabase},{scheduler},{security}]=await Promise.all(['database.mjs','schedule.mjs','home-access.mjs'].map(x=>import(${JSON.stringify(new URL('../', import.meta.url).href)}+x)));const db=openDatabase(${JSON.stringify(file)}),exec=db.exec.bind(db);
      db.exec=sql=>{if(sql!=='COMMIT')return exec(sql);if(${when === 'after'})exec(sql);process.kill(process.pid,'SIGKILL');};const s=scheduler(db,Date.now,{agentRelease:'3.4.1',centralTrivy:true,audit:security(db,{PATCHPLAN_SECURITY_MODE:'home'}).record});
      s.api('/api/schedule/review-deviation','POST',${JSON.stringify({ ...item, confirmed: true })},undefined,new URLSearchParams(),'',true,{id:'admin',role:'admin'});`;
    const [, signal] = await new Promise(done => spawn(process.execPath, ['--input-type=module', '-e', code], { stdio: 'ignore' }).on('exit', (...x) => done(x))); assert.equal(signal, 'SIGKILL');
    const g = { db: openDatabase(file) }; g.schedule = scheduler(g.db, Date.now, { agentRelease: '3.4.1', centralTrivy: true }); const n = when === 'after' ? 1 : 0;
    assert.deepEqual([saved(g).length, audited(g).length, open(g).length], [n, n, 1 - n], when); g.db.close();
  }
});

test('VD03 VD04 VD05 a restored copy has the reviews of its own moment, and what cannot be restored changes nothing', async t => {
  const { dir, file } = files(t), f = setup(t, { db: openDatabase(file) }), item = deviation(f), lost = f.past({ state: 'unknown' }); mkdirSync(join(dir, 'backups'));
  const names = ['patchplan-1700000000000-12345678-1234-1234-1234-123456789012.sqlite', 'patchplan-1700000000001-12345678-1234-1234-1234-123456789012.sqlite'];
  await backup(f.db, join(dir, 'backups', names[0])); review(f, item); await backup(f.db, join(dir, 'backups', names[1])); const before = world(f), kept = saved(f);
  const look = async name => { const out = await restore(dir, name, { tokens: 'revoke' }), g = { db: openDatabase(out) }; g.schedule = scheduler(g.db, () => f.now, { agentRelease: '3.4.1', centralTrivy: true }); const seen = [open(g), saved(g), audited(g).length]; g.db.close(); rmSync(out, { force: true }); return seen; };
  assert.deepEqual(await look(names[1]), [['one linux unknown ' + lost.run], kept, 1]); assert.deepEqual(await look(names[0]), [['one linux deviation ' + item.run, 'one linux unknown ' + lost.run], [], 0], 'the later review is not brought in');
  const newer = new DatabaseSync(join(dir, 'backups', names[0])); newer.exec('PRAGMA user_version=99'); newer.close(); await assert.rejects(() => restore(dir, names[0], { tokens: 'revoke' })); assert.equal(world(f), before); assert.deepEqual(saved(f), kept);
});

test('VC15 VC16 a review sends, repeats and drops no message: a failure that somebody has not been told yet is still told, once, and an unknown outcome as before', async t => {
  const f = quiet(t), m = mailing(t, f, 'a@example.org,b@example.org'); await m.tick(); f.advance(2 * minute); m.refuse.add('b@example.org'); const item = deviation(f, SOURCE, { finished: f.now }), lost = f.past({ state: 'unknown', finished: f.now });
  const first = await m.tick(); assert.ok(first.some(([to, body]) => to.includes('a@example.org') && body.includes('Past ' + item.run) && body.includes('Past ' + lost.run)));
  review(f, item); m.start(); m.refuse.clear(); f.advance(minute); const second = await m.tick(); assert.deepEqual(second.map(([to]) => to), ['b@example.org']); assert.ok(second[0][1].includes('Past ' + item.run)); assert.ok(!/review(ed)?\b/i.test(second[0][1].replace('Result requires review', '').replace(/requires review/gi, '')));
  for (let i = 0; i < 3; i++) { f.advance(minute); assert.deepEqual(await m.tick(), []); }
});

test('VC12 a page of 3.4.3 on this server, and this page on an older server', t => {
  const f = quiet(t), item = deviation(f), row = () => f.schedule.ops.health()[0]; assert.equal(row().openIssues.length, 1); assert.equal(f.get('/host-summary', { host: 'one' }).openIssues.length, 1);
  review(f, item); assert.deepEqual([row().matters, row().openIssues, f.get('/host-summary', { host: 'one' }).matters, f.get('/rollout').statuses[0].matters], [[], [], [], []]);
  const old = { ...row() }; delete old.matters; assert.equal(healthRows({ health: [old], restart: [] }, { scope: 'Healthy' }).length, 0, 'unknown is not healthy');
  assert.doesNotMatch(matterNote({ kind: 'deviation', code: SOURCE }), /Mark/, 'a matter without the word of the server offers nothing');
});

// The text of a report, without spaces: a line can be broken anywhere.
const words = pdf => { let text = ''; const bytes = Buffer.from(pdf); for (let at = bytes.indexOf('stream\n'); at >= 0; at = bytes.indexOf('stream\n', at + 7)) { if (bytes.subarray(at - 3, at).toString() === 'end') continue; try { text += inflateSync(bytes.subarray(at + 7, bytes.indexOf('endstream', at))).toString('latin1'); } catch {} }
  return [...text.matchAll(/<([0-9A-Fa-f]+)> Tj/g)].map(m => Buffer.from(m[1], 'hex').toString('latin1')).join('').replace(/\s+/g, ''); };
test('VC13 the report lists what is open now, by channel; the history in it and reports that were made before stay', async t => {
  const f = quiet(t, { hosts: ['pc'], os: 'Windows' }), g = f.agent('pc', 'winget'); g.updates = []; g.poll(); const items = ['windows-update', 'winget'].map(channel => deviation(f, SOURCE, { host: 'pc', channel }));
  const listed = channel => f.schedule.reportInventory(channel).matters.map(m => m.channel).sort(); assert.deepEqual(listed(), ['windows-update', 'winget']);
  const service = reports(f.db, f.schedule.reportInventory, {}, () => f.now), make = async kind => (await service.api('/api/reports', 'POST', { name: kind, kind, recipients: [] })).id, id = await make('patch'), winget = await make('winget');
  const print = async id => words(await service.api('/api/reports/pdf', 'GET', {}, new URLSearchParams({ id }))), earlier = await print(id); assert.equal((await print(winget)).split('verificationdeviation').length - 1, 1, 'its own channel'); assert.match(earlier, /Toverifyonthehost/); assert.equal(earlier.split('verificationdeviation').length - 1, 2); assert.equal(earlier.split('Resultrequiresreview').length - 1, 2);
  const jobs = f.get('/jobs', {}).rows.map(({ review, ...r }) => r); review(f, items[1], { comment: 'NOTINTHEREPORT' }); const later = await print(id); assert.equal(later.split('verificationdeviation').length - 1, 1); assert.equal(later.split('Resultrequiresreview').length - 1, 2, 'the history'); assert.ok(!later.includes('NOTINTHEREPORT')); assert.ok(!(await print(winget)).includes('verificationdeviation'));
 assert.deepEqual(listed(), ['windows-update']); assert.deepEqual(f.get('/jobs', {}).rows.map(({ review, ...r }) => r), jobs);
});

test('VD10 VD11 one statement however many are reviewed, by key and never through all reviews or the history', t => {
  const f = setup(t, { hosts: Array.from({ length: 30 }, (_, i) => 'h' + i) }), items = f.hosts.flatMap(h => Array.from({ length: 5 }, () => deviation(f, SOURCE, { host: h.id }))), prepare = f.db.prepare.bind(f.db), seen = [];
  f.db.prepare = sql => { const s = prepare(sql); return new Proxy(s, { get: (x, k) => ['get', 'all', 'run'].includes(k) ? (...a) => { seen.push(sql); return x[k](...a); } : x[k] }); }; f.restart();
  const count = () => { seen.length = 0; f.schedule.ops.matters(); f.schedule.ops.matters('h1'); f.get('/jobs', {}); f.get('/jobs', { state: 'deviations' }); return seen.length; }, before = count(); for (const i of items.slice(0, 149)) review(f, i); assert.equal(count(), before); assert.equal(open(f).length, 1);
  for (const sql of new Set(seen)) for (const { detail } of prepare('EXPLAIN QUERY PLAN ' + sql).all()) { assert.doesNotMatch(detail, /^SCAN (s|ops_state)\b/, sql); if (/^SCAN q\b/.test(detail)) assert.match(detail, /schedule_verify$/, sql); }
});
