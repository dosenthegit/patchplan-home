// 3.3.0 regression tests for job integrity on the server (H-04 server side, H-07, N-05, N-08 server side).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { scheduler, wallTime } from '../schedule.mjs';

const minute = 60_000;
const ATTEST = { noActiveMutation: true, packageStateChecked: true, note: 'Checked ps and dpkg --audit on the host.' };
const emptyInventory = { system: {}, updateState: 'ok', repoState: 'ok', updates: [], repos: [] };

function setup(t) {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec(readFileSync(new URL('../drizzle/0000_workspace.sql', import.meta.url), 'utf8'));
  let now = Date.parse('2026-12-01T10:00:00Z');
  const hosts = ['one', 'two'].map(id => ({ id, name: id, os: 'Windows', site: 'QA', group: 'QA', env: 'Test' }));
  db.prepare('INSERT INTO rollout_workspace (id,revision,payload) VALUES (1,1,?)').run(JSON.stringify({ hosts }));
  const schedule = scheduler(db, () => now, { components: { linux: '3.2.0', windows: '3.2.0', guard: '3.2.0', api: 1 }, agentRelease: '3.2.0', centralTrivy: true });
  const admin = { id: 'admin', role: 'admin' };
  const api = (path, body) => schedule.api('/api/' + path, body ? 'POST' : 'GET', body ?? {}, undefined, new URLSearchParams(), '', true, admin);
  const get = (path, params) => schedule.api('/api/' + path, 'GET', {}, undefined, new URLSearchParams(params), '', true, admin);
  const agent = (path, body, token) => schedule.api('/api/' + path, 'POST', body, 'Bearer ' + token, new URLSearchParams(), '', true, undefined);
  const register = (host, channel) => {
    const code = api('schedule/runner', { host, channel }).token;
    const token = agent('runner/enroll', { channel }, code).token;
    db.prepare('UPDATE schedule_runner SET agent_version=? WHERE host=? AND channel=?').run('3.2.0', host, channel);
    return token;
  };
  const plan = (action, targets = ['one']) => api('schedule/plans', { name: action, action, targets, window: 60, parallel: 1,
    wall: wallTime(now + minute), repeat: 'once', scope: 'selected', all: true, confirmReboot: true }).id;
  const state = id => db.prepare('SELECT state,late_report FROM schedule_result WHERE run_id=?').get(id);
  const startReboot = token => {
    plan('reboot');
    now += minute;
    const job = agent('runner/poll', { reserveJob: true }, token).job;
    assert.equal(agent('runner/poll', { claim: { id: job.id, reservation: job.reservation } }, token).accepted, true);
    return job;
  };
  return { db, api, get, agent, register, plan, state, startReboot, advance: ms => { now += ms; }, schedule };
}
const status = fn => { try { fn(); return 200; } catch (e) { return e.status ?? 500; } };

test('N-05: a late result for an unknown job is kept as evidence and never releases the host', t => {
  const f = setup(t);
  const token = f.register('one', 'windows-update');
  const job = f.startReboot(token);
  f.advance(13 * 60 * minute);
  f.schedule.tick();
  assert.equal(f.state(job.id).state, 'unknown');
  const reply = f.agent('runner/report', { id: job.id, state: 'verified', message: 'late' }, token);
  assert.deepEqual(reply, { ok: true, late: true });
  const row = f.state(job.id);
  assert.equal(row.state, 'unknown', 'state unchanged');
  assert.equal(JSON.parse(row.late_report).state, 'verified');
  // Duplicate late report is idempotent.
  assert.deepEqual(f.agent('runner/report', { id: job.id, state: 'verified', message: 'late' }, token), { ok: true, late: true });
  const events = f.get('schedule/host-activity', { host: 'one' }).events.filter(e => e.kind === 'late result');
  assert.equal(events.length, 1);
  // Host stays blocked for new work.
  f.plan('reboot');
  f.advance(minute);
  assert.equal(f.agent('runner/poll', { reserveJob: true }, token).job, null);
  // A later different late report from a stolen token does not change the state either.
  f.agent('runner/report', { id: job.id, state: 'installed', message: 'forged' }, token);
  assert.equal(f.state(job.id).state, 'unknown');
});

test('N-05: results stay bound to host and channel', t => {
  const f = setup(t);
  const one = f.register('one', 'windows-update');
  const two = f.register('two', 'windows-update');
  const job = f.startReboot(one);
  assert.equal(status(() => f.agent('runner/report', { id: job.id, state: 'failed', message: 'x' }, two)), 404);
  assert.equal(f.state(job.id).state, 'running');
});

test('C: release requires attestation and fresh inventory received after the job started', t => {
  const f = setup(t);
  const token = f.register('one', 'windows-update');
  f.agent('runner/poll', { inventory: emptyInventory }, token);
  const job = f.startReboot(token);
  assert.equal(status(() => f.api('schedule/release', { id: job.id, host: 'one', state: 'running', confirmed: true })), 400, 'no attestation');
  assert.equal(status(() => f.api('schedule/release', { id: job.id, host: 'one', state: 'running', confirmed: true,
    attestation: { ...ATTEST, note: 'short' } })), 400, 'note too short');
  assert.throws(() => f.api('schedule/release', { id: job.id, host: 'one', state: 'running', confirmed: true, attestation: ATTEST }),
    /fresh, complete inventory received after this job started/, 'inventory from before the job is not evidence');
  f.advance(minute);
  f.agent('runner/poll', { inventory: emptyInventory }, token);
  assert.deepEqual(f.api('schedule/release', { id: job.id, host: 'one', state: 'running', confirmed: true, attestation: ATTEST }), { ok: true });
  const report = JSON.parse(f.db.prepare('SELECT report FROM schedule_result WHERE run_id=?').get(job.id).report);
  assert.equal(report.operatorAttestation.note, ATTEST.note);
  assert.equal(report.operatorAttestation.previousState, 'running');
  assert.ok(f.get('schedule/host-activity', { host: 'one' }).events.some(e => e.kind === 'operator release'));
});

test('H-07/N-08: a reported local hold stops dispatch but inventory continues; only the host clears it', t => {
  const f = setup(t);
  const token = f.register('one', 'windows-update');
  f.agent('runner/poll', { inventory: emptyInventory }, token);
  f.plan('reboot');
  f.advance(minute);
  const reply = f.agent('runner/poll', { reserveJob: true, localHold: { code: 'JOURNAL_QUARANTINED', since: 1 } }, token);
  assert.equal(reply.job, null, 'no mutation while the host reports a hold');
  const held = f.get('schedule/agents').runners.find(r => r.channel === 'windows-update');
  assert.equal(held.localHold.code, 'JOURNAL_QUARANTINED');
  // Inventory is still accepted while held.
  f.advance(minute);
  assert.equal(f.agent('runner/poll', { inventory: emptyInventory, localHold: { code: 'JOURNAL_QUARANTINED', since: 1 } }, token).inventoryAccepted, true);
  // The server has no endpoint that clears the host hold; the host clears it by reporting null.
  assert.equal(status(() => f.api('schedule/local-hold', { host: 'one', channel: 'windows-update' })), 404);
  assert.equal(status(() => f.agent('runner/poll', { localHold: { code: 'lower-case', since: 1 } }, token)), 400);
  const released = f.agent('runner/poll', { reserveJob: true, localHold: null }, token);
  assert.ok(released.job, 'dispatch resumes after the host clears its hold');
  assert.equal(f.get('schedule/agents').runners.find(r => r.channel === 'windows-update').localHold, null);
});

test('N-08/H-04: new local result codes are accepted and delivery diagnostics are recorded', t => {
  const f = setup(t);
  const token = f.register('one', 'windows-update');
  const job = f.startReboot(token);
  assert.deepEqual(f.agent('runner/report', { id: job.id, state: 'action', code: 'CLAIM_ABANDONED', message: 'x' }, token), { ok: true });
  const report = JSON.parse(f.db.prepare('SELECT report FROM schedule_result WHERE run_id=?').get(job.id).report);
  assert.equal(report.code, 'CLAIM_ABANDONED');
  assert.match(report.message, /not started/);
  f.agent('runner/poll', { deliveryDiagnostic: { id: job.id, status: 404, state: 'installed' } }, token);
  f.agent('runner/poll', { deliveryDiagnostic: { id: '<script>', status: 404, state: 'installed' } }, token);
  const events = f.get('schedule/host-activity', { host: 'one' }).events.filter(e => e.kind === 'result rejected');
  assert.equal(events.length, 1, 'only the valid diagnostic is recorded');
});
