// The pages must tell the same about a host (3.5.1). Here are the facts that they read from the server: what is left of an
// agent that was removed, what counts as a current report, and which numbers belong together. What the pages make of them is
// in scripts/browser-consistency.mjs. The IDs are those of the acceptance matrix of 3.5.1.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { project } from '../integration-export.mjs';
import { healthRows, hostCount } from '../public/model.js';
import { minute, offer, setup } from './simulated-hosts.mjs';

const hour = 60 * minute, POLICY = 'LOCAL_POLICY_CHANGED', SOURCE = 'SOURCE_NOT_CONFIRMED';
const count = (f, scope) => hostCount(healthRows({ health: f.schedule.ops.health(), restart: f.schedule.rebootRequiredHosts() }, { scope }));
const lanes = (f, host = 'one') => Object.fromEntries(f.schedule.ops.health().filter(r => r.id === host).map(r => [r.channel, [r.contact, r.scan, r.matters.length].join(' ')]));
const open = f => [...f.schedule.ops.matters().values()].flat().map(m => [m.channel, m.kind, m.code, m.run].join(' ')).sort();
const remove = (f, agent) => f.call('uninstall', { channel: agent.channel }, agent.token);
const review = (f, item, principal = { id: 'admin', role: 'admin' }) => f.schedule.api('/api/schedule/review-deviation', 'POST', { ...item, confirmed: true }, undefined, new URLSearchParams(), '', true, principal);
const rollout = (f, host = 'one') => f.get('/rollout').statuses.find(s => s.host === host).state;
const summary = (f, host = 'one') => Object.fromEntries(f.get('/host-summary', { host }).channels.map(c => [c.id, c.status]));
const kept = name => ({ name, installed: '1', latest: '1', comparison: 'current' });
/** A host with its agents, each with a complete inventory of now and nothing offered. */
function ready(t, options = {}) {
  const f = setup(t, options), agents = {};
  for (const h of f.hosts) for (const channel of h.os === 'Linux' ? ['linux'] : ['windows-update', 'winget']) {
    const a = agents[h.id + ' ' + channel] = f.agent(h.id, channel);
    a.updates = []; a.installed = channel === 'linux' ? [kept('openssl')] : channel === 'winget' ? [] : [{ name: 'Update KB5000001', installed: 'KB5000001' }]; a.poll();
  }
  return Object.assign(f, { agents, of: (channel, host = 'one') => agents[host + ' ' + channel] });
}
/** The list of Windows applications, as the server keeps it. */
const applications = (f, host = 'one') => f.db.prepare("INSERT OR REPLACE INTO trivy_scan(host,available,last_seen,received,result) VALUES(?,1,?,?,?)")
  .run(host, f.now, f.now, JSON.stringify({ platform: 'windows', status: 'completed', inventoryReceived: f.now, applications: [{ name: 'App', publisher: 'P', installed: '1' }] }));

for (const [id, code] of [['B01', SOURCE], ['B02', POLICY]])
  test(id + ' ' + code + ' on WinGet stays to be verified when WinGet is removed and Windows Update is well', t => {
    const f = ready(t, { os: 'Windows' }), item = f.past({ channel: 'winget', report: { code, message: 'm' } }), before = open(f);
    assert.deepEqual([before.length, count(f, 'To verify'), count(f, 'Healthy')], [1, 1, 0]);
    const row = f.db.prepare('SELECT * FROM schedule_result').get();
    f.advance(minute); remove(f, f.of('winget')); f.of('windows-update').poll();
    assert.deepEqual([open(f), count(f, 'To verify'), count(f, 'Healthy')], [before, 1, 0]);
    assert.deepEqual(lanes(f), { 'windows-update': 'Reporting Current 0', winget: 'Uninstalled Historical 1' });
    assert.ok(f.schedule.ops.health().find(r => r.channel === 'winget').uninstalledAt === f.now);
    assert.deepEqual(f.db.prepare('SELECT * FROM schedule_result').get(), row, 'the result is as it was');
    assert.equal(f.db.prepare("SELECT count(*) n FROM ops_state WHERE key LIKE 'review:%'").get().n, 0, 'nothing reviewed it');
    f.advance(minute); assert.equal(review(f, item).status, 'reviewed');
    assert.deepEqual([open(f), count(f, 'To verify'), count(f, 'Healthy')], [[], 0, 1]);
  });

test('A01 B03 Linux: after the removal the report is kept as history, and nothing calls it current', t => {
  const f = ready(t), before = f.get('/package-inventory');
  assert.deepEqual([before.incomplete, before.rows.map(r => [r.name, r.current]), count(f, 'Healthy')], [0, [['openssl', true]], 1]);
  const stamp = f.now;
  f.advance(minute); remove(f, f.of('linux'));
  const after = f.get('/package-inventory'), agents = f.get('/agents');
  assert.deepEqual([after.incomplete, after.rows.map(r => [r.name, r.installed, r.received, r.current])], [1, [['openssl', '1', stamp, false]]]);
  assert.deepEqual([agents.runners.length, agents.uninstalled.map(r => [r.host, r.channel, r.uninstalled_at])], [0, [['one', 'linux', f.now]]]);
  assert.deepEqual(lanes(f), { linux: 'Uninstalled Historical 0' });
  assert.deepEqual([count(f, 'Healthy'), count(f, 'Needs attention'), count(f, 'Not reporting'), count(f, 'To verify')], [0, 1, 1, 0]);
  assert.deepEqual([rollout(f), summary(f)], ['Uninstalled', { linux: 'Historical' }]);
  assert.deepEqual(f.get('').inventory.length, 1); assert.equal(f.get('/inventory', { host: 'one' }).snapshots.length, 1, 'the last report can be read');
  assert.equal(f.get('/inventory', { host: 'one' }).channels.length, 0, 'and nothing can be asked of an agent that is gone');
  const sent = project(f.db, f.schedule.ops, { hosts: ['one'], inventory: true }, f.now)[0];
  assert.deepEqual([sent.contact, sent.scan, sent.inventoryStatus, sent.components.length], ['Uninstalled', 'Historical', 'incomplete', 1], 'an export says the same');
});

test('B04 A07 Windows Update is removed: its updates and the applications are history, and WinGet speaks for itself', t => {
  const f = ready(t, { os: 'Windows' }); applications(f);
  for (const scope of ['', 'windows-update', 'machine']) assert.equal(f.get('/package-inventory', { scope }).incomplete, 0, scope);
  f.advance(minute); remove(f, f.of('windows-update')); f.of('winget').poll();
  for (const scope of ['', 'windows-update', 'machine']) { const v = f.get('/package-inventory', { scope }); assert.deepEqual([v.incomplete, v.rows.every(r => r.current === false), v.rows.length], [1, true, scope ? 1 : 2], scope); }
  assert.equal(f.get('/package-inventory', { scope: 'linux' }).incomplete, 0);
  assert.deepEqual(lanes(f), { winget: 'Reporting Current 0', 'windows-update': 'Uninstalled Historical 0' });
  assert.deepEqual([count(f, 'Healthy'), count(f, 'Not reporting'), rollout(f)], [0, 1, 'Uninstalled']);
  assert.deepEqual(summary(f), { 'windows-update': 'Historical', winget: 'Current' });
});

test('B07 A08 WinGet is removed and left nothing open: the host is healthy, and no problem is made up', t => {
  const f = ready(t, { os: 'Windows' }); f.advance(minute); remove(f, f.of('winget')); f.of('windows-update').poll();
  assert.deepEqual(lanes(f), { 'windows-update': 'Reporting Current 0' });
  assert.deepEqual([count(f, 'Healthy'), count(f, 'Needs attention'), count(f, 'To verify')], [1, 0, 0]);
  assert.deepEqual(f.get('/agents').uninstalled.map(r => r.channel), ['winget'], 'the pages can still say that it was removed');
  assert.equal(summary(f).winget, 'Historical');
});

test('B05 B11 of several deviations on a removed channel a review takes exactly one; a wrong one takes none', t => {
  const f = ready(t, { os: 'Windows' }), [a, b] = [SOURCE, POLICY].map(code => f.past({ channel: 'winget', report: { code, message: 'm' } }));
  f.advance(minute); remove(f, f.of('winget'));
  for (const wrong of [{ ...a, code: POLICY }, { ...a, channel: 'windows-update' }, { ...a, finished: a.finished - 1 }, { ...a, run: 'none' }]) assert.throws(() => review(f, wrong));
  assert.equal(open(f).length, 2);
  review(f, a); assert.deepEqual(open(f), ['winget deviation ' + POLICY + ' ' + b.run]); assert.equal(review(f, a).status, 'already_reviewed');
  assert.deepEqual([lanes(f).winget, count(f, 'To verify'), count(f, 'Healthy')], ['Uninstalled Historical 1', 1, 0]);
  const kept = f.get('/jobs', {}).rows.find(r => r.run === a.run); assert.deepEqual([kept.code, kept.review.by, kept.review.at], [SOURCE, 'admin', f.now]);
});

test('B06 an unknown outcome on a removed channel still stops the host, and the review of another result does not free it', t => {
  const f = ready(t, { os: 'Windows' }), lost = f.past({ channel: 'winget', state: 'unknown', finished: f.now + 1, report: { message: 'lost' } }), item = f.past({ channel: 'winget', report: { code: SOURCE, message: 'm' } });
  f.advance(minute); remove(f, f.of('winget'));
  assert.deepEqual([lanes(f).winget, count(f, 'To verify'), count(f, 'Healthy')], ['Uninstalled Historical 2', 1, 0]);
  review(f, item); assert.deepEqual(open(f), ['winget unknown  ' + lost.run]);
  assert.throws(() => f.api('/release', { id: lost.run, host: 'one', state: 'unknown', confirmed: true, attestation: { noActiveMutation: true, packageStateChecked: true, note: 'checked on the host' } }), /inventory/i, 'a release still needs the evidence');
  assert.equal(f.get('/result', { id: lost.run, host: 'one' }).rows[0].state, 'unknown');
});

test('A09 B08 a new agent after a removal: first awaited, then reporting, and the old deviation is still open', t => {
  const f = ready(t), item = f.past({ report: { code: SOURCE, message: 'm' } });
  f.advance(minute); remove(f, f.of('linux'));
  f.advance(minute); const agent = f.agent('one');
  assert.deepEqual([f.get('/agents').uninstalled, f.get('/agents').runners.map(r => [r.channel, r.last_seen])], [[], [['linux', null]]]);
  assert.equal(lanes(f).linux, 'Never Missing 1'); assert.equal(f.get('/package-inventory').incomplete, 1, 'nothing is known from the new agent');
  f.advance(minute); agent.updates = []; agent.installed = [kept('openssl')]; agent.poll();
  assert.deepEqual([lanes(f), count(f, 'To verify'), count(f, 'Healthy')], [{ linux: 'Reporting Current 1' }, 1, 0]);
  assert.deepEqual([f.get('/package-inventory').incomplete, f.get('/package-inventory').rows[0].current], [0, true]);
  review(f, item); assert.equal(count(f, 'Healthy'), 1);
});

test('B09 several hosts and channels: a counter counts hosts, and its list names every result', t => {
  const f = ready(t, { hosts: ['one', 'two', 'three'], os: 'Windows' });
  for (const [host, channel] of [['one', 'winget'], ['one', 'windows-update'], ['two', 'winget'], ['two', 'winget']]) f.past({ host, channel, report: { code: SOURCE, message: 'm' } });
  f.advance(minute); for (const host of ['one', 'two']) remove(f, f.of('winget', host));
  assert.deepEqual([count(f, 'To verify'), count(f, 'Healthy'), open(f).length], [2, 1, 4]);
  assert.deepEqual([lanes(f, 'one'), lanes(f, 'two').winget], [{ 'windows-update': 'Reporting Current 1', winget: 'Uninstalled Historical 1' }, 'Uninstalled Historical 2']);
  for (const r of f.schedule.ops.health()) for (const m of r.matters) assert.equal(f.get('/result', { id: m.run, host: r.id }).rows[0].report.code, SOURCE);
});

test('B10 a page of packages that was read before says anew what is current', t => {
  const f = ready(t), look = () => { const v = f.get('/package-inventory'); return [v.incomplete, v.rows[0].current, v.rows[0].installed]; };
  assert.deepEqual([look(), look()], [[0, true, '1'], [0, true, '1']]);
  f.advance(12 * hour); assert.deepEqual(look(), [0, true, '1'], 'exactly twelve hours'); f.advance(1); assert.deepEqual(look(), [1, false, '1'], 'older');
  f.of('linux').poll(); f.advance(minute); f.api('/inventory/rescan', { host: 'one', channel: 'linux' }); f.of('linux').poll(); assert.deepEqual(look(), [0, true, '1'], 'a new report');
  remove(f, f.of('linux')); assert.deepEqual(look(), [1, false, '1'], 'removed');
  f.agent('one').poll(); assert.equal(look()[0], 0, 'a new agent has reported');
});

test('B12 after a restart of the server everything is as it was, and nothing was reviewed by that', t => {
  const f = ready(t, { os: 'Windows' }), [a] = [SOURCE, POLICY].map(code => f.past({ channel: 'winget', report: { code, message: 'm' } }));
  f.advance(minute); remove(f, f.of('winget')); review(f, a);
  const look = () => JSON.stringify([f.schedule.ops.health(f.now), open(f), f.get('/jobs', {}), f.get('/agents').uninstalled, f.get('/package-inventory')]), before = look();
  f.restart(); assert.equal(look(), before); assert.equal(open(f).length, 1);
});

test('A06 without a confirmation an agent is out of contact after the threshold, and never "uninstalled"', t => {
  const f = ready(t), hours = f.get('').contactThresholdHours, at = f.now;
  for (const [passed, contact] of [[hours * hour - 1, 'Reporting'], [hours * hour, 'Reporting'], [hours * hour + 1, 'Offline']]) { f.now = at + passed; assert.match(lanes(f).linux, new RegExp('^' + contact + ' '), String(passed - hours * hour)); }
  assert.deepEqual(f.get('/agents').uninstalled, []); assert.notEqual(rollout(f), 'Uninstalled');
});

test('A10 a page that reads only contact or rollout sees that hosts or the threshold have changed', t => {
  const f = ready(t), look = () => [f.get('/agents').workspaceRevision, f.get('/rollout').workspaceRevision];
  assert.deepEqual(look(), [1, 1]); f.db.prepare('UPDATE rollout_workspace SET revision=revision+1').run(); assert.deepEqual(look(), [2, 2]);
});

test('C01 C02 the numbers of the Overview are the hosts that the list shows, with the overlap', t => {
  const f = setup(t, { hosts: ['offers', 'clear', 'both', 'failed', 'none', 'old'] }), a = Object.fromEntries(f.hosts.filter(h => h.id !== 'none').map(h => [h.id, f.agent(h.id)]));
  for (const [id, updates] of [['offers', [offer('curl')]], ['clear', []], ['both', [offer('curl')]], ['failed', []], ['old', []]]) { a[id].updates = updates; a[id].poll(); }
  f.advance(6 * hour); f.past({ host: 'both', state: 'installed', finished: f.now });
  for (const id of ['offers', 'clear']) a[id].poll(); a.failed.failScan = true; a.failed.poll(); f.advance(7 * hour); for (const id of ['offers', 'clear']) a[id].poll();
  const { stats } = f.get('/overview'), { coverage } = f.get('/inventory'), ids = test => Object.keys(coverage).filter(id => test(coverage[id])).sort();
  assert.deepEqual([ids(c => c.status === 'pending').length, ids(c => c.status === 'clear').length, ids(c => !c.complete).length], [stats.pending, stats.clear, stats.incomplete]);
  assert.ok(ids(c => c.status === 'pending').includes('offers')); assert.deepEqual(ids(c => c.status === 'clear'), ['clear']); assert.ok(!ids(c => !c.complete).includes('offers'));
  assert.ok(['failed', 'none', 'old'].every(id => ids(c => !c.complete).includes(id)));
});

test('F06 an offer of a removed or outdated host is listed and not counted as a current one', t => {
  const f = setup(t, { hosts: ['one', 'two'] }), [one, two] = ['one', 'two'].map(id => f.agent(id));
  for (const a of [one, two]) { a.updates = [offer('openssl')]; a.poll(); }
  const look = () => { const r = f.get('/patches', { state: 'offered' }).rows[0]; return [r.offered_hosts, r.current_hosts]; };
  assert.deepEqual(look(), [2, 2]); f.advance(minute); remove(f, two); assert.deepEqual(look(), [2, 1]);
  const hosts = f.get('/patches/hosts', { channel: 'linux', package: 'openssl' }).hosts; assert.deepEqual(hosts.map(h => [h.host, Boolean(h.selectable)]), [['one', true], ['two', false]]); assert.ok(hosts[1].reason);
  f.advance(12 * hour); assert.deepEqual(look(), [2, 0]);
});

test('F01 an agent that is registered and has sent nothing is named, and can be asked for an inventory', t => {
  const f = setup(t, { os: 'Windows' }); f.agent('one', 'winget');
  const v = f.get('/inventory', { host: 'one' }); assert.deepEqual([v.snapshots.length, v.channels.map(c => [c.id, c.current, c.lastScan])], [0, [['winget', false, null]]]);
  const answer = f.api('/inventory/rescan', { host: 'one', channel: 'winget' }); assert.deepEqual([answer.queued, answer.requeued], [true, []]); assert.deepEqual(f.api('/inventory/rescan', { host: 'one', channel: 'winget' }).requeued, ['winget']);
  assert.throws(() => f.api('/inventory/rescan', { host: 'one', channel: 'windows-update' }), /no registered agent/);
});

test('H01 H03 H05 H07 one result of one host, however old, with what really became of it', t => {
  const f = setup(t, { hosts: ['one', 'two'] });
  const old = f.past({ run: 'old', host: 'one', finished: f.now - 900 * hour, report: { code: SOURCE, message: 'of one' } }); f.past({ run: 'old', host: 'two', state: 'installed', finished: f.now - 900 * hour, report: { message: 'of two' } });
  for (let i = 0; i < 90; i++) f.past({ run: 'new-' + i, host: 'two', state: 'installed', finished: f.now - i * hour });
  assert.ok(!f.get('').runs.some(r => r.id === 'old') || f.get('').runs.length <= 80);
  assert.deepEqual(['one', 'two'].map(host => f.get('/result', { id: 'old', host }).rows.map(r => [r.host, r.state, r.report.message, r.review])), [[['one', 'action', 'of one', undefined]], [['two', 'installed', 'of two', undefined]]]);
  review(f, old); assert.equal(f.get('/result', { id: 'old', host: 'one' }).rows[0].review.at, f.now);
  const none = f.get('/result', { id: 'never', host: 'one' }); assert.deepEqual([none.rows, none.name], [[], undefined]);
  // The latest finished job is the one that ended last, also when it was refused before it started.
  f.past({ run: 'refused', host: 'one', started: null, finished: f.now, report: { code: 'LOCAL_POLICY_DENIED', message: 'refused' } });
  const { installation } = f.get('/host-activity', { host: 'one' }); assert.deepEqual([installation.run, installation.started, installation.finished, installation.report.code], ['refused', null, f.now, 'LOCAL_POLICY_DENIED']);
  f.past({ run: 'silent', host: 'two', state: 'cancelled', started: null, finished: f.now + 1 }); f.db.prepare("UPDATE schedule_result SET report=NULL WHERE run_id='silent'").run(); assert.equal(f.get('/host-activity', { host: 'two' }).installation.run, 'silent', 'a job that ended without a report is not left out');
});

test('H08 what the page shows for a job can be searched for', () => {
  const row = { id: 'a', name: 'pc', channel: 'linux', contact: 'Reporting', scan: 'Current', coverage: 'ok', job: 'action', jobCode: 'HOST_HELD', jobStarted: null, installation: 'action', installationCode: 'PARTIAL_RESULT', matters: [] };
  const found = term => healthRows({ health: [row], restart: [] }, { term }).length;
  assert.deepEqual(['blocked', 'HOST_HELD', 'requires review', 'partial_result', 'failed'].map(found), [1, 1, 1, 1, 0]);
});

test('D01 D02 D03 D09 a dynamic schedule keeps exactly what it was saved with, or is refused; it never gets wider', t => {
  const f = setup(t, { hosts: ['one', 'two'] }); f.hosts[1].site = 'Other'; f.db.prepare('UPDATE rollout_workspace SET payload=?').run(JSON.stringify({ hosts: f.hosts }));
  for (const id of ['one', 'two']) { const a = f.agent(id); a.updates = []; a.poll(); f.db.prepare("UPDATE runner_inventory SET payload=json_set(payload,'$.system.os',?) WHERE host=?").run(id === 'one' ? 'Ubuntu' : 'Debian GNU/Linux', id); }
  const wall = new Date(f.now + 48 * hour).toISOString().slice(0, 16), fields = { name: 'Group', action: 'linux', scope: 'group', group: 'QA', site: 'QA', env: 'Test', distribution: 'Ubuntu', dynamic: true, window: 60, parallel: 1, wall, repeat: 'weekly', packages: '', all: true, intent: 'all' };
  const { id } = f.api('/plans', fields), plan = () => f.get('/plan', { id }), membership = { group: 'QA', site: 'QA', env: 'Test', distribution: 'Ubuntu' };
  assert.deepEqual(plan().membership, membership);
  const save = more => f.api('/edit', { ...fields, ...more, id, revision: plan().revision });
  save({ name: 'Renamed' }); assert.deepEqual([plan().name, plan().membership], ['Renamed', membership]);
  // The only host of that kind is now another one. The page sends what was saved, and the server writes nothing.
  const before = JSON.stringify(f.db.prepare('SELECT * FROM schedule_plan').all());
  f.db.prepare("UPDATE runner_inventory SET payload=json_set(payload,'$.system.os','Debian GNU/Linux')").run();
  assert.throws(() => save({ name: 'Again' }), /Select between 1 and/); for (const key of ['site', 'env', 'group']) assert.throws(() => save({ [key]: 'Gone', distribution: '' }), /Select between 1 and/, key);
  assert.equal(JSON.stringify(f.db.prepare('SELECT * FROM schedule_plan').all()), before);
  // A fixed list keeps its hosts when others join, and refuses one that is gone.
  const fixed = { name: 'Fixed', action: 'linux', scope: 'selected', targets: ['one'], window: 60, parallel: 1, wall, repeat: 'once', packages: '', all: true, intent: 'all' };
  const list = f.api('/plans', fixed).id, read = () => f.get('/plan', { id: list }); f.hosts.push({ ...f.hosts[0], id: 'three', name: 'three' }); f.db.prepare('UPDATE rollout_workspace SET payload=?').run(JSON.stringify({ hosts: f.hosts }));
  f.api('/edit', { ...fixed, id: list, revision: read().revision }); assert.deepEqual(read().targets.map(x => x.id), ['one']);
  assert.throws(() => f.api('/edit', { ...fixed, targets: ['one', 'gone'], id: list, revision: read().revision }), /no longer in the inventory/);
});
