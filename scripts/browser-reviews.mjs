// The part of scripts/browser-check.mjs about Operations, To verify: an administrator marks one verification deviation as
// reviewed, in the real page and over HTTPS. The IDs are those of the acceptance matrix of 3.5.0. The jobs are written into
// the database of the running server, as if agents had reported them some time ago: no package is installed for this.
import assert from 'node:assert/strict';
import {request} from 'node:https';
import {DatabaseSync} from 'node:sqlite';
import {setTimeout as sleep} from 'node:timers/promises';

const SOURCE = 'SOURCE_NOT_CONFIRMED', POLICY = 'LOCAL_POLICY_CHANGED', path = '/api/schedule/review-deviation', minute = 60_000;
const json = JSON.stringify;

export async function reviews({b, until, origin, ca, password, file, agent, token, log}) {
  const db = new DatabaseSync(file); db.exec('PRAGMA busy_timeout=5000');
  const ok = text => console.log('ok   ' + text);
  // --- A healthy host beside the others, with a name that must never become a part of the page ---
  const evil = 'quiet "<img src=x onerror=alert(1)>', hosts = {quiet: crypto.randomUUID(), pc: crypto.randomUUID()};
  assert.equal(await b.run(`(async () => { const w = await (await fetch('/api/workspace')).json(), base = {site: 'Test', env: 'Test', group: 'Test'};
    w.data.hosts.push({...base, id: '${hosts.quiet}', name: ${json(evil)}, os: 'Linux'}, {...base, id: '${hosts.pc}', name: 'pc', os: 'Windows'});
    return (await fetch('/api/workspace', {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({revision: w.revision, data: w.data})})).status; })()`), 200);
  const contact = {agentVersion: '3.5.0', agentApi: 1, reserveJob: true, inventoryAttemptProtocol: true, jobAttemptsV1: true, jobVersionsV1: true, jobIntentV1: true};
  const enroll = async (host, channel) => {
    const code = await b.run(`(async () => (await (await fetch('/api/schedule/runner', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({host: '${host}', channel: '${channel}'})})).json()).token)()`);
    const credential = (await agent('enroll', {channel}, code)).token;
    const due = await agent('poll', contact, credential);
    await agent('poll', {inventoryStart: due.inventoryAttempt}, credential);
    const answer = await agent('poll', {...contact, inventoryAttempt: due.inventoryAttempt, inventory: {system: {os: 'Test'}, updateState: 'ok', repoState: 'ok', repos: [], updates: [], total: 0, packageComparison: true, installedPackages: {state: 'ok', total: 0, rows: []}}}, credential);
    assert.equal(answer.inventoryAccepted, true, json(answer));
    return credential;
  };
  await enroll(hosts.quiet, 'linux');
  for (const channel of ['windows-update', 'winget']) await enroll(hosts.pc, channel);
  let n = 0;
  const past = ({host = hosts.quiet, hostname = 'quiet', channel = 'linux', state = 'action', code = SOURCE, finished = Date.now() - ++n * minute, name = 'Job ' + n, message = 'Check it.'} = {}) => {
    const run = crypto.randomUUID();
    db.prepare("INSERT INTO schedule_plan(id,name,action,packages,targets,wall,repeat,window_minutes,parallel,intent) VALUES(?,?,?,'[\"openssl\"]','[]','2026-01-01T00:00','once',60,1,'latest')").run(run, name, channel);
    db.prepare("INSERT INTO schedule_run(id,plan_id,due,deadline,name,action,packages,intent) VALUES(?,?,1,2,?,?,'[\"openssl\"]','latest')").run(run, run, name, channel);
    db.prepare('INSERT INTO schedule_result(run_id,host,hostname,channel,state,started,finished,report) VALUES(?,?,?,?,?,?,?,?)').run(run, host, hostname, channel, state, finished - minute, finished, json({message, code, packageOutput: '<b id="injected">raw</b>'}));
    return {run, host, channel, code, finished};
  };
  const saved = () => db.prepare("SELECT value FROM ops_state WHERE key LIKE 'review:%'").all().map(r => JSON.parse(r.value));
  const audit = method => db.prepare('SELECT actor,role,status,subject FROM security_audit WHERE path=? AND method=? ORDER BY id').all(path, method).map(r => ({...r}));
  const result = item => json(db.prepare('SELECT * FROM schedule_result WHERE run_id=?').get(item.run));
  const unchanged = result(past({state: 'installed', code: undefined, finished: Date.now() - 3 * 24 * 60 * minute})); assert.ok(unchanged);

  // --- HTTPS, with sessions of the ordinary sign-in ---
  const call = (method, body, {cookie, headers = {}, to = path} = {}) => new Promise((done, failed) => {
    const r = request(origin + to, {method, ca, agent: false, headers: {...cookie && {Cookie: cookie}, Origin: origin, 'Content-Type': 'application/json', ...headers}}, reply => {
      let text = ''; reply.on('data', d => { text += d; }).on('end', () => { let value; try { value = JSON.parse(text); } catch {} done({status: reply.statusCode, body: value, cookie: reply.headers['set-cookie']?.[0].split(';')[0]}); }); });
    for (const [k, v] of Object.entries(headers)) if (v === null) r.removeHeader(k);
    r.on('error', failed).end(typeof body === 'string' ? body : body === undefined ? undefined : json(body));
  });
  const signIn = async () => { const r = await call('POST', new URLSearchParams({username: 'admin', password, next: '/'}).toString(), {to: '/login', headers: {'Content-Type': 'application/x-www-form-urlencoded'}}); assert.equal(r.status, 303); return r.cookie; };
  const first = await signIn(), second = await signIn(), item = past(), good = {...item, confirmed: true};
  for (const cookie of [undefined, '__Host-patchplan-home-session=' + 'a'.repeat(64)]) for (const body of [good, {...good, run: 'nothing'}]) assert.equal((await call('POST', body, {cookie})).status, 401, 'VB02');
  for (const headers of [{Authorization: 'Bearer ' + token}, {Authorization: 'Bearer ' + token, Origin: null}]) assert.equal((await call('POST', good, {headers})).status, 401, 'VB03: an agent is nobody here');
  assert.notEqual((await call('POST', good, {to: '/api/runner/review-deviation', headers: {Authorization: 'Bearer ' + token, Origin: null}})).status, 200);
  for (const headers of [{Origin: null}, {Origin: 'https://example.org'}, {Origin: 'null'}, {'Content-Type': 'text/plain'}, {'Content-Type': 'application/x-www-form-urlencoded'}, {'Content-Type': null}]) assert.equal((await call('POST', good, {cookie: first, headers})).status, 403, 'VB04 ' + json(headers));
  for (const method of ['GET', 'PUT', 'DELETE', 'PATCH']) assert.ok([403, 404, 405].includes((await call(method, method === 'GET' ? undefined : good, {cookie: first})).status), 'VB05 ' + method);
  for (const to of [path + '/', path + 's', '/api/schedule/review-deviation/' + item.run]) assert.equal((await call('POST', good, {cookie: first, to})).status, 404, 'VB05 ' + to);
  assert.notEqual((await call('POST', good, {cookie: first, to: '/api/demo/schedule/review-deviation'})).body?.status, 'reviewed', 'VB03: the sample data');
  for (const body of ['{"run":', '[]', 'null', '"x"', '', json({...good, reviewedBy: 'x'}), json({...good, confirmed: 'true'}), json({...good, comment: 7})]) assert.equal((await call('POST', body, {cookie: first})).status, 400, 'VB06 ' + body);
  assert.equal((await call('POST', json({...good, comment: 'x'.repeat(1_800_000)}), {cookie: first})).status, 413, 'VB06');
  assert.deepEqual([saved(), audit('REVIEW')], [[], []]);
  const before = result(item), answers = await Promise.all([first, second].map(cookie => call('POST', {...good, comment: 'Only in the details'}, {cookie})));
  assert.deepEqual(answers.map(r => [r.status, r.body.status]).sort(), [[200, 'already_reviewed'], [200, 'reviewed']], 'VB01 VB16'); assert.equal(result(item), before);
  assert.deepEqual(answers.map(r => r.body.reviewedBy), ['admin', 'admin']); assert.ok(Math.abs(answers[0].body.reviewedAt - Date.now()) < minute);
  const {channel, code, finished, run, host} = item; assert.deepEqual(audit('REVIEW').map(r => ({...r, subject: JSON.parse(r.subject)})), [{actor: 'admin', role: 'admin', status: 200, subject: {run, host, channel, code, finished}}]);
  await until('the ordinary audit has every request', () => audit('POST').filter(r => r.status === 200).length === 2); assert.ok(audit('POST').some(r => r.status === 403)); // what was refused is in it too
  const exported = json((await call('GET', undefined, {cookie: first, to: '/api/security/audit'})).body); assert.match(exported, /"method":"REVIEW"/); assert.ok(!exported.includes('Only in the details')); assert.ok(!log().includes('Only in the details'), 'VC14: not in the log');
  ok('a review over HTTPS needs the session, the origin and exactly its fields; two at once are one review and one entry in the audit');

  // --- The page ---
  const list = () => b.run('[...document.querySelectorAll("#rows .matter")].map(e => e.dataset.run)'), cards = () => b.run('Object.fromEntries([...document.querySelectorAll("#cards button")].map(x => x.textContent.split(" · ")))');
  const page = async query => { await b.open('/operations?' + new URLSearchParams(query)); await until('Operations has loaded', () => b.run('document.querySelectorAll("#cards button").length > 0 && !!document.querySelector("#rows").firstChild')); };
  const press = item => b.run(`document.querySelector('.matter[data-run="${item.run}"] .actions button').click()`), shown = () => b.run('document.querySelector("#review-dialog").open');
  const key = async (key, code = key, text) => { await b.send('Input.dispatchKeyEvent', {type: 'keyDown', key, code, windowsVirtualKeyCode: {Escape: 27, Tab: 9, Enter: 13, ' ': 32}[key], ...text && {text}}); await b.send('Input.dispatchKeyEvent', {type: 'keyUp', key, code, windowsVirtualKeyCode: {Escape: 27, Tab: 9, Enter: 13, ' ': 32}[key]}); };
  const fill = (comment, confirm = true) => b.run(`(() => { const f = document.querySelector('#review-dialog form'); f.elements.comment.value = ${json(comment)}; f.elements.confirmed.checked = ${confirm}; })()`);
  const submit = () => b.run('document.querySelector("#review-dialog .primary").click()'), failure = () => b.run('document.querySelector("#review-error")?.textContent ?? ""'), notice = () => b.run('document.querySelector("#notice").textContent');
  const posts = () => b.requests.filter(u => u === path).length, active = () => b.run('document.activeElement?.textContent + "|" + document.activeElement?.closest(".matter")?.dataset.run');

  const summer = past({finished: Date.parse('2026-07-01T10:00:00Z'), name: 'In <b>summer</b> "\'', message: '<script>alert(1)</script>'}), winter = past({code: POLICY, finished: Date.parse('2026-01-15T10:00:00Z'), name: 'In winter'}), noEnd = past({finished: null});
  await b.open('/');
  await until('the Dashboard counts the host', () => b.run('/^1$/m.test(document.querySelector("[data-action=to-verify]")?.innerText)'));
  await page({scope: 'To verify'});
  assert.deepEqual((await list()).sort(), [summer, winter, noEnd].map(i => i.run).sort(), 'VC01'); assert.equal((await cards())['To verify'], '1', 'hosts, not results');
  const text = await b.run('document.querySelector("#rows").innerText');
  for (const part of [summer.run, hosts.quiet, evil, 'In <b>summer</b> "\'', 'Linux', SOURCE, POLICY, 'Europe/Stockholm', '12:00:00', '11:00:00', 'not recorded', 'which repository the installed package comes from', '/etc/apk/world']) assert.ok(text.includes(part), 'VC01 VC10 VC11: ' + part);
  assert.equal(await b.run('document.querySelectorAll("#rows img, #rows b#injected, #rows script").length'), 0);
  assert.equal(await b.run(`!!document.querySelector('.matter[data-run="${noEnd.run}"] .actions button')`), false, 'VA04: not without the time of its end');
  await b.run(`document.querySelector('.matter[data-run="${summer.run}"] details').open = true`); await until('the result is loaded', () => b.run(`document.querySelector('.matter[data-run="${summer.run}"] details').innerText.includes('<b id="injected">raw</b>')`));
  db.prepare('DELETE FROM schedule_result WHERE run_id=?').run(noEnd.run);

  // VC02: nothing is sent, nothing is kept for the next one, and the focus goes back.
  await page({scope: 'To verify'}); const sent = posts();
  await press(summer); assert.ok(await shown()); assert.match(await b.run('document.querySelector("#review-dialog").innerText'), /Mark deviation as reviewed\?[^]*In <b>summer<\/b>[^]*I have checked this specific deviation on the host\. This records my review only\. The original result and any holds remain unchanged\.[^]*Leave this open if further investigation is needed\.[^]*Comment \(optional\)[^]*Do not include secrets\./);
  await submit(); assert.match(await failure(), /Confirm/); await fill('text of the first', true); await b.run('document.querySelector("#review-dialog [data-cancel]").click()'); assert.equal(await shown(), false); await until('the focus goes back', async () => await active() === 'Mark as reviewed|' + summer.run);
  await press(winter); assert.deepEqual(await b.run('[document.querySelector("#review-dialog [name=comment]").value, document.querySelector("#review-dialog [name=confirmed]").checked]'), ['', false]); await key('Escape'); await until('Escape closes it', async () => !await shown()); await until('the focus goes back', async () => await active() === 'Mark as reviewed|' + winter.run);
  await press(winter); await fill('x'.repeat(501)); await submit(); assert.match(await failure(), /up to 500/); await key('Escape'); assert.equal(posts(), sent); assert.equal(saved().length, 1);
  // Opened again at once: the word of the browser that the first one has closed comes after that, and must not empty the second.
  await press(winter); await b.run(`document.querySelector('#review-dialog [data-cancel]').click(); document.querySelector('.matter[data-run="${winter.run}"] .actions button').click()`); await sleep(200); assert.ok(await b.run('!!document.querySelector("#review-dialog[open] form")'), 'the second dialog is whole'); await key('Escape'); await until('Escape closes it', async () => !await shown());
  ok('VC01 VC02 VC11 To verify names everything as text; Cancel and Escape send and keep nothing');

  // VC03: with the keyboard alone, on a small screen.
  await b.send('Emulation.setDeviceMetricsOverride', {width: 360, height: 640, deviceScaleFactor: 1, mobile: true}); await page({scope: 'To verify'});
  const fits = () => b.run('document.documentElement.scrollWidth <= innerWidth && [...document.querySelectorAll("#rows .matter, .matter button, #review-dialog[open] *")].every(e => { const r = e.getBoundingClientRect(); return r.right <= innerWidth + 1 && r.left >= -1; })'); assert.ok(await fits(), 'the list fits');
  await b.run(`document.querySelector('.matter[data-run="${winter.run}"] .actions button').focus()`); await key('Enter', 'Enter', '\r'); await until('Enter opens it', shown); assert.ok(await fits(), 'the dialog fits');
  const labels = await b.run('[...document.querySelectorAll("#review-dialog input, #review-dialog textarea, #review-dialog button")].map(e => (e.labels?.[0] ?? e).textContent.trim())'); assert.deepEqual(labels, ['I have checked this on the host', 'Comment (optional)', 'Cancel', 'Mark as reviewed']); assert.equal(await b.run('document.querySelector("#review-dialog").getAttribute("aria-labelledby")'), 'review-title'); assert.equal(await b.run('document.querySelector("#review-error").getAttribute("role")'), 'alert');
  const walk = []; for (let i = 0; i < 4; i++) { await key('Tab'); walk.push(await b.run('document.activeElement.name || document.activeElement.textContent')); if (walk.at(-1) === 'confirmed') await key(' ', 'Space', ' '); if (walk.at(-1) === 'comment') await b.send('Input.insertText', {text: 'Checked "here" <i>'}); }
  assert.deepEqual(walk, ['confirmed', 'comment', 'Cancel', 'Mark as reviewed']); await key('Enter', 'Enter', '\r'); await until('the review is saved', async () => (await list()).length === 1); assert.match(await notice(), /^Reviewed\./); assert.equal(saved().at(-1).comment, 'Checked "here" <i>');
  await b.send('Emulation.clearDeviceMetricsOverride'); ok('VC03 the keyboard alone is enough, also on a small screen');

  // VC08 VC07: the last one of a healthy host. The search stays.
  await page({scope: 'To verify'}); await b.run('(() => { const t = document.querySelector("#term"); t.value = "summer"; t.dispatchEvent(new Event("input", {bubbles: true})); })()'); assert.equal((await list()).length, 1, 'found by the name of its job');
  const healthy = Number((await (async () => { await b.run('document.querySelector("#term").value = ""; document.querySelector("#term").dispatchEvent(new Event("input", {bubbles: true}))'); return cards(); })()).Healthy); await b.run('(() => { const t = document.querySelector("#term"); t.value = "summer"; t.dispatchEvent(new Event("input", {bubbles: true})); })()');
  const old = result(summer); await press(summer); await fill(''); await submit(); await until('the list is empty', async () => !(await list()).length); assert.equal(await b.run('document.querySelector("#term").value + "|" + document.querySelector("#scope").value'), 'summer|To verify'); assert.match(await b.run('document.querySelector("#rows").innerText'), /Nothing to verify/); assert.equal(result(summer), old);
  await b.run('document.querySelector("#term").value = ""; document.querySelector("#term").dispatchEvent(new Event("input", {bubbles: true}))'); assert.equal(Number((await cards()).Healthy), healthy + 1); assert.equal((await cards())['To verify'], '0');
  ok('VC07 VC08 the last review empties the list, keeps the search and lets a healthy host be healthy');

  // VC10: the history.
  await b.open('/operations?tab=jobs&state=deviations&host=' + hosts.quiet); await until('the history', () => b.run('document.querySelectorAll("#job-rows details").length === 3')); const rows = await b.run('[...document.querySelectorAll("#job-rows summary")].map(s => s.innerText)');
  assert.ok(rows.every(r => /^\s*Result requires review\s+Reviewed\b/.test(r) && /Reviewed by admin, /.test(r)), json(rows)); assert.ok(!rows.join().includes('Checked "here"')); assert.equal(await b.run('document.querySelectorAll("#job-rows summary .green").length'), 0, 'no sign of an installation');
  await b.run('document.querySelectorAll("#job-rows details").forEach(d => { d.open = true; })'); await until('the details', () => b.run('document.querySelector("#job-rows").innerText.includes(\'Checked "here" <i>\') && document.querySelector("#job-rows").innerText.includes("Only in the details")')); assert.equal(await b.run('document.querySelectorAll("#job-rows i:not(.tag i), #job-rows b#injected").length'), 0);
  ok('VC10 the history shows the result as it was and the review beside it');

  // VC04: two clicks and a slow server; and an answer from before the review that arrives after it.
  const held = []; b.paused = p => held.push(p); const route = (...patterns) => b.send('Fetch.enable', {patterns: patterns.map(urlPattern => ({urlPattern, requestStage: 'Request'}))}), go = p => b.send('Fetch.continueRequest', {requestId: p.requestId}), take = (what, test) => until(what, () => { const i = held.findIndex(p => p.request.url.includes(test)); return i >= 0 && held.splice(i, 1)[0]; });
  const a = past(), c = past(); await page({scope: 'To verify'}); const stale = json(await b.run('(async () => (await fetch("/api/schedule/operations")).json())()')); await route('*' + path + '*', '*/api/schedule/operations*');
  await b.run('document.querySelector("#refresh").click()'); const early = await take('a refresh is under way', '/operations'); await press(a); await fill('slow'); await submit(); await submit(); const post = await take('the review is sent', path); await sleep(300); assert.equal(held.length, 0, 'one request'); assert.equal((await list()).length, 2, 'nothing leaves the list before the answer');
  assert.equal(await b.run('document.querySelector("#review-dialog .primary").disabled'), true); await key('Escape'); assert.ok(await shown(), 'not while it is being saved'); await go(post); await go(await take('the list is read again', '/operations')); await until('the review is shown', async () => (await list()).length === 1);
  await b.send('Fetch.fulfillRequest', {requestId: early.requestId, responseCode: 200, responseHeaders: [{name: 'Content-Type', value: 'application/json'}], body: Buffer.from(stale).toString('base64')}); await sleep(300); assert.deepEqual(await list(), [c.run], 'the late answer brings nothing back'); assert.equal(saved().filter(r => r.run === a.run).length, 1);
  ok('VC04 one request for two clicks, and a late answer does not bring a result back');

  // VC05: every kind of failure. Nothing is called a success, and nothing is sent twice unasked.
  const answer = (p, responseCode, body) => b.send('Fetch.fulfillRequest', {requestId: p.requestId, responseCode, responseHeaders: [{name: 'Content-Type', value: 'application/json'}], body: Buffer.from(json(body)).toString('base64')}), quietly = () => { b.problems.length = 0; }; // the browser reports each of them
  const attempt = async () => { await press(c); await fill('again'); await submit(); return take('the review is sent', path); };
  for (const [status, message] of [[403, 'Administrator session required'], [409, 'This result has changed'], [401, 'Your session has ended']]) { await answer(await attempt(), status, {message}); if (status !== 401) await go(await take('the list is read again', '/operations')); await until('the page says why', async () => (await failure()).startsWith(message)); assert.equal(await b.run('document.querySelector("#review-dialog .primary").hidden'), true); await key('Escape'); await until('closed', async () => !await shown()); assert.deepEqual(await list(), [c.run]); }
  // Without a session the page says so and offers no control any more, until somebody signs in again.
  assert.deepEqual(await b.run(`[document.querySelector('#session-ended').innerText.includes('Sign in again'), document.querySelector('main').inert, document.querySelectorAll('#session-ended').length]`), [true, true, 1], 'E08'); await b.send('Fetch.disable'); await page({scope: 'To verify'}); assert.equal(await b.run(`document.querySelector('main').inert`), false); await route('*' + path + '*', '*/api/schedule/operations*');
  await answer(await attempt(), 503, {message: 'The review could not be saved.'}); await go(await take('the list is read again', '/operations')); await until('still open', async () => /still open\. You can try again/.test(await failure())); await key('Escape'); await until('closed', async () => !await shown());
  let p = await attempt(); await b.send('Fetch.failRequest', {requestId: p.requestId, errorReason: 'ConnectionReset'}); p = await take('the list is read again', '/operations'); await b.send('Fetch.failRequest', {requestId: p.requestId, errorReason: 'ConnectionReset'}); await until('nobody knows', async () => /It is not known whether/.test(await failure())); assert.equal(await b.run('document.querySelector("#review-dialog .primary").textContent'), 'Check again');
  assert.equal(saved().some(r => r.run === c.run), false); await submit(); await go(await take('only the list is asked', '/operations')); await until('it is open', async () => /still open/.test(await failure())); assert.equal(held.length, 0);
  // The answer is lost after the server has saved it.
  await b.send('Fetch.disable'); await b.send('Fetch.enable', {patterns: [{urlPattern: '*' + path + '*', requestStage: 'Response'}]}); await submit(); p = await take('the answer', path); assert.equal(saved().filter(r => r.run === c.run).length, 1); await b.send('Fetch.failRequest', {requestId: p.requestId, errorReason: 'ConnectionReset'}); await until('the page finds out', async () => /not open any more/.test(await notice())); assert.deepEqual(await list(), []);
  // The review is saved and the list cannot be read: no old count stays on the page.
  const d = past({code: POLICY}); await b.send('Fetch.disable'); await page({scope: 'To verify'}); await route('*/api/schedule/operations*'); await press(d); await fill(''); await submit(); await answer(await take('the list is read again', '/operations'), 500, {message: 'An internal error occurred.'}); await until('unknown', async () => /could not be loaded/.test(await b.run('document.querySelector("#rows").innerText'))); assert.match(await notice(), /^Reviewed\..*could not be loaded again/); assert.deepEqual(await cards(), {}); await b.send('Fetch.disable'); held.length = 0; await b.run('document.querySelector("#refresh").click()'); await until('the next refresh', async () => (await cards())['To verify'] === '0');
  assert.equal(audit('REVIEW').filter(r => r.subject.includes(c.run)).length, 1, 'VB20'); quietly(); ok('VC05 VB20 no failure is called a success, and after an answer that was lost the server is asked first');

  // VC06: somebody else was faster. VC01: a link to one old result, and to one that is not open any more.
  const e = past(), lost = past({state: 'unknown', code: undefined}); await page({scope: 'To verify', host: hosts.quiet, run: e.run}); assert.equal(await b.run('document.activeElement.dataset.run'), e.run); assert.ok(!(await b.run('location.search')).includes('run=')); const entry = run => b.run(`document.querySelector('.matter[data-run="${run}"]').innerText`);
  assert.match(await entry(e.run), /has an unknown outcome\. The host takes no new job until that one is released/); assert.match(await entry(lost.run), /released[^]*View host results in Schedules/); assert.ok(!/Mark as reviewed/.test(await entry(lost.run)), 'VA06');
  await press(e); await fill('second'); assert.equal((await call('POST', {...e, confirmed: true, comment: 'first'}, {cookie: second})).body.status, 'reviewed'); await submit(); await until('the page says whose it is', async () => /already reviewed by admin/.test(await notice())); assert.deepEqual(await list(), [lost.run]); assert.equal(saved().find(r => r.run === e.run).comment, 'first');
  assert.equal((await cards()).Healthy !== undefined && (await cards())['To verify'], '1', 'the unknown outcome stays'); await page({scope: 'To verify', host: hosts.quiet, run: e.run}); assert.match(await notice(), /not on the list any more.*Job history/);
  await b.open('/?host=' + hosts.quiet + '#hosts'); const card = 'document.querySelector("#dialog[open]")'; await until('the host card', () => b.run(`!!${card}`)); await b.run(`[...${card}.querySelectorAll('[data-host-activity-tab]')].find(x => /Overview/.test(x.textContent))?.click()`); await until('the card links to the result', () => b.run(`!!${card}.querySelector('a[href*="run=${lost.run}"]')`));
  db.prepare("UPDATE schedule_result SET state='failed' WHERE run_id=?").run(lost.run);
  // Two channels of one host.
  const pair = ['windows-update', 'winget'].map(channel => past({host: hosts.pc, hostname: 'pc', channel})); await page({scope: 'To verify', host: hosts.pc}); assert.equal((await cards())['To verify'], '1'); await press(pair[0]); await fill(''); await submit(); await until('one is left', async () => (await list()).length === 1); assert.deepEqual([await list(), (await cards())['To verify']], [[pair[1].run], '1']); await press(pair[1]); await fill(''); await submit(); await until('none is left', async () => !(await list()).length);
  ok('VC06 VA13 another administrator was faster; links lead to one result; channels are counted as one host');
  assert.deepEqual(b.problems, []); db.close();
}
