// The real user interface in a real browser: sign-in, every page, the background refresh and a PDF.
// It starts server.mjs of this checkout on port 3000; the signed packages must be in /app/home-packages.
// Needs `npm ci`, a build (scripts/build.mjs), openssl and Google Chrome, which hosted runners have.
// Any script error, refused content (CSP) or failed request on a page fails the check. There are no
// screenshots to approve. The one ignored message is the browser's own request for a favicon.
import assert from 'node:assert/strict';
import {execFileSync, spawn} from 'node:child_process';
import {randomBytes, X509Certificate, createHash} from 'node:crypto';
import {existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {request} from 'node:https';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {setTimeout as sleep} from 'node:timers/promises';
import {navigation} from './browser-navigation.mjs';
import {reviews} from './browser-reviews.mjs';

const root = resolve(import.meta.dirname, '..');
const origin = 'https://localhost:3000';
const pages = ['/#overview', '/#hosts', '/#agents', '/#history', '/#guide', '/package-inventory', '/patches', '/patches?view=hosts', '/vulnerabilities', '/schedules', '/operations', '/operations?tab=jobs', '/reports', '/settings'];
const work = mkdtempSync(join(tmpdir(), 'pph-browser-'));
const until = async (what, check, seconds = 20) => {
  for (const end = Date.now() + seconds * 1000; Date.now() < end; await sleep(100)) {
    const value = await check();
    if (value) return value;
  }
  assert.fail('Never happened: ' + what);
};
const children = [];
const start = (command, args, options) => {
  const child = spawn(command, args, options);
  children.push(child);
  return child;
};

async function browser(spki) {
  const profile = join(work, 'chrome');
  start(process.env.CHROME || 'google-chrome', ['--headless=new', '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--disable-background-networking', '--no-proxy-server',
    ...(process.getuid() ? [] : ['--no-sandbox']), '--remote-debugging-port=0', '--user-data-dir=' + profile,
    '--ignore-certificate-errors-spki-list=' + spki, 'about:blank'], {stdio: 'ignore'}); // trusts only the certificate made below
  const [port] = (await until('Chrome starts', () => existsSync(join(profile, 'DevToolsActivePort')) && readFileSync(join(profile, 'DevToolsActivePort'), 'utf8').trim())).split('\n');
  const [target] = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).filter(t => t.type === 'page');
  const socket = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((done, failed) => { socket.onopen = done; socket.onerror = failed; });
  const waiting = new Map(), problems = [], requests = [];
  let last = 0;
  const page = {problems, requests, changes: [], paused: null}; // "paused" gets the requests that a check holds back
  socket.onmessage = ({data}) => {
    const m = JSON.parse(data);
    if (m.id) { waiting.get(m.id)(m); waiting.delete(m.id); return; }
    const p = m.params;
    if (m.method === 'Runtime.exceptionThrown') problems.push('script error: ' + (p.exceptionDetails.exception?.description ?? p.exceptionDetails.text));
    if (m.method === 'Runtime.consoleAPICalled' && ['error', 'assert'].includes(p.type)) problems.push('console: ' + p.args.map(a => a.value ?? a.description).join(' '));
    if (m.method === 'Log.entryAdded' && p.entry.level === 'error' && p.entry.url !== origin + '/favicon.ico') problems.push('browser: ' + p.entry.text + ' ' + (p.entry.url ?? ''));
    if (m.method === 'Fetch.requestPaused') page.paused(p);
    if (m.method === 'Network.responseReceived') requests.push(p.response.url.replace(origin, ''));
    if (m.method === 'Network.requestWillBeSent' && !['GET', 'HEAD'].includes(p.request.method)) page.changes.push(p.request.method + ' ' + p.request.url.replace(origin, ''));
    if (m.method === 'Network.requestWillBeSent' && !/^(blob|data):/.test(p.request.url) && !p.request.url.startsWith(origin + '/')) problems.push('request outside the server: ' + p.request.url);
  };
  const send = async (method, params = {}) => {
    const reply = await new Promise(done => { waiting.set(++last, done); socket.send(JSON.stringify({id: last, method, params})); });
    assert.ok(!reply.error, method + ': ' + JSON.stringify(reply.error));
    return reply.result;
  };
  const run = async expression => {
    const r = await send('Runtime.evaluate', {expression, awaitPromise: true, returnByValue: true});
    assert.ok(!r.exceptionDetails, r.exceptionDetails?.exception?.description ?? r.exceptionDetails?.text);
    return r.result.value;
  };
  for (const domain of ['Page', 'Runtime', 'Log', 'Network']) await send(domain + '.enable');
  const open = async path => {
    await send('Page.navigate', {url: 'about:blank'});
    await until('an empty page', () => run('location.href === "about:blank"'));
    await send('Page.navigate', {url: origin + path});
    await until(path + ' loads', () => run('location.origin === ' + JSON.stringify(origin) + ' && document.readyState === "complete"').catch(() => false));
  };
  return Object.assign(page, {send, run, open});
}

async function visit(b, mode) {
  for (const path of pages) {
    await b.open(path);
    const text = await until(mode + ' ' + path + ' has content', () => run(b), 20);
    assert.deepEqual(b.problems, [], mode + ' ' + path);
    console.log(`ok   ${mode} ${path}: "${text}"`);
  }
}
// A finished page has a heading, its navigation and no loading text any more.
const run = b => b.run(`(() => { const main = document.querySelector('main'), h = main?.querySelector('h1')?.textContent.trim();
  return h && document.querySelector('#sidebar nav a') && !/Loading|…$/.test(main.innerText.trim().slice(-200)) && !main.querySelector('[role=alert]') ? h : ''; })()`);

async function main() {
  const at = f => join(work, f);
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', at('key.pem'), '-out', at('cert.pem')], {stdio: 'ignore'});
  const password = randomBytes(18).toString('base64url');
  writeFileSync(at('password'), password, {mode: 0o600});
  mkdirSync(at('data'));
  const spki = createHash('sha256').update(new X509Certificate(readFileSync(at('cert.pem'))).publicKey.export({type: 'spki', format: 'der'})).digest('base64');
  let log = '';
  const server = start(process.execPath, ['server.mjs'], {cwd: root, stdio: ['ignore', 'pipe', 'pipe'], env: {PATH: process.env.PATH, PATCHPLAN_TIMEZONE: 'Europe/Stockholm', PATCHPLAN_SECURITY_MODE: 'home', PATCHPLAN_ORIGIN: origin,
    PATCHPLAN_HOME_USERNAME: 'admin', PATCHPLAN_HOME_PASSWORD_FILE: at('password'), PATCHPLAN_DATA_DIR: at('data'), PATCHPLAN_TRIVY_BINARY: '/bin/false', PATCHPLAN_TLS_CERT_FILE: at('cert.pem'), PATCHPLAN_TLS_KEY_FILE: at('key.pem')}});
  for (const s of [server.stdout, server.stderr]) s.on('data', d => { log += d; });
  await until('the server starts', () => { assert.equal(server.exitCode, null, log); return /3000/.test(log); }, 30);

  const b = await browser(spki);
  const login = async word => {
    await b.run(`(() => { const f = document.forms[0]; f.username.value = 'admin'; f.password.value = ${JSON.stringify(word)}; f.querySelector('button').click(); })()`);
  };
  await b.open('/reports');
  assert.equal(await b.run('location.pathname + location.search'), '/login?next=%2Freports', 'a page without a session leads to the sign-in');
  await login('wrong ' + password);
  await until('a wrong password is refused', () => b.run('!!document.querySelector("[role=alert]")').catch(() => false));
  b.problems.length = 0; // the refused sign-in itself answers with 401, which the browser reports
  await login(password);
  await until('the sign-in returns to the page', () => b.run('location.pathname === "/reports" && !!document.querySelector("#sidebar nav a")').catch(() => false));
  console.log('ok   sign-in: refused, accepted, back to the page');
  assert.equal(await b.run('document.cookie'), '', 'no session cookie is readable for scripts');

  await visit(b, 'live');
  assert.equal(await b.run(`(async () => { const w = await (await fetch('/api/workspace')).json(), host = {id: crypto.randomUUID(), name: 'browser', site: 'Test', env: 'Test', group: 'Test', os: 'Linux'};
    return (await fetch('/api/workspace', {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({revision: w.revision, data: {hosts: [host], runs: [], history: [], guide: [], threshold: 48}})})).status; })()`), 200, 'a host is stored');
  await b.open('/#hosts');
  await until('the host is shown', () => b.run('document.querySelector("main").innerText.includes("browser")'));
  await b.open('/schedules');
  await until('schedules can be made', () => b.run('!document.querySelector("#create").hidden'));
  await b.run('document.querySelector("#create").click()');
  const field = '#schedule-dialog input[name="name"]';
  await until('the form opens', () => b.run(`!!document.querySelector('${field}')`));
  await b.run(`(() => { const i = document.querySelector('${field}'); i.value = 'Kept while the page refreshes'; i.dispatchEvent(new Event('input', {bubbles: true})); i.blur(); })()`);
  await sleep(12_000); // two refresh periods of this page
  assert.equal(await b.run(`document.querySelector('${field}')?.value`), 'Kept while the page refreshes', 'the form keeps what was typed');
  // The same form orders a job for the host. It is due tomorrow, and there is no agent: nothing runs.
  await b.run(`(() => { const f = document.querySelector('#schedule-dialog form'), t = new Date(Date.now() + 86400000);
    f.elements.wall.value = new Date(t - t.getTimezoneOffset() * 60000).toISOString().slice(0, 16); f.elements.intent.value = 'all'; f.elements.intent.dispatchEvent(new Event('change', {bubbles: true}));
    f.querySelector('[name="target"]').click(); f.requestSubmit(f.querySelector('[type="submit"]')); })()`);
  await until('the schedule is saved and shown', () => b.run('!document.querySelector("#schedule-dialog").open && document.querySelector("#schedule-content").innerText.includes("Kept while the page refreshes")'));
  assert.deepEqual(b.problems, []);
  const before = b.requests.filter(u => u.startsWith('/api/schedule')).length;
  await until('the page refreshes by itself again', () => b.requests.filter(u => u.startsWith('/api/schedule')).length > before, 15);
  console.log('ok   an open form is kept, saves a schedule, and the page refreshes by itself afterwards');

  // An order from Patches is for the offer on the page. Version and package stay the same, only the origin differs.
  // The agent speaks from outside the browser: the server refuses its addresses to web pages.
  const agent = (path, body, token) => new Promise((done, failed) => {
    const r = request(origin + '/api/runner/' + path, {method: 'POST', ca: readFileSync(at('cert.pem')), headers: {'Content-Type': 'application/json', Authorization: 'Bearer ' + token}}, reply => {
      let text = ''; reply.on('data', d => { text += d; }).on('end', () => done(JSON.parse(text))); });
    r.on('error', failed).end(JSON.stringify(body));
  });
  const code = await b.run(`(async () => { const w = await (await fetch('/api/workspace')).json();
    return (await (await fetch('/api/schedule/runner', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({host: w.data.hosts[0].id, channel: 'linux'})})).json()).token; })()`);
  const {token} = await agent('enroll', {channel: 'linux'}, code);
  const contact = {agentVersion: '3.5.0', agentApi: 1, reserveJob: true, jobAttemptsV1: true, jobVersionsV1: true, jobIntentV1: true};
  const report = async (source, candidate = '3.0.2') => { const answer = await agent('poll', {...contact,
    inventory: {system: {os: 'Ubuntu 24.04 LTS'}, updateState: 'ok', repoState: 'ok', repos: [], updates: [{id: 'openssl', name: 'openssl (amd64)', current: '3.0.1', candidate, source}], total: 1,
      installedPackages: {state: 'ok', total: 1, rows: [{name: 'openssl', installed: '3.0.1'}]}}}, token); assert.equal(answer.inventoryAccepted, true, JSON.stringify(answer)); };
  const dialog = async () => {
    await b.open('/patches');
    await until('the patch is listed', () => b.run('!!document.querySelector(\'[data-patch-action="targets"]\')'));
    await b.run('document.querySelector(\'[data-patch-action="targets"]\').click()');
    await until('its hosts are shown', () => b.run('!!document.querySelector(\'[name="patch-host"]:not(:disabled)\')'));
    return b.run('[...document.querySelectorAll("#patch-latest, #patch-exact, #patch-older")].filter(p => !p.hidden).map(p => p.innerText).join(" ")');
  };
  const choose = intent => b.run(`(() => { const s = document.querySelector('#patch-job [name="intent"]'); s.value = '${intent}'; s.dispatchEvent(new Event('change', {bubbles: true})); })()`);
  const submit = () => b.run(`(() => { document.querySelector('[name="patch-host"]').click(); const f = document.querySelector('#patch-job'); f.requestSubmit(f.querySelector('[type="submit"]')); })()`);
  await report('noble-updates');
  assert.match(await dialog(), /^Updates the selected packages to the latest version that the host allows when the job runs\. The version shown now can change\./, 'the latest allowed version is the default');
  await choose('exact');
  assert.match(await b.run('[...document.querySelectorAll("#patch-latest, #patch-exact, #patch-older")].filter(p => !p.hidden).map(p => p.innerText).join(" ")'), /^This orders exactly the offers shown here.*Blocked\.$/);
  await report('noble-security');
  b.problems.length = 0;
  await submit();
  await until('the old offer is refused', () => b.run('/has changed since this page was loaded, on browser\\. Nothing was ordered\\. Reload/.test(document.querySelector("#patch-error")?.textContent)'));
  assert.ok(b.problems.length === 1 && /409/.test(b.problems[0]), JSON.stringify(b.problems)); // the refusal itself, which the browser reports
  b.problems.length = 0;
  // The same for the latest version: a newer one leaves the open page valid, another source does not.
  await dialog();
  await report('noble-updates', '3.0.3');
  await submit();
  await until('another source is refused', () => b.run('/has changed since this page was loaded/.test(document.querySelector("#patch-error")?.textContent)'));
  b.problems.length = 0;
  await dialog();
  await report('noble-updates', '3.0.4');
  await submit();
  await until('the reviewed offer is ordered', () => b.run('/Patch job queued for 1 hosts/.test(document.querySelector("#patch-list-status")?.textContent)'));
  assert.deepEqual(b.problems, []);
  // The host refuses it before anything changes. The history says so and shows the plan as a plan, as text and not as a page.
  const job = await until('the job is offered', async () => (await agent('poll', contact, token)).job);
  assert.equal((await agent('poll', {claim: {id: job.id, reservation: job.reservation}}, token)).accepted, true);
  await agent('report', {id: job.id, reservation: job.reservation, state: 'action', code: 'PLAN_NOT_USABLE', message: 'x', packageOutput: 'OK: <img src=x onerror=alert(1)>', outcomes: [{id: 'openssl', state: 'unknown'}]}, token);
  await b.open('/operations?tab=jobs&state=blocked');
  await until('the job is in the history', () => b.run('/^\\s*Blocked browser · Linux · Installation/.test(document.querySelector("#job-rows summary")?.innerText)'));
  await b.run('document.querySelector("#job-rows details").open = true');
  await until('its plan is shown', () => b.run('/Plan of the package manager \\(a simulation, nothing was changed\\)\\s*OK: <img src=x/.test(document.querySelector("#job-rows").innerText)'));
  await b.run(`(() => { const f = document.querySelector('#jobs form'); f.elements.state.value = 'failed'; f.requestSubmit(); })()`);
  await until('the filter is used', () => b.run('document.querySelector("#job-note").innerText === "No jobs match."'));
  assert.deepEqual(b.problems, []);
  console.log('ok   the history of jobs shows what became of it');
  await b.open('/schedules');
  await until('the schedule names what was approved', () => b.run('/openssl\\s*Latest allowed version/.test(document.querySelector("#schedule-content")?.innerText)'));
  await b.run('document.querySelector("#create").click()');
  await until('the choice for a schedule', () => b.run('!!document.querySelector("#schedule-dialog [name=intent]")'));
  const text = async intent => { await b.run(`(() => { const s = document.querySelector('#schedule-dialog [name="intent"]'); s.value = '${intent}'; s.dispatchEvent(new Event('change', {bubbles: true})); })()`);
    return b.run('JSON.stringify([document.querySelector("#package-versions").innerText, document.querySelector("#schedule-dialog [name=packages]").closest("label").hidden])'); };
  assert.match(await text('latest'), /latest version that the host allows.*3\.4\.1.*false/); assert.match(await text('exact'), /do not change during the run.*false/); assert.match(await text('all'), /whatever the host offers.*true/);
  await b.run('document.querySelector("#schedule-dialog").close()');
  console.log('ok   an order from Patches is for the latest allowed version or for exactly the offer on the page; a changed source, or version for the latter, is refused until the page is reloaded');

  await reviews({b, until, origin, ca: readFileSync(at('cert.pem')), password, file: join(at('data'), 'patchplan-home.sqlite'), agent, token, log: () => log});
  await navigation({b, until, origin, file: join(at('data'), 'patchplan-home.sqlite'), agent, login: () => login(password)});

  await b.run('localStorage.setItem("patchplan-mode", "demo")');
  await visit(b, 'sample data');
  await b.open('/reports');
  await until('sample reports', () => b.run('!!document.querySelector(\'a[href*="/pdf?"]\')'));
  const pdf = await b.run(`(async () => { const r = await fetch(document.querySelector('a[href*="/pdf?"]').href), d = new Uint8Array(await r.arrayBuffer());
    return {status: r.status, type: r.headers.get('content-type'), size: d.length, head: String.fromCharCode(...d.slice(0, 5)), tail: String.fromCharCode(...d.slice(-8)).trim()}; })()`);
  assert.ok(pdf.status === 200 && pdf.type === 'application/pdf' && pdf.head === '%PDF-' && pdf.tail.endsWith('%%EOF') && pdf.size > 1000, JSON.stringify(pdf));
  console.log(`ok   PDF report of ${pdf.size} bytes`);
  assert.deepEqual(b.problems, []);
  console.log(`PASS: ${pages.length} pages with live and sample data, no script error, refused content or outside request`);
}

try { await main(); } finally {
  for (const child of children.reverse()) child.kill('SIGKILL');
  await sleep(500);
  rmSync(work, {recursive: true, force: true, maxRetries: 5});
}
process.exit();
