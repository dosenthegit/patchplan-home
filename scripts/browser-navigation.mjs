// The part of scripts/browser-check.mjs about the way through the pages: real clicks in the menu, on tabs and links, the
// browser's own Back and Forward, and answers that are slow, fail or come too late. The IDs N01 to N55 are those of the
// acceptance matrix of the navigation in 3.5.0. Every check opens its own page, so all of them run and every failure is
// named. The hosts are made here. Nothing is installed, and a walk through the pages must not send anything but reads.
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {setTimeout as sleep} from 'node:timers/promises';
import {consistency} from './browser-consistency.mjs';

const json = JSON.stringify, minute = 60_000;

export async function navigation({b, until, origin, file, agent, login}) {
  const db = new DatabaseSync(file); db.exec('PRAGMA busy_timeout=5000');
  const id = Object.fromEntries(['alpha', 'bravo', 'charlie', 'delta', 'echo', 'gone'].map(name => [name, crypto.randomUUID()]));
  // --- Hosts: with updates, up to date, incomplete and out of contact, without an agent, Windows with both channels, and one that was deleted ---
  const post = (path, body) => b.run(`(async () => { const r = await fetch(${json(path)}, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: ${json(json(body))}}); return {status: r.status, ...await r.json()}; })()`);
  await b.open('/');
  const ending = Object.entries(id).filter(([name]) => name !== 'gone').map(([name, host]) => ({id: host, name: 'nav-' + name, os: name === 'echo' ? 'Windows' : 'Linux', site: 'Nav', env: 'Test', group: 'Nav'}));
  const fill = Array.from({length: 30}, (_, i) => ({id: crypto.randomUUID(), name: 'nav-fill-' + String(i).padStart(2, '0'), os: 'Linux', site: 'Fill', env: 'Test', group: 'Fill'}));
  assert.equal(await b.run(`(async () => { const w = await (await fetch('/api/workspace')).json(), data = w.data ?? {hosts: [], runs: [], history: [], guide: [], threshold: 48}; data.hosts.push(...${json([...ending, ...fill])});
    return (await fetch('/api/workspace', {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({revision: w.revision, data})})).status; })()`), 200);
  const contact = {agentVersion: '3.5.0', agentApi: 1, reserveJob: true, inventoryAttemptProtocol: true, jobAttemptsV1: true, jobVersionsV1: true, jobIntentV1: true};
  const enroll = async (host, channel, inventory) => {
    const {token} = await agent('enroll', {channel}, (await post('/api/schedule/runner', {host, channel})).token), due = await agent('poll', contact, token);
    await agent('poll', {inventoryStart: due.inventoryAttempt}, token);
    const answer = await agent('poll', {...contact, inventoryAttempt: due.inventoryAttempt, inventory: {system: {os: 'Ubuntu', version: '24.04'}, updateState: 'ok', repoState: 'ok', repos: [], updates: [], packageComparison: true, ...inventory, total: inventory.updates?.length ?? 0}}, token);
    assert.equal(answer.inventoryAccepted, true, json(answer));
    return token;
  };
  const rows = list => ({state: 'ok', total: list.length, rows: list}), differs = name => ({name, installed: '1.0', latest: '1.1', candidate: '1.0', latestSource: 'noble', comparison: 'different', installedRepos: [0], updateRepos: []});
  const many = Array.from({length: 45}, (_, i) => differs('a' + String(i).padStart(2, '0') + '-zeta')), shared = [...many, differs('zeta')]; // the exact name is the last of 46
  await enroll(id.alpha, 'linux', {system: {os: 'Ubuntu', version: '24.04', hostname: 'alpha.test'}, repos: [{name: 'main', kind: 'APT', address: 'https://repo.example/ubuntu', suite: 'noble', status: 'Active'}], updates: [{id: 'nav-openssl', name: 'nav-openssl', current: '3.0.1', candidate: '3.0.2', source: 'noble-security', security: true}, {id: 'nav-curl', name: 'nav-curl', current: '8.0', candidate: '8.1', source: 'noble'}],
    repoPackages: rows(shared), installedPackages: rows([...shared.map(({name, installed, latest, latestSource, comparison}) => ({name, installed, latest, latestSource, comparison})), {name: 'nav-openssl', installed: '3.0.1', latest: '3.0.2', latestSource: 'noble-security', comparison: 'different'}])});
  await enroll(id.bravo, 'linux', {system: {os: 'Ubuntu', version: '24.04', hostname: 'bravo.test'}, installedPackages: rows(['bravo-only', 'b1', 'b2', 'b3', 'b4'].map(name => ({name, installed: '1'})))});
  await enroll(id.charlie, 'linux', {updateState: 'partial', installedPackages: rows([])});
  await enroll(id.echo, 'windows-update', {system: {os: 'Windows Server 2025'}, updates: [{id: 'KB5099999', name: 'Nav cumulative update', current: '', candidate: ''}], installedPackages: rows([{id: 'KB5011111', name: 'Nav installed update', installed: 'KB5011111'}])});
  await enroll(id.echo, 'winget', {system: {os: 'Windows Server 2025'}, updates: [{id: 'Nav.App', name: 'Nav App', current: '1.0', candidate: '2.0', source: 'winget'}], installedPackages: rows([{id: 'Nav.App', name: 'Nav App', installed: '1.0', latest: '2.0', latestSource: 'winget', comparison: 'different'}])});
  db.prepare('UPDATE schedule_runner SET last_seen=? WHERE host=?').run(Date.now() - 90 * 60 * minute, id.charlie);
  let n = 0;
  const past = ({run = crypto.randomUUID(), host, hostname, state = 'action', code = 'SOURCE_NOT_CONFIRMED', name = 'Nav job ' + ++n, channel = 'linux'}) => {
    db.prepare("INSERT OR IGNORE INTO schedule_plan(id,name,action,packages,targets,wall,repeat,window_minutes,parallel,intent) VALUES(?,?,'linux','[\"openssl\"]','[]','2026-01-01T00:00','once',60,1,'latest')").run(run, name);
    db.prepare("INSERT OR IGNORE INTO schedule_run(id,plan_id,due,deadline,name,action,packages,intent) VALUES(?,?,1,2,?,'linux','[\"openssl\"]','latest')").run(run, run, name);
    const finished = Date.now() - ++n * minute;
    db.prepare('INSERT INTO schedule_result(run_id,host,hostname,channel,state,started,finished,report) VALUES(?,?,?,?,?,?,?,?)').run(run, host, hostname, channel, state, finished - minute, finished, json({message: 'x', code}));
    return run;
  };
  for (let i = 0; i < 55; i++) past({host: id.bravo, hostname: 'nav-bravo'});
  const both = past({host: id.alpha, hostname: 'nav-alpha', name: 'Nav for two'}); past({run: both, host: id.bravo, hostname: 'nav-bravo', name: 'Nav for two'});
  past({host: id.gone, hostname: 'nav-gone', state: 'installed', code: undefined, name: 'Nav of a deleted host'});
  past({host: id.alpha, hostname: 'nav-alpha', state: 'failed', code: undefined, name: 'Nav failed'});
  const wall = new Date(Date.now() + 86400000).toISOString().slice(0, 16);
  const plan = await post('/api/schedule/plans', {name: 'Nav schedule', action: 'linux', targets: [id.alpha], window: 60, parallel: 1, wall, repeat: 'once', scope: 'selected', packages: 'nav-openssl', intent: 'latest', all: false}); assert.equal(plan.status, 200, json(plan));

  // --- Tools: what a person can see and do ---
  const failures = [], failed = new Set();
  const seen = `const seen = e => { if (!e) return false; const s = getComputedStyle(e), r = e.getBoundingClientRect(); return s.visibility === 'visible' && s.display !== 'none' && r.width > 0 && r.height > 0 && r.left >= 0 && r.right <= document.documentElement.clientWidth + 1; }, all = q => [...document.querySelectorAll(q)], text = q => (document.querySelector(q)?.innerText ?? '').trim();`;
  const see = expression => b.run(`(() => { ${seen} return ${expression}; })()`);
  const when = (what, expression, seconds) => until(what, () => see(expression).catch(() => false), seconds);
  const point = async (target, modifiers = 0) => { // a selector, or [selector, text]: with the mouse, in the middle of what is shown
    const [query, label] = [target].flat();
    let last; // the place counts when it is the same twice: a page that is being drawn moves
    const at = await until('there is ' + target, async () => { const found = await see(`(() => { for (const e of all(${json(query)})) { if (e.disabled || (${json(label ?? null)} !== null && e.textContent.trim() !== ${json(label ?? '')})) continue;
      e.scrollIntoView({block: 'center', inline: 'nearest'}); const r = e.getBoundingClientRect(), x = r.x + r.width / 2, y = r.y + r.height / 2; if (seen(e) && e.contains(document.elementFromPoint(x, y))) return [x, y]; } return null; })()`).catch(() => null), same = found && json(found) === last; last = json(found); return same && found; }, 8);
    for (const type of ['mouseMoved', 'mousePressed', 'mouseReleased']) await b.send('Input.dispatchMouseEvent', {type, x: at[0], y: at[1], modifiers, ...type !== 'mouseMoved' && {button: 'left', clickCount: 1}});
  };
  const key = async (key, code = key, more = {}) => { const windowsVirtualKeyCode = {Enter: 13, Escape: 27, Tab: 9}[key]; for (const type of ['keyDown', 'keyUp']) await b.send('Input.dispatchKeyEvent', {type, key, code, windowsVirtualKeyCode, ...more, ...type === 'keyDown' && key === 'Enter' && {text: '\r'}}); };
  const back = () => b.run('void setTimeout(() => history.back())'), forward = () => b.run('void setTimeout(() => history.forward())'), reload = () => b.run('void setTimeout(() => location.reload())');
  const set = (query, value, event = 'change') => b.run(`(() => { const e = document.querySelector(${json(query)}); e.value = ${json(value)}; e.dispatchEvent(new Event('${event}', {bubbles: true})); })()`);
  const address = () => b.run('location.pathname + location.search + location.hash');
  const tabs = `all('.patch-views a').filter(seen).map(a => a.textContent + (a.getAttribute('aria-current') === 'page' && a.classList.contains('primary') ? '*' : a.getAttribute('aria-current') || a.classList.contains('primary') ? '?' : '')).join('|')`;
  const PATCHES = 'Patches*|Hosts and installed packages', HOSTS = 'Patches|Hosts and installed packages*', DETAIL = 'Patches|Return to all hosts and packages*';
  const view = async (tab, content) => { await when('the view ' + tab + ' with ' + content, `${tabs} === ${json(tab)} && !!(${content})`); };
  const listed = `all('#inventory-table tbody tr').map(r => r.cells[0].querySelector('a').textContent)`, title = `text('#inventory-content h2')`, list = `!!document.querySelector('#inventory-table tbody tr')`;
  const patches = `all('#patch-list-rows:not([inert]) tbody tr').map(r => r.querySelector('b').textContent)`, loaded = `!!document.querySelector('#patch-list-rows:not([inert])')?.firstChild`;
  const held = [], catching = (...patterns) => { b.paused = p => held.push(p); return b.send('Fetch.enable', {patterns: patterns.map(urlPattern => ({urlPattern, requestStage: 'Request'}))}); };
  const take = (what, part = '') => until(what, () => { const i = held.findIndex(p => p.request.url.includes(part)); return i >= 0 && held.splice(i, 1)[0]; });
  const go = p => b.send('Fetch.continueRequest', {requestId: p.requestId}).catch(() => {}), refuse = (p, status = 500, message = 'An internal error occurred.') => b.send('Fetch.fulfillRequest', {requestId: p.requestId, responseCode: status, responseHeaders: [{name: 'Content-Type', value: 'application/json'}], body: Buffer.from(json({message})).toString('base64')});
  const wide = () => b.send('Emulation.setDeviceMetricsOverride', {width: 1440, height: 900, deviceScaleFactor: 1, mobile: false}); await wide();
  const check = async (ids, what, work) => {
    b.changes.length = b.problems.length = held.length = 0;
    try { await work(); assert.deepEqual(b.changes, [], 'nothing but reads'); assert.deepEqual(b.problems, []); console.log(`ok   ${ids} ${what}`); }
    catch (e) { failures.push(`${ids} ${what}: ${e.message.split('\n').slice(0, 12).join(' ')} [${await address().catch(() => '?')}]`); ids.split(' ').forEach(i => failed.add(i)); console.log('FAIL ' + failures.at(-1)); }
    await b.send('Fetch.disable'); for (const p of held.splice(0)) await go(p);
    await wide();
  };
  const menu = label => point(['#sidebar nav a', label]);

  // --- Patches ---
  await check('N01', 'every address of the menu and every old name has its page', async () => {
    for (const path of ['/patches', '/patchhantering', '/inventering', '/schedules', '/scheman', '/settings', '/operations', '/package-inventory', '/vulnerabilities', '/reports']) assert.equal(await b.run(`fetch('${path}').then(async r => r.status + ' ' + /<main id="content">/.test(await r.text()))`), '200 true', path);
  });
  await check('N02 N03 N04 N44', 'Patches in the menu shows both tabs, and each leads to the other without the Dashboard', async () => {
    await b.open('/'); await menu('Patches'); await view(PATCHES, `${patches}.includes('nav-openssl')`);
    await point(['.patch-views a', 'Hosts and installed packages']); await view(HOSTS, list); assert.equal(await address(), '/patches?view=hosts');
    await point(['#inventory-table .button', 'Details']); await view(DETAIL, `/^nav-|^browser|^quiet|^pc/.test(${title})`);
    await point(['.patch-views a', 'Patches']); await view(PATCHES, loaded); assert.equal(await address(), '/patches'); assert.ok(!(await see(`text('#inventory-content')`)).includes('Last scan\n'), 'nothing of the host is left');
  });
  await check('N02', 'both tabs are there before the first answer, when it fails, and without any host', async () => {
    await b.open('/'); await catching('*/api/schedule/inventory*'); await menu('Patches'); const p = await take('the hosts are asked for', '/inventory'); assert.equal(await see(tabs), PATCHES);
    await refuse(p); await when('the page says that it failed', `/internal error/i.test(text('#inventory-alert'))`); assert.equal(await see(tabs), PATCHES); b.problems.length = 0;
    await point('#refresh-inventory'); const q = await take('the hosts are asked for again', '/inventory'); await b.send('Fetch.fulfillRequest', {requestId: q.requestId, responseCode: 200, responseHeaders: [{name: 'Content-Type', value: 'application/json'}], body: Buffer.from(json({hosts: [], snapshots: [], coverage: {}, serverTime: Date.now()})).toString('base64')});
    await view(PATCHES, loaded);
  });
  await check('N05 N17', 'a direct address, its old name and a reload show the right view', async () => {
    for (const [path, tab, content] of [['/patches?view=hosts', HOSTS, list], ['/patches?vy=hostar', HOSTS, list], ['/patches?host=' + id.alpha, DETAIL, `${title} === 'nav-alpha'`], ['/patches', PATCHES, loaded], ['/inventering?view=hosts', HOSTS, list]]) {
      await b.open(path); await view(tab, content); await reload(); await sleep(300); await view(tab, content); assert.equal(await address(), path);
    }
  });
  await check('N06 N07 N08 N23', 'each number of the Dashboard leads to what it counts', async () => {
    for (const [action, path, content] of [['clear-hosts', '/patches?view=hosts&status=clear', `${listed}.includes('nav-bravo') && !${listed}.some(n => ['nav-alpha', 'nav-charlie', 'nav-delta', 'nav-echo'].includes(n)) && document.querySelector('[data-filter=state]').value === 'No updates reported'`],
      ['hosts-with-incomplete-inventory', '/patches?view=hosts&status=incomplete', `${list} && !${listed}.some(n => ['nav-alpha', 'nav-bravo', 'nav-echo'].includes(n)) && document.querySelector('[data-filter=state]').value === 'Incomplete inventory'`],
      ['open-patches', '/patches?view=hosts&status=pending', `${listed}.includes('nav-alpha') && ${listed}.includes('nav-echo') && !${listed}.includes('nav-bravo') && document.querySelector('[data-filter=state]').value === 'Updates available'`], ['security-patches', '/patches?security=1', `${patches}.includes('nav-openssl') && !${patches}.includes('nav-curl')`],
      ['failed-hosts', '/operations?scope=Failed', `document.querySelector('#scope').value === 'Failed' && text('#rows').includes('nav-alpha') && !text('#rows').includes('nav-echo')`], ['offline', '/operations?scope=Offline', `text('#rows').includes('nav-charlie') && !text('#rows').includes('nav-alpha')`],
      ['to-verify', '/operations?scope=To%20verify', `text('#count').includes('to verify') && !!document.querySelector('.matter')`], ['restarts', '/operations?tab=restart', `document.querySelector('#scope').value === 'Restart required'`], ['overdue', '/operations?tab=overdue', `document.querySelector('#scope').value === 'Overdue'`]]) {
      await b.open('/'); if (!await see(`!!all('[data-action="${action}"]').find(seen)`) && !await when(action, `!!all('[data-action="${action}"]').find(seen)`, 6).then(() => true, () => false)) { assert.ok(['hosts-with-incomplete-inventory', 'open-patches'].includes(action), action + ' is not on the Dashboard'); await b.open(path); }
      else await point(`[data-action="${action}"]`);
      await when(action + ' leads to its list', `location.pathname + location.search === ${json(path)} && ${content}`);
    }
    await b.open('/patches?view=hosts&status=pending'); await view(HOSTS, `${listed}.includes('nav-alpha') && ${listed}.includes('nav-echo') && !${listed}.includes('nav-bravo')`);
  });
  const filtered = `document.querySelector('#inventory-query').value === 'nav-' && document.querySelector('[data-filter=site]').value === 'Nav'`;
  await check('N09 N15 N16 N18', 'the details of two hosts; Back gives the filtered list, and Return gives all hosts', async () => {
    await b.open('/patches?view=hosts'); await view(HOSTS, list); await set('#inventory-query', 'nav-', 'input'); await set('[data-filter=site]', 'Nav'); await when('the list is filtered', `${listed}.length === 5`);
    for (const [name, text] of [['alpha', 'nav-openssl'], ['bravo', 'bravo-only']]) {
      await point(`#inventory-table a[href="/patches?host=${id[name]}"]`); await view(DETAIL, `${title} === 'nav-${name}' && text('#inventory-content').includes('${name}.test')`); await set('#installed-query', text, 'input'); await when('its packages', `text('#installed-rows').includes('${text}')`); assert.equal(await address(), '/patches?host=' + id[name]);
      await back(); await view(HOSTS, `${filtered} && ${listed}.length === 5`);
    }
    await forward(); await view(DETAIL, `${title} === 'nav-bravo'`);
    await point(['.patch-views a', 'Return to all hosts and packages']); await view(HOSTS, `${listed}.length === 25 && !document.querySelector('#inventory-query').value && !document.querySelector('[data-filter=site]').value`); assert.equal(await address(), '/patches?view=hosts');
  });
  await check('N15 N18', 'Back gives the page of a long list; a new tab gets the plain address and no memory', async () => {
    await b.open('/patches?view=hosts'); await view(HOSTS, list); await set('[data-filter=site]', 'Fill'); await point(['#inventory-table button', 'Next']); await when('the second page', `/Page 2 of 2/.test(text('#inventory-table'))`); const names = await see(listed);
    await point(['#inventory-table .button', 'Details']); await view(DETAIL, `${title} === ${json(names[0])}`); await back(); await view(HOSTS, `/Page 2 of 2/.test(text('#inventory-table'))`); assert.deepEqual(await see(listed), names);
    const open = async () => (await b.send('Target.getTargets')).targetInfos.filter(t => t.type === 'page'), before = new Set((await open()).map(t => t.targetId)), href = await see(`document.querySelector('#inventory-table a.button').href`);
    await point(['#inventory-table .button', 'Details'], 2); const tab = await until('a new tab', async () => (await open()).find(t => !before.has(t.targetId) && t.url === href)); await b.send('Target.closeTarget', {targetId: tab.targetId}); assert.equal(await address(), '/patches?view=hosts');
    await b.open('/patches?view=hosts'); await view(HOSTS, `${list} && !document.querySelector('[data-filter=site]').value`); // the same address in a new entry of the history
  });
  await check('N10 N12 N08', 'Windows Update and WinGet of one host, and their reported patches', async () => {
    for (const [channel, mine, other, offer] of [['windows-update', 'Nav installed update', 'Nav App', 'Nav cumulative update'], ['winget', 'Nav App', 'Nav installed update', 'Nav App']]) {
      await b.open('/patches?host=' + id.echo); await view(DETAIL, `${title} === 'nav-echo'`); await set('#inventory-channel', channel); await when('its packages', `text('#installed-rows').includes('${mine}') && !text('#installed-rows').includes('${other}') && document.querySelector('#inventory-channel').value === '${channel}'`);
      await point(['#inventory-content a', 'View reported patches']); await view(PATCHES, `${json([offer])}.join() === ${patches}.join()`); assert.equal(await address(), `/patches?target=${id.echo}&channel=${channel}`);
      assert.deepEqual(await see(`['host', 'channel'].map(k => document.querySelector('[data-patch-filter=' + k + ']').value)`), [id.echo, channel]);
    }
  });
  await check('N11', 'a host without a report, and one that does not exist', async () => {
    await b.open('/patches?host=' + id.delta); await view(DETAIL, `${title} === 'nav-delta' && /No inventory received/.test(text('#inventory-content'))`);
    await b.open('/patches?host=' + id.gone); await view(DETAIL, `/Host not found/.test(text('#inventory-alert'))`); assert.equal(await see(`seen(document.querySelector('#refresh-inventory'))`), true); assert.ok(!(await see(`text('#content')`)).includes('nav-alpha')); assert.equal(await address(), '/patches?host=' + id.gone); b.problems.length = 0;
    await point(['.patch-views a', 'Return to all hosts and packages']); await view(HOSTS, list);
  });
  await check('N13', 'the packages of a source: open, search, pages and close', async () => {
    await b.open('/patches?host=' + id.alpha); await view(DETAIL, `${title} === 'nav-alpha'`); await point(['[data-action=open-repo]', 'View packages']); await when('the packages', `/main · noble/.test(text('.repo-package-panel h2')) && document.activeElement.classList.contains('repo-package-panel')`);
    await point(['.repo-package-panel button', 'Next']); await when('the second page', `text('#repository-package-table').includes('zeta\\t') || /Page 2 of 2/.test(text('#repository-package-table'))`); await set('#repo-query', 'a07', 'input'); await when('one', `all('#repository-package-table tbody tr').length === 1`);
    await point(['.repo-package-panel button', 'Close package list']); await when('closed, and the focus is back', `!document.querySelector('.repo-package-panel') && document.activeElement.textContent === 'View packages'`);
  });
  const shown = `(document.querySelector('#patch-dialog').open ? text('#patch-dialog h2') : '')`, state = `document.querySelector('[data-patch-filter=state]').value`;
  await check('N14 N50', 'links to reported patches, with and without a status, open their package', async () => {
    const link = extra => '/patches?' + new URLSearchParams({target: id.alpha, channel: 'linux', ...extra});
    for (const extra of [{}, {state: 'offered'}]) { await b.open(link({patch: 'nav-openssl', q: 'nav-openssl', ...extra})); await view(PATCHES, `${shown} === 'nav-openssl' && ${state} === 'offered' && !!document.querySelector('#patch-submit')`); }
    await b.open(link({q: 'curl', advisory: '1'})); await view(PATCHES, `${patches}.join() === 'nav-curl' && !document.querySelector('#patch-dialog').open`);
    await b.open(link({q: 'not-there', advisory: '1'})); await view(PATCHES, `/No update currently offered for this package/.test(text('#patch-list-rows'))`);
    await b.open('/patches?security=1&target=' + id.alpha); await view(PATCHES, `${patches}.join() === 'nav-openssl' && document.querySelector('[data-patch-filter=security]').checked`);
    await b.open('/patches?state=else'); await view(PATCHES, `${state} === 'offered'`);
  });
  await check('N49 N51', 'the link of a package that only has another version in the source leads to exactly that list', async () => {
    await b.open('/patches?host=' + id.alpha); await view(DETAIL, `${title} === 'nav-alpha'`); await set('#installed-query', 'a07-zeta', 'input'); await point(['#installed-rows a', 'a07-zeta']);
    await view(PATCHES, `${shown} === 'a07-zeta' && ${state} === 'repository'`); assert.deepEqual(await see(`[!!document.querySelector('#patch-submit'), all('[name=patch-host]').map(x => x.value + x.disabled).join()]`), [false, id.alpha + 'true'], 'nothing of it can be installed'); assert.match(await see(`text('#patch-dialog')`), /nav-alpha/);
    await key('Escape'); await back(); await view(DETAIL, `${title} === 'nav-alpha'`); await set('#installed-query', 'nav-openssl', 'input'); await point(['#installed-rows a', 'nav-openssl']); await view(PATCHES, `${shown} === 'nav-openssl' && ${state} === 'offered'`);
  });
  await check('N51', 'the exact package is on a later page of its search: no wrong claim, no other package, and it can be found', async () => {
    await b.open('/patches?host=' + id.alpha); await view(DETAIL, `${title} === 'nav-alpha'`); await set('#installed-query', 'zeta', 'input'); await until('the last page', async () => await see(`all('#installed-rows a').some(a => a.textContent === 'zeta')`) || (await point(['#installed-rows button', 'Next']), false)); await point(['#installed-rows a', 'zeta']);
    await view(PATCHES, `${patches}.length === 40`); await sleep(300); const said = await see(`text('#patch-list-status')`); assert.ok(!/no longer available/.test(said) && /zeta is not on this page/.test(said), said); assert.equal(await see(shown), '');
    await point(['#patch-list-rows button', 'Next']); await when('the last of them', `${patches}.at(-1) === 'zeta'`); await point('#patch-list-rows tr:last-child [data-patch-action=targets]'); await when('its hosts', `${shown} === 'zeta' && text('#patch-dialog').includes('nav-alpha')`);
  });
  await check('N52 N54', 'a deleted host or an unknown channel in a link never becomes all hosts or channels', async () => {
    for (const [query, keyName, value] of [[{target: id.gone}, 'host', id.gone], [{target: id.alpha, channel: 'other'}, 'channel', 'other']]) {
      await b.open('/patches?' + new URLSearchParams(query)); b.requests.length = 0; await reload(); await sleep(300); await view(PATCHES, loaded); assert.deepEqual(await see(patches), [], keyName); assert.deepEqual(await see(`(s => [s.value, s.selectedOptions[0].text])(document.querySelector('[data-patch-filter=${keyName}]'))`), [value, 'Unavailable ' + {host: 'host', channel: 'agent channel'}[keyName]]);
      for (const url of b.requests.filter(u => u.startsWith('/api/schedule/patches?'))) assert.equal(new URLSearchParams(url.split('?')[1]).get(keyName), value, url);
      await set(`[data-patch-filter=${keyName}]`, ''); await when('all of them, when they are chosen', `${patches}.length > 0`);
    }
  });
  await check('N19 N20 N21', 'a slow, a failed and a late answer never show another host as this one', async () => {
    await b.open('/patches?host=' + id.alpha); await view(DETAIL, `${title} === 'nav-alpha'`); await catching('*/api/schedule/inventory*');
    await point(['.patch-views a', 'Return to all hosts and packages']); await go(await take('the list', '/inventory')); await view(HOSTS, list); await set('#inventory-query', 'nav-bravo', 'input'); await point(['#inventory-table .button', 'Details']);
    let p = await take('the details', 'host=' + id.bravo); await sleep(200); let now = await see(`text('#inventory-content')`); assert.ok(!/nav-alpha|nav-bravo|Queue inventory scan/.test(now), 'nothing old while it loads: ' + now.slice(-120)); assert.equal(await see(tabs), DETAIL);
    await refuse(p); await when('the failure', `/internal error/i.test(text('#inventory-alert'))`); now = await see(`text('#content')`); assert.ok(!/nav-alpha|Hosts\n|Page 1|0 updates|Install all updates/.test(now), now.slice(0, 200)); b.problems.length = 0;
    await point('#refresh-inventory'); await go(await take('again', 'host=' + id.bravo)); await view(DETAIL, `${title} === 'nav-bravo' && !text('#inventory-alert')`);
    // A refresh of the same host that fails keeps what is there and says so.
    await point('#refresh-inventory'); await refuse(await take('once more', 'host=' + id.bravo)); await when('marked as earlier', `/internal error.*loaded earlier/i.test(text('#inventory-alert'))`); assert.equal(await see(title), 'nav-bravo'); b.problems.length = 0;
    // Back before the answer, and the answer after it.
    await point(['.patch-views a', 'Return to all hosts and packages']); await go(await take('the list', '/inventory')); await view(HOSTS, list); await set('#inventory-query', 'nav-alpha', 'input'); await point(['#inventory-table .button', 'Details']); p = await take('the details', 'host=' + id.alpha);
    await back(); const q = await take('the list again', '/inventory'); await go(p); await sleep(300); assert.ok(!(await see(`text('#inventory-content')`)).includes('alpha.test')); await go(q); await view(HOSTS, list); await forward(); await go(await take('the details again', 'host=' + id.alpha)); await view(DETAIL, `${title} === 'nav-alpha'`);
  });
  await check('N22', 'the refresh in the background keeps the filter and the channel', async () => {
    await b.open('/patches?view=hosts'); await view(HOSTS, list); await set('[data-filter=site]', 'Nav'); await b.run('document.activeElement.blur()'); b.requests.length = 0; await until('a refresh', () => b.requests.some(u => u.startsWith('/api/schedule/inventory')), 25); await sleep(300); assert.equal(await see(`${listed}.length`), 5);
    await b.open('/patches?host=' + id.echo); await view(DETAIL, `${title} === 'nav-echo'`); await set('#inventory-channel', 'winget'); await b.run('document.activeElement.blur()'); b.requests.length = 0; await until('a refresh', () => b.requests.some(u => u.startsWith('/api/schedule/inventory')), 25); await sleep(300); assert.ok(await see(`document.querySelector('#inventory-channel').value === 'winget' && text('#installed-rows').includes('Nav App')`));
  });

  await check('scan', 'Queue inventory scan says that it is queued, that it was asked for again, and why it failed', async () => {
    await b.open('/patches?host=' + id.echo); await view(DETAIL, `${title} === 'nav-echo'`); await set('#inventory-channel', 'winget');
    await point(['#inventory-content button', 'Queue inventory scan']); await when('it is queued', `text('#inventory-alert') === 'Inventory scan queued for WinGet. The agent will run it on its next contact.' && document.querySelector('#inventory-channel').value === 'winget'`);
    await point(['#inventory-content button', 'Queue inventory scan again']); await when('it is asked for again', `text('#inventory-alert') === 'Inventory scan request refreshed for WinGet. The agent will run it on its next contact.'`);
    assert.deepEqual(b.changes, Array(2).fill('POST /api/schedule/inventory/rescan')); assert.deepEqual(db.prepare('SELECT channel FROM runner_inventory WHERE host=? AND scan_requested IS NOT NULL').all(id.echo).map(r => r.channel), ['winget']);
    await catching('*/api/schedule/inventory/rescan*'); await point(['#inventory-content button', 'Queue inventory scan again']); await refuse(await take('the request', '/rescan'), 409, 'Not now.'); await when('the reason, and another try', `text('#inventory-alert') === 'Not now.' && all('#inventory-content [data-action=request-scan]').every(x => !x.disabled)`);
    b.problems.length = b.changes.length = 0;
  });

  // --- Operations and Settings ---
  const current = `all('.subnav a').filter(a => a.getAttribute('aria-current') === 'page' && a.classList.contains('primary')).map(a => a.textContent).join()`, active = `all('#sidebar nav [aria-current=page]').map(a => a.textContent).join()`;
  await check('N24 N25', 'every tab of Operations and Settings says which one it is; an unknown one is the first', async () => {
    for (const label of ['Needs attention', 'Pending restarts', 'Patch compliance', 'Job history', 'Rollout status', 'Health']) { if (label === 'Needs attention') { await b.open('/'); await menu('Operations'); } await point(['.subnav a', label]); await when(label + ' is the one', `${current} === ${json(label)} && ${active} === 'Operations' && all('.subnav a').filter(seen).length === 6`); }
    await b.open('/operations?tab=nothing'); await when('Health', `${current} === 'Health' && !!document.querySelector('#rows tbody tr')`);
    const sections = ['General', 'Agents', 'Patch policies', 'Maintenance windows', 'Notifications', 'Integrations', 'Backup'], chosen = `all('#tabs button').filter(x => x.getAttribute('aria-pressed') === 'true' && x.classList.contains('primary')).map(x => x.textContent).join()`;
    await b.open('/settings?tab=nothing'); await when('General', `${chosen} === 'General' && seen(document.querySelector('#general'))`);
    for (const label of sections) { await point(['#tabs button', label]); await when(label, `${chosen} === ${json(label)}`); await reload(); await sleep(300); await when(label + ' after a reload', `${chosen} === ${json(label)}`); }
  });
  await check('N26 N54', 'a chosen card stays after Refresh, and a new link wins over it', async () => {
    await b.open('/operations?scope=Failed'); await when('failed', `text('#rows').includes('nav-alpha')`); await point('#cards [data-scope="Healthy"]'); await set('#term', 'nav-echo', 'input'); await point('#refresh'); await sleep(500); assert.deepEqual(await see(`[document.querySelector('#scope').value, document.querySelector('#term').value]`), ['Healthy', 'nav-echo']);
    await b.run(`void setTimeout(() => location.assign('/operations?scope=Offline&host=${id.charlie}'))`); await when('the new link', `document.querySelector('#scope')?.value === 'Offline' && !document.querySelector('#term').value && text('#rows').includes('nav-charlie')`); await set('#health-host', ''); await when('all hosts, when they are chosen', `!location.search.includes('host=')`);
    await b.open('/operations?host=' + id.gone); await when('no other host', `document.querySelector('#health-host')?.selectedOptions[0].text === 'Unavailable host' && !all('#rows tbody tr').length`);
  });
  await check('N27 N28 N29 N37 N42', 'a link to one result of one host, and what became of a reviewed one', async () => {
    for (const name of ['alpha', 'bravo']) { await b.open('/operations?' + new URLSearchParams({scope: 'To verify', host: id[name], run: both})); await when('the entry', `document.activeElement.dataset?.run === ${json(both)} && document.activeElement.dataset.host === ${json(id[name])}`); assert.equal(await see(`all('.matter').every(m => m.dataset.host === ${json(id[name])})`), true); }
    await b.open('/operations?scope=To+verify&host=' + id.bravo); await when('the first fifty', `all('.matter').length === 50`); await point(['#rows button', 'Show more']); await when('all', `all('.matter').length === 56`);
    await b.open('/operations?' + new URLSearchParams({scope: 'To verify', host: id.alpha, run: crypto.randomUUID()})); await when('it is gone', `/not on the list any more/.test(text('#notice'))`); await point(['#notice a', 'Job history']); await when('its history', `${current} === 'Job history' && document.querySelector('#jobs [name=host]')?.value === ${json(id.alpha)} && all('.job-row').length === 1`); await point('.job-row summary'); await when('its details', `/Ended/.test(text('.job-row'))`);
    await b.open('/operations?tab=jobs&host=' + id.alpha); await when('its jobs', `all('.job-row').length === 2 && !text('#job-rows').includes('nav-bravo')`);
  });
  await check('N53', 'the history of a deleted host is its own, and an unknown one has none', async () => {
    const some = crypto.randomUUID();
    for (const [host, count] of [[id.gone, 1], [some, 0]]) {
      await b.open('/operations?tab=jobs&host=' + host); await when('the answer', `/job|No jobs match/.test(text('#job-note'))`); assert.deepEqual(await see(`[all('.job-row').length, document.querySelector('#jobs [name=host]').value, document.querySelector('#jobs [name=host]').selectedOptions[0].text]`), [count, host, 'Unavailable host']); assert.equal(await address(), '/operations?tab=jobs&host=' + host);
      await set('#jobs [name=channel]', 'linux'); await point(['#jobs button', 'Apply filters']); await when('the host stays', `location.search.includes('channel=linux') && location.search.includes(${json(host)}) && all('.job-row').length === ${count}`);
    }
    await set('#jobs [name=host]', ''); await point(['#jobs button', 'Apply filters']); await when('all hosts, when they are chosen', `!location.search.includes('host=') && all('.job-row').length > 2`);
  });

  // --- The pages behind "#" ---
  const card = `(document.querySelector('#dialog')?.open ? text('#dialog-title') : '')`, cards = `all('#content .panel tbody tr, #content .host-row').filter(seen).length`;
  await check('N30 N31', 'host inventory: the card of an address, its parts, and no card of another page', async () => {
    await b.open('/?host=' + id.alpha + '#hosts'); await when('the card', `${card} === 'nav-alpha'`); for (const label of ['Properties', 'Overview']) { await point(['.host-card-tabs button', label]); await when(label, `all('.host-card-tabs [aria-pressed=true]').map(x => x.textContent).join() === ${json(label)}`); } await when('its links', `all('.card-links a').filter(seen).length === 7`);
    await point(['.card-links a', 'Job history']); await when('its history', `location.pathname === '/operations' && all('.job-row').length === 2`); await back(); await when('the card again', `${card} === 'nav-alpha'`);
    await point('#dialog [aria-label=Close]'); await when('closed, and the address is of what is shown', `!${card} && location.pathname + location.search + location.hash === '/#hosts'`); await reload(); await sleep(300); await when('the list', `text('#content h1') === 'Host inventory' && text('#content').includes('nav-')`); await sleep(500); assert.equal(await see(card), '');
    await menu('Overview'); await menu('Host inventory'); await set('#host-search', 'nav-bravo', 'input'); await point(['#content tbody button, #content tbody a', 'nav-bravo']); await when('its card', `${card} === 'nav-bravo'`); await back(); await when('the Dashboard without the card', `location.hash === '#overview' && !${card}`);
    await forward(); await when('the list', `location.hash === '#hosts' && text('#content h1') === 'Host inventory'`);
  });
  await check('N32 N40 N54 N55', 'a plain menu entry leads to the plain page, also from the same page for one host', async () => {
    const agents = `all('#content tbody tr').map(r => r.innerText.trim().split(/\\s/)[0]).filter(x => x.startsWith('nav-'))`;
    await b.open('/?host=' + id.alpha + '#agents'); await when('one host', `${agents}.join() === 'nav-alpha'`); await menu('Agent management'); await when('all hosts', `${agents}.length > 1`); assert.equal(await address(), '/#agents'); await reload(); await sleep(300); await when('all hosts', `${agents}.length > 1`);
    await back(); await when('the one host again', `location.search.includes('host=') && ${agents}.join() === 'nav-alpha'`);
    await b.open('/#issues'); await when('the old name', `text('#content h1') === 'Agent management' && ${active} === 'Agent management'`);
    await b.open('/?history=2#history'); await when('one kind', `all('.subnav button.primary').map(x => x.textContent).join() === 'Host changes'`); await menu('Change history'); await when('all kinds', `all('.subnav button.primary').map(x => x.textContent).join() === 'All changes'`); assert.equal(await address(), '/#history');
    for (const label of ['Package changes', 'Host changes', 'Administrative changes', 'Security audit', 'All changes']) { await point(['.subnav button', label]); await when(label, `all('.subnav button.primary').map(x => x.textContent).join() === ${json(label)}`); await reload(); await sleep(300); await when(label + ' after a reload', `all('.subnav button.primary').map(x => x.textContent).join() === ${json(label)}`); }
  });

  // --- The other lists ---
  await check('N33 N34', 'package inventory: one host, search, scope, and Clear filters', async () => {
    const found = `all('#inventory-list tbody tr').map(r => r.cells[0].firstChild.textContent)`;
    await b.open('/package-inventory?host=' + id.echo); await when('its packages', `${found}.includes('Nav App') || ${found}.length > 0`); assert.equal(await see(`all('#inventory-list tbody tr').every(r => r.cells[2].innerText === 'nav-echo')`), true);
    await b.open('/package-inventory'); await when('all', `${found}.length > 1`); await set('#inventory-query', 'bravo-only', 'input'); await when('one', `${found}.join() === 'bravo-only' && location.search === '?q=bravo-only'`); await reload(); await sleep(300); await when('the same', `${found}.join() === 'bravo-only'`); await point(['#inventory-list button', 'Show hosts']); await when('its hosts', `text('#package-hosts-results').includes('nav-bravo')`); await key('Escape'); await point(['#inventory-filters button', 'Clear filters']); await when('all', `${found}.length > 1 && !location.search`);
    await point(['#inventory-list button', 'Next']); await when('the second page', `/Showing 51/.test(text('#inventory-status'))`); await b.open('/package-inventory?scope=portable'); await when('an old scope', `${found}.length > 1`);
    await b.open('/package-inventory?host=' + id.gone); await when('an answer', `!!text('#inventory-status')`); assert.deepEqual(await see(`[${found}.length, location.search, document.querySelector('#inventory-filters [aria-label=Host]').selectedOptions[0]?.text]`), [0, '?host=' + id.gone, 'Unavailable host']); b.problems.length = 0; // the scans of a host that is not there
  });
  await check('N35 N36 N38', 'vulnerabilities, and schedules with and without what the address names', async () => {
    await b.open('/vulnerabilities'); await when('the hosts', `text('#scan-content').includes('nav-alpha') && !text('#scan-content').includes('nav-echo')`); await b.open('/vulnerabilities?host=' + id.alpha); await when('one host', `all('#scan-content h2').some(h => h.textContent === 'nav-alpha')`);
    await b.open('/vulnerabilities?host=' + id.echo); await when('Windows is in the package inventory', `location.pathname === '/package-inventory' && location.search.includes(${json(id.echo)}) && ${active} === 'Package inventory'`); await sleep(500); assert.equal(await b.run('location.pathname'), '/package-inventory');
    await b.open('/schedules'); await when('the schedule', `text('#schedule-content').includes('Nav schedule')`); await b.open('/schedules?host=' + id.bravo); await when('not of this host', `document.querySelector('.schedule-filters [name=host]')?.value === ${json(id.bravo)} && !text('#schedule-content').includes('Nav schedule')`);
    await b.open('/schedules?edit=' + plan.id); await when('its form', `document.querySelector('#schedule-dialog').open && document.querySelector('#schedule-dialog [name=name]').value === 'Nav schedule'`); await key('Escape');
    await b.open('/schedules?reboot=' + id.alpha); await when('a form for the restart of that host', `document.querySelector('#schedule-dialog').open && document.querySelector('#schedule-dialog [name=action]').value === 'reboot'`); assert.equal(await see(`all('#schedule-dialog [name=target]:checked').map(x => x.value).join()`), id.alpha);
    await b.open('/schedules?reboot=' + id.gone); await when('a clear answer', `/unavailable/i.test(document.body.innerText) && !document.querySelector('#schedule-dialog').open`); await b.open('/schedules?host=' + id.gone); await when('no other host', `document.querySelector('.schedule-filters [name=host]')?.selectedOptions[0]?.text === 'Unavailable host' && !text('#schedule-content').includes('Nav schedule')`);
    await b.open('/vulnerabilities?host=' + id.gone); await when('a clear answer', `/Host not found/.test(text('#message'))`); b.problems.length = 0; await b.open('/schedules?edit=' + id.gone); await when('a clear answer', `/not|unavailable/i.test(document.body.innerText) && !document.querySelector('#schedule-dialog').open`); b.problems.length = 0;
  });
  await check('N39 N43', 'reports, and the search from any page', async () => {
    await b.open('/'); await menu('Reports'); await when('the reports', `text('#content h1') === 'Reports' && !!document.querySelector('#content form, #content table, #content button')`); await back(); await when('back', `text('#content h1') === 'Overview'`);
    const hits = `all('dialog[open] .search-hit').map(a => a.textContent)`, search = async q => { await point('[data-global-search]'); await set('dialog[open] input[type=search]', q, 'input'); await point(['dialog[open] button', 'Search']); await when('an answer', `!/Searching/.test(text('dialog[open]')) && !!document.querySelector('dialog[open] .search-hit')`); };
    await b.open('/patches'); await view(PATCHES, loaded); await search('nav-bravo'); await point(['dialog[open] .search-hit', 'nav-bravo']); await when('its card', `${card} === 'nav-bravo'`);
    await b.open('/reports'); await when('the page', `!!document.querySelector('[data-global-search]')`); await search('bravo-only'); await point(['dialog[open] .search-hit', 'nav-bravo · bravo-only · 1']); await when('the package', `location.pathname === '/package-inventory' && text('#inventory-list').includes('bravo-only')`);
    await search('nothing-like-this'); assert.deepEqual(await see(hits), ['All matching packages']); await point(['dialog[open] button', 'Close']); await when('closed', `!document.querySelector('dialog[open]')`);
  });
  await check('N41', 'an unsaved setting is not thrown away by Refresh', async () => {
    await b.open('/settings?tab=backup'); await when('the form', `seen(document.querySelector('#policy [name=keep]'))`); const before = await see(`document.querySelector('#policy [name=keep]').value`); await b.run('window.confirm = () => { window.asked = true; return false; }'); await set('#policy [name=keep]', String(Number(before) + 1), 'input'); await point('#refresh'); await sleep(300);
    assert.deepEqual(await see(`[window.asked, document.querySelector('#policy [name=keep]').value]`), [true, String(Number(before) + 1)]); await b.run(`window.confirm = () => true`); await point('#refresh'); await when('the saved one', `document.querySelector('#policy [name=keep]').value === ${json(before)}`);
  });
  await check('N44 N45', 'every entry of the menu with the keyboard, and on a small screen in both colours', async () => {
    const entries = [['Overview', 'Overview'], ['Host inventory', 'Host inventory'], ['Agent management', 'Agent management'], ['Package inventory', 'Package inventory'], ['Patches', 'Patch management'], ['Vulnerabilities', 'Vulnerabilities'], ['Scheduling', 'Scheduling'], ['Operations', 'Operations'], ['Reports', 'Reports'], ['Change history', 'Change history'], ['Settings', 'Settings']];
    await b.open('/'); await when('the menu', `all('#sidebar nav a').length === 11`); const names = {};
    for (const [label] of entries) { await sleep(500); await b.run(`[...document.querySelectorAll('#sidebar nav a')].find(a => a.textContent === ${json(label)}).focus()`); assert.ok(await see(`getComputedStyle(document.activeElement).outlineStyle !== 'none' || getComputedStyle(document.activeElement).boxShadow !== 'none'`), 'the focus of ' + label + ' is visible'); await key('Enter'); await when(label, `${active} === ${json(label)} && !!text('#content h1') && !document.querySelector('#content [role=alert]')`); names[label] = await see(`text('#content h1')`); }
    assert.equal(new Set(Object.values(names)).size, 11, json(names));
    for (const theme of ['light', 'dark']) {
      await b.send('Emulation.setDeviceMetricsOverride', {width: 360, height: 740, deviceScaleFactor: 1, mobile: true}); await b.open('/'); await b.run(`document.documentElement.dataset.theme = '${theme}'`); await when('the button of the menu', `seen(document.querySelector('[data-menu-toggle]'))`);
      await point('[data-menu-toggle]'); await sleep(400); await menu('Patches'); await view(PATCHES, loaded); await b.run(`document.documentElement.dataset.theme = '${theme}'`); assert.ok(await see(`all('.patch-views a').every(seen) && document.documentElement.scrollWidth <= innerWidth`), 'both tabs fit: ' + theme);
      await b.run(`document.querySelector('#package-host-view').focus()`); await key('Enter'); await view(HOSTS, list); await b.open('/operations'); await when('its tabs', `all('.subnav a').length === 6 && all('.subnav a').every(seen)`);
    }
  });
  await check('N46 N42', 'the same ways with the sample data, which cannot be changed', async () => {
    await b.open('/'); await b.run('localStorage.setItem("patchplan-mode", "demo")');
    try {
      await b.open('/'); await menu('Patches'); await view(PATCHES, loaded); await point(['.patch-views a', 'Hosts and installed packages']); await view(HOSTS, list); const name = (await see(listed))[0]; await point(['#inventory-table .button', 'Details']); await view(DETAIL, `${title} === ${json(name)}`); assert.equal(await see(`all('[data-action=request-scan], [data-action=install-all]').length`), 0);
      await back(); await view(HOSTS, list); await point(['.patch-views a', 'Patches']); await view(PATCHES, loaded); await menu('Operations'); await when('its tabs', `${current} === 'Health' && all('.subnav a').filter(seen).length === 6`); await b.open('/settings'); await when('no form', `!seen(document.querySelector('#policy'))`);
    } finally { await b.run('localStorage.setItem("patchplan-mode", "live")'); }
  });
  await check('N47', 'without a session every page leads to the sign-in, which knows the way back', async () => {
    for (const path of ['/patches?view=hosts&status=clear', '/patches?host=' + id.alpha, '/operations?tab=jobs&host=' + id.gone]) assert.equal(await b.run(`fetch(${json(path)}, {credentials: 'omit', redirect: 'manual'}).then(r => r.type)`), 'opaqueredirect', path);
    for (const [path, after] of [['/patches?view=hosts&status=clear', '/patches?view=hosts&status=clear'], ['/operations?tab=jobs&host=' + id.gone, '/operations?tab=jobs&host=' + id.gone], ['/#hosts', '/#overview']]) { // the browser never sends what is behind "#"
      await b.open(path); await sleep(500); await b.send('Network.clearBrowserCookies'); if (path.startsWith('/patches')) { await point('#refresh-inventory'); await when('the page says so', `/sign in|session|earlier/i.test(text('#inventory-alert'))`); }
      await b.open(path); await when('the sign-in', `location.pathname === '/login' && !!document.forms[0]`); await login(); await when('the page again', `location.pathname !== '/login' && !!document.querySelector('#sidebar nav a')`); await sleep(300); assert.ok([after, after.replace('/#overview', '/')].includes(await address()), path + ' ' + await address());
    }
    b.problems.length = 0; assert.ok(b.changes.every(c => c === 'POST /login'), json(b.changes)); b.changes.length = 0;
  });
  await consistency({b, until, db, id, agent, contact, enroll, post, past, check, see, when, point, key, set, reload, catching, take, go, refuse, held, search: `all('dialog[open] .search-hit').map(a => a.textContent)`});
  db.close(); await b.send('Emulation.clearDeviceMetricsOverride');
  if (failures.length) assert.fail(failures.length + ' of the navigation checks failed:\n' + failures.join('\n'));
  console.log('PASS: the navigation, with real clicks, Back and Forward, slow, failed and late answers, and nothing but reads');
}
