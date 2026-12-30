// H-15 / N-12: static frontend safety checks for Patchplan Home.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, readdirSync} from 'node:fs';

const root = new URL('../', import.meta.url);
const read = path => readFileSync(new URL(path, root), 'utf8');
const scripts = readdirSync(new URL('public/', root)).filter(name => name.endsWith('.js'));

test('app pages carry a CSP without inline script and with object/base restrictions', async () => {
  const source = read('worker/index.js');
  const worker = (await import('data:text/javascript,' + encodeURIComponent(
    'const assets={"/":{type:"text/html; charset=utf-8",body:"<body></body>"}};\n' + source))).default;
  const response = await worker.fetch(new Request('https://pp.test/'), {});
  const csp = response.headers.get('Content-Security-Policy');
  const directives = new Map(csp.split(';').map(part => part.trim().split(/\s+/)).map(([name, ...values]) => [name, values]));
  assert.deepEqual(directives.get('default-src'), ["'self'"]);
  assert.equal(directives.has('script-src'), false, 'scripts fall back to self only');
  assert.deepEqual(directives.get('object-src'), ["'none'"]);
  assert.deepEqual(directives.get('base-uri'), ["'none'"]);
  assert.deepEqual(directives.get('form-action'), ["'self'"]);
  assert.equal(response.headers.get('X-Content-Type-Options'), 'nosniff');
  assert.equal(response.headers.get('Cross-Origin-Opener-Policy'), 'same-origin');
  assert.equal((await worker.fetch(new Request('https://pp.test/missing'), {})).headers.get('Content-Security-Policy'), csp);
});

test('HTML pages load scripts only from files (CSP-compatible)', () => {
  for (const name of readdirSync(new URL('public/', root)).filter(n => n.endsWith('.html'))) {
    const html = read('public/' + name);
    for (const tag of html.match(/<script\b[^>]*>[\s\S]*?<\/script>/gi) ?? []) {
      assert.match(tag, /\bsrc="\/[^"]+"/, name + ': inline script ' + tag.slice(0, 60));
      assert.match(tag, /><\/script>$/, name + ': script with inline body');
    }
    assert.doesNotMatch(html, /\son[a-z]+\s*=/i, name + ': inline event handler');
  }
});

test('frontend has no dynamic code evaluation and no Enterprise paths', () => {
  for (const name of scripts) {
    const source = read('public/' + name);
    assert.doesNotMatch(source, /\beval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*['"`]/, name);
    assert.doesNotMatch(source, /enterprise|certificatePreparation|agent-check/i, name);
  }
});

test('agent-reported free text is escaped before it reaches HTML', () => {
  // Fields that an agent or a compromised agent token can set.
  const app = read('public/app.js'), schedules = read('public/scheman.js');
  for (const field of ['report.installed', 'report.packageOutput', 'runner.agent_version'])
    assert.match(app, new RegExp('esc\\(' + field.replace('.', '\\.') + '[\\s|)]'), field);
  for (const field of ['r.report.installed', 'r.report.packageOutput'])
    assert.match(schedules, new RegExp('e\\(' + field.replaceAll('.', '\\.') + '\\)'), field);
  assert.match(schedules, /e\('Late agent result kept as evidence only: '\+r\.lateReport\.state/);
});

test('web cache version and compose image tag follow the server version', () => {
  const {version} = JSON.parse(read('package.json'));
  for (const name of readdirSync(new URL('public/', root)).filter(n => /\.(js|html)$/.test(n))) {
    for (const [, found] of read('public/' + name).matchAll(/\?v=([0-9.]+)/g)) assert.equal(found, version, name);
  }
  assert.match(read('compose.yaml'), new RegExp('image: patchplan-home:' + version.replaceAll('.', '\\.') + '\\n'));
});
