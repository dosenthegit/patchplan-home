"""Exercise the actual hook against a disposable index, never a remote."""
from pathlib import Path
import json
import os
import re
import subprocess
import sys
import tempfile


def run(*args, ok=True):
    p = subprocess.run(args, cwd=root, env=env, capture_output=True, text=True)
    if (p.returncode == 0) != ok:
        raise RuntimeError(str(args) + p.stdout + p.stderr)
    return p.stdout.strip()


def docs(mode, **kwargs):
    return run(sys.executable, '-I', 'scripts/docs-sync.py', mode, **kwargs)


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1')
    for k in ('GIT_INDEX_FILE', 'GIT_DIR', 'GIT_WORK_TREE'):
        env.pop(k, None)
    subprocess.run(['git', 'checkout-index', '--all', '--prefix=' + tmp + '/'], check=True)
    run('git', 'init', '-q')
    run('git', 'config', 'user.name', 'Fixture')
    run('git', 'config', 'user.email', 'test@example.invalid')
    run('git', 'add', '-f', '.')
    docs('check')
    docs('install')
    docs('install')
    run('git', 'commit', '-qm', 'baseline')
    state = root / 'docs/PUBLICATION.md'
    history = root / 'release/published-packages.json'
    before = state.read_bytes(), history.read_bytes()
    package = root / 'package.json'
    data = json.loads(package.read_text())
    a, b, c = data['version'].split('.')
    data['version'] = f'{a}.{b}.{int(c)+1}'
    data['components']['windows'] = '8.7.6'
    package.write_text(json.dumps(data))
    run('git', 'add', 'package.json')
    docs('check', ok=False)
    readme = root / 'README.md'
    previous = readme.read_bytes()
    readme.write_bytes(previous + b'private draft')
    docs('hook', ok=False)
    assert readme.read_bytes() == previous + b'private draft'
    readme.write_bytes(previous)
    package.write_text('unstaged')
    run('git', 'commit', '-qm', 'version change')
    assert package.read_text() == 'unstaged'
    assert 'Windows 8.7.6' in (root / 'docs/COMPATIBILITY.md').read_text()
    assert '## ' + data['version'] + ' — not published yet' in (root / 'CHANGELOG.md').read_text()
    assert before == (state.read_bytes(), history.read_bytes())
    docs('check')
    docs('hook')
    assert run('git', 'diff', '--cached', '--name-only') == ''
    # Render a synthetic publication in the disposable repository. No production key or network.
    run('git', 'restore', 'package.json')
    base = run('git', 'rev-parse', 'HEAD')
    publication = """
from pathlib import Path
import runpy, json
d = runpy.run_path('scripts/docs-sync.py')
pkg = json.loads(d['read']('package.json'))
path = Path(d['LEDGER'])
history = json.loads(path.read_text())
index = next((e['releaseIndexSha256'] for e in history['releases'] if e['packages'] == pkg['agentVersion']), 'a'*64)
entry = dict(product=pkg['version'], packages=pkg['agentVersion'], releaseIndexSha256=index,
             commit=d['git']('rev-parse', 'HEAD').decode().strip())
history['releases'].append(entry)
receipt = dict(ledgerEntry=entry, publishedAt='2030-01-02T03:04:05Z',
               repository='example/patchplan-home', manifestDigest='sha256:' + 'b'*64)
path.write_text(json.dumps(history))
for name, text in d['render'](receipt, history['releases']).items():
    Path(name).write_text(text)
"""
    run(sys.executable, '-I', '-c', publication)
    run('git', 'add', '-u')
    run(sys.executable, '-I', 'scripts/docs-sync.py', 'check', base)
    assert '2030-01-02' in readme.read_text() and 'sha256:' + 'b'*64 in readme.read_text()
    run('git', 'commit', '-qm', 'published')
    published = run('git', 'rev-parse', 'HEAD')
    state.write_text(state.read_text().replace('2030-01-02', '2030-01-03'))
    run('git', 'add', str(state))
    run(sys.executable, '-I', 'scripts/docs-sync.py', 'check', published, ok=False)
    run('git', 'restore', '--staged', '--worktree', str(state))
    # A change of the source alone, as Dependabot proposes it, leaves the documentation right.
    log = root / 'CHANGELOG.md'
    for name, old, new in (('Dockerfile', 'FROM python:', '# base image\nFROM python:'), ('server.mjs', '', '// example change\n'),
                           ('package.json', '"pdf-lib": "^', '"pdf-lib": "^9')):
        path = root / name
        path.write_text(path.read_text().replace(old, new, 1))
        run('git', 'add', name)
        run(sys.executable, '-I', 'scripts/docs-sync.py', 'check', published)
        docs('hook')
    assert set(run('git', 'diff', '--cached', '--name-only').split()) == {'Dockerfile', 'server.mjs', 'package.json'}
    # Notes for the next version stay as they are until it gets its number. Then they become its section.
    log.write_text(log.read_text().replace('# Changelog\n\n', '# Changelog\n\n## Unreleased\n\n- A note.\n\n', 1))
    run('git', 'add', 'CHANGELOG.md')
    docs('check', ok=False)  # RELEASE-NOTES.md shows them too
    docs('hook')
    docs('check')
    text = log.read_text()
    assert text.startswith('# Changelog\n\n## Unreleased\n\n- A note.\n\n## ' + data['version'] + ' — 2030-01-02\n')
    a, b, c = data['version'].split('.')
    number = f'{a}.{b}.{int(c)+1}'
    package.write_text(package.read_text().replace('"version": "' + data['version'] + '"', '"version": "' + number + '"', 1))
    run('git', 'add', 'package.json')
    docs('check', ok=False)
    docs('hook')
    text = log.read_text()
    section = text.split('\n## ', 2)[1]
    assert section.startswith(number + ' — not published yet\n') and '- A note.' in section and 'Unreleased' not in text
    assert 'Changed source components' not in section and text.count('## ' + data['version'] + ' — ') == 1
    # The release itself says what has changed, from the files and not from a text that somebody has to keep up.
    env['GITHUB_REPOSITORY'] = 'example/patchplan-home'
    notes = docs('notes')
    assert '- A note.' in notes and re.search('^Changed source components since the previous publication: .*release-identity.*server-', notes, re.M)
    print('PASS: simulated publication, same-version edit refused, source changes without documentation, notes before a version')
    history.write_text('{}')
    run('git', 'add', str(history))
    docs('ledger', ok=False)
    hook = root / '.git/hooks/pre-commit'
    hook.write_text('existing')
    docs('install', ok=False)
    assert hook.read_text() == 'existing'
    print('PASS: versions, stale docs, staged snapshot, hook conflicts, idempotence, unchanged publication and invalid ledger')
