"""Generate documentation from the Git index. Only the publisher advances PUBLICATION.md."""
from pathlib import Path
import datetime
import hashlib
import json
import os
import re
import runpy
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
G = runpy.run_path(str(ROOT / 'scripts/release-gate.py'))
LEDGER = G['LEDGER']
PUBLIC = 'docs/PUBLICATION.md'
NOTES = 'docs/RELEASE-NOTES.md'
VERSION = r'[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def git(*args, **kw):
    return subprocess.check_output(['git', *args], cwd=ROOT, **kw)


def read(path):
    return git('show', ':' + path).decode()


def fingerprint(folder=ROOT):
    # Object IDs give stable results on Windows and on shallow checkouts.
    rules = json.loads(read('release/risk-policy.json'))['components']
    groups = {}
    for line in subprocess.check_output(['git', 'ls-files', '-sz'], cwd=folder).split(b'\0'):
        if not line:
            continue
        info, path = line.decode().split('\t', 1)
        require(info.endswith(' 0'), 'Resolve index conflicts first')
        ids = [r['id'] for r in rules if any(re.fullmatch(p, path) for p in r['paths'])]
        for name in ids or ['other']:
            if name not in ('documentation', 'ledger'):
                groups.setdefault(name, hashlib.sha256()).update(line + b'\0')
    return {k: v.hexdigest() for k, v in groups.items()}


def snapshot(data):
    return ('# Publication record\n\nLast published image and source component fingerprints. '
            'Compare with the attested receipt before merging. This summary cannot authorize a release.\n\n'
            '```json\n' + json.dumps(data, sort_keys=True, indent=2) + '\n```\n')


def ledger(raw):
    entries = G['read_ledger'](raw)
    seen = {}
    for e in entries:
        require(seen.setdefault(e['packages'], e['releaseIndexSha256']) == e['releaseIndexSha256'],
                'Package version reused with different bytes')
    return entries


def replace(text, pattern, value):
    out, n = re.subn(pattern, lambda _: value, text, flags=re.M)
    require(n == 1, 'Expected one documentation marker: ' + pattern)
    return out


def since_publication():
    """The record of the last publication, the components of the index, and which of them differ."""
    raw = read(PUBLIC)
    prev = json.loads(raw.split('```json\n')[1].split('\n```')[0])
    require(snapshot(prev) == raw, 'Invalid publication record')
    current, old = fingerprint(), prev['components']
    return prev, current, sorted(k for k in current.keys() | old.keys() if current.get(k) != old.get(k))


def changed(names):
    return '\n\nChanged source components since the previous publication: ' + (', '.join(names) or 'none') + '.'


def render(receipt=None, entries=None):
    pkg = json.loads(read('package.json'))
    c = pkg['components']
    ver, agent = pkg['version'], pkg['agentVersion']
    for v in [ver, agent, c['linux'], c['windows'], c['guard']]:
        require(re.fullmatch(VERSION, v), 'Invalid version')
    require(type(c['api']) is int and c['api'] > 0, 'Invalid API version')
    schema, = re.findall(r'^export const schemaVersion = (\d+);', read('database.mjs'), re.M)
    identity = (f"Server {ver}, packages {agent}, Linux {c['linux']}, Windows {c['windows']}, "
                f"Guard {c['guard']}, agent protocol {c['api']}, database schema {schema}.")
    if entries is None:
        entries = ledger(read(LEDGER).encode())
    prev, current, changes = since_publication()
    outputs = {}
    if receipt:
        prev = dict(entry=receipt['ledgerEntry'], date=receipt['publishedAt'][:10],
                    digest=receipt['manifestDigest'], repo=receipt['repository'],
                    components=current, changes=changes)
        outputs[PUBLIC] = snapshot(prev)
    release = prev['entry']
    require(release in entries, 'Published identity missing from ledger')
    pub, digest, repo = release['product'], prev['digest'], prev['repo']
    require(re.fullmatch(r'sha256:[a-f0-9]{64}', digest) and re.fullmatch(r'[\w.-]+/[\w.-]+', repo), 'Invalid image')
    require(tuple(map(int, ver.split('.'))) >= tuple(map(int, pub.split('.'))), 'Version rollback')
    day = datetime.date.fromisoformat(prev['date']).isoformat()
    link = f'https://github.com/{repo}/releases/tag/v{pub}'
    image = f'ghcr.io/{repo.lower()}@{digest}'
    readme = replace(read('README.md'), r'^\*\*The latest official production release .*',
        f'**The latest official production release is {pub}, published on {day}.** '
        f'[GitHub release and assets]({link}) · [Changelog](CHANGELOG.md) · [Upgrade](docs/MAINTENANCE.md) · '
        f'[Source versions and changes]({NOTES}). From 3.4.0 or earlier, read the '
        '[database migration instructions](docs/MAINTENANCE.md#from-340-to-341) before upgrading. '
        'Source on main can be ahead of production. Use GitHub Container Registry (GHCR).')
    readme = replace(readme, r'(?<=\[official release\]\()[^)]+', link)
    readme = replace(readme, r'(?<=approved image of the latest published release, ).*', pub + ', is:')
    outputs['README.md'] = replace(readme, r'^   ghcr.io/[^\n]+@sha256:[0-9a-f]{64}$', '   ' + image)
    outputs['SECURITY.md'] = replace(read('SECURITY.md'), r'^Patchplan Home .*?(?= The supported generation)',
        f'Patchplan Home {pub} is the latest published release ({day}). [Release history](CHANGELOG.md).')
    compat = replace(read('docs/COMPATIBILITY.md'), '^Applies to Patchplan Home Edition.*',
                     'Applies to Patchplan Home Edition. ' + identity + ' 3.3.0 was the first release of this generation.')
    compat = replace(compat, r'(?<=`components.api` \()\d+', str(c['api']))
    outputs['docs/COMPATIBILITY.md'] = replace(compat, r'(?<=`PRAGMA user_version` \()\d+', schema)
    log = read('CHANGELOG.md')
    # Preserve reviewed prose. Replace only the generated summary of the section of this version.
    marker, open_heading = '# Changelog\n\n', '## Unreleased'
    require(log.startswith(marker), 'Missing changelog heading')
    heading = f"## {ver} — {day if ver == pub else 'not published yet'}"
    unreleased = ''
    if log.startswith(marker + open_heading):
        if ver == pub and not receipt:
            # Notes for a version that has no number yet. They are editorial and stay as they are.
            unreleased, found, rest = log[len(marker):].partition('\n## ')
            require(found, 'Missing changelog of the published version')
            unreleased, log = unreleased + '\n', marker + '## ' + rest
        else:
            log = replace(log, '^' + open_heading + '.*', heading)
    if not log.startswith(marker + '## ' + ver + ' — '):
        require('\n## ' + ver + ' — ' not in log, 'Changelog version out of order')
        log = marker + heading + '\n\n' + log[len(marker):]
    section, sep, history = log[len(marker):].partition('\n## ')
    body = section.partition('\n')[2].strip()
    if body.startswith('<!-- auto-summary -->'):
        body, end, extra = body.partition('<!-- /auto-summary -->')
        require(end, 'Unclosed auto-summary')
        body = extra.strip()
    # The list of changed components is a fact of a publication. Before that it would be stale after every
    # source change, also in a pull request that no person has written.
    summary = identity + (changed(prev['changes']) if ver == pub else '')
    section = heading + '\n\n<!-- auto-summary -->\n' + summary + '\n<!-- /auto-summary -->\n'
    if body:
        section += '\n' + body + '\n'
    outputs['CHANGELOG.md'] = marker + unreleased + section + (sep + history if sep else '')
    outputs[NOTES] = ('# Source and release notes\n\n' + (unreleased + section).replace('](docs/', '](')
        + f'\nLatest publication [{pub}]({link}) on {day}. Packages {release["packages"]}.\n\n'
        + f'Approved image `{image}`\n\nSource `{release["commit"]}` · Release index SHA-256 `{release["releaseIndexSha256"]}`\n\n'
        + '[Upgrade and migration](MAINTENANCE.md) · [Compatibility](COMPATIBILITY.md) · [Protocol](AGENT-PROTOCOL.md) · '
          '[Security](../SECURITY.md) · [Release evidence and scans](PRODUCTION-RELEASE.md)\n')
    return outputs


def check_base(base):
    """The publication pointer may only move forward to a recorded product."""
    require(re.fullmatch('[a-f0-9]{40}', base), 'Expected full base commit')
    if not git('ls-tree', base, '--', PUBLIC):
        return  # installation of the generator
    before = git('show', base + ':' + PUBLIC).decode()
    after = read(PUBLIC)
    if before == after:
        return
    old, new = [json.loads(s.split('```json\n')[1].split('\n```')[0]) for s in (before, after)]
    number = lambda x: tuple(map(int, x['entry']['product'].split('.')))
    require(number(new) > number(old), 'Publication metadata changed without a newer release')
    require(new['entry'] in ledger(read(LEDGER).encode()), 'Release not in ledger')


def sync(mode):
    changes = {}
    for path, content in render().items():
        target = ROOT / path
        require(not target.is_symlink() and target.resolve() == target, 'Unexpected documentation path')
        staged = read(path) if git('ls-files', '--', path) else None
        actual = target.read_text() if target.exists() else None
        if staged != content or actual != content:
            require(actual in (staged, content), 'Unstaged edits in ' + path + '. Stage or save them first.')
            changes[path] = content
    if changes and mode == 'check':
        raise ValueError('Stale documentation: ' + ', '.join(changes) + '. Run npm run docs:sync')
    for path, content in changes.items():
        (ROOT / path).write_text(content, encoding='utf-8')
    if changes and mode == 'hook':
        git('add', '--', *changes)
    print('PASS documentation', mode, *changes)


def install():
    require(not git('config', '--default', '', '--get', 'core.hooksPath').strip(), 'Existing hooksPath, chain manually')
    hook = Path(git('rev-parse', '--git-path', 'hooks/pre-commit').decode().strip())
    hook.parent.mkdir(exist_ok=True, parents=True)
    data = '#!/bin/sh\nexec python3 -I scripts/docs-sync.py hook\n'
    require(not hook.is_symlink(), 'Refusing a linked hook')
    if hook.exists():
        require(hook.read_text() == data, 'Existing pre-commit hook, chain manually')
    else:
        with hook.open('x') as f:
            f.write(data)
    hook.chmod(0o755)
    print('Installed documentation hook')


if __name__ == '__main__':
    mode = sys.argv[1]
    if mode == 'check' and len(sys.argv) == 3:
        check_base(sys.argv[2])
    if mode == 'install':
        install()
    elif mode == 'notes':
        ver = json.loads(read('package.json'))['version']
        body = read('CHANGELOG.md').split('\n## ', 2)[1]
        require(body.startswith(ver + ' — '), 'Missing release notes')
        print('\n' + body.partition('\n')[2].strip().replace('](docs/', '](' +
              'https://github.com/' + os.environ['GITHUB_REPOSITORY'] + '/blob/v' + ver + '/docs/')
              + changed(since_publication()[2]))
    elif mode == 'ledger':
        print('PASS ledger:', len(ledger(read(LEDGER).encode())), 'entries')
    elif mode in ('sync', 'check', 'hook'):
        sync(mode)
    else:
        sys.exit('Expected sync, check, hook, install or ledger')
