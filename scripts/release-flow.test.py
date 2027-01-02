"""One whole release, simulated: the real scripts, pipeline, gate, risk plan and signer in a disposable
repository, against a fake GitHub, registry, Docker and scanner that keep their state in files.

SIMULATED. It proves the orchestration and its refusals. It does not prove GitHub, GHCR, BuildKit,
Trivy or an attestation; the real workflow does that with the real services. The keys are thrown away.
"""
import base64
import concurrent.futures
import contextlib
import copy
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parents[1]
REPO = 'example/patchplan-home'
STAGING, PUBLIC = f'ghcr.io/{REPO}-candidate', f'ghcr.io/{REPO}'
RELEASE, CI = '.github/workflows/production-release.yml', '.github/workflows/ci.yml'
sha = lambda b: hashlib.sha256(b).hexdigest()

# --- The fake programs. FAKE names the state directory; a fault stops one operation once. -------------
FAKE = r'''#!/usr/bin/python3
import base64, hashlib, json, os, re, shutil, subprocess, sys, datetime
from pathlib import Path
S = Path(os.environ['FAKE'])
tool, a = Path(sys.argv[0]).name, sys.argv[1:]
state = json.loads((S / 'state.json').read_text())
R = state['repo']
def save(): (S / 'state.json').write_text(json.dumps(state))
def put(x): sys.stdout.buffer.write(x if isinstance(x, bytes) else (x if isinstance(x, str) else json.dumps(x)).encode())
def opt(name): return a[a.index(name) + 1]
def fault(op):
    """'before OP N' or 'after OP N': the N-th OP fails without or with its effect."""
    f = state.get('fault')
    if not f or f[1] != op: return None
    f[2] -= 1; hit = f[2] == 0
    if hit: state['fault'] = None
    save(); return f[0] if hit else None
def step(op, effect):
    state['calls'].append(op); when = fault(op)
    if when != 'before': effect(); save()
    if when: save(); sys.exit('SIMULATED interruption: ' + when + ' ' + op)
def git(*x): return subprocess.run([state['git'], '-C', state['origin'], *x], capture_output=True, text=True)
def identity(file):
    # Who is signed in at the registry: the token of the workflow or the separate account.
    f = Path(file)
    auth = json.loads(f.read_text()).get('auths', {}).get('ghcr.io', {}).get('auth') if f.is_file() else None
    return {'publisher:publishing-credential': 'publisher', 'actor:simulated': 'workflow'}.get(base64.b64decode(auth or '').decode())
def may_write(who, name):
    # The access settings of docs/PRODUCTION-RELEASE.md, One-time setup.
    if who not in state['access'][name.rpartition('/')[2]]: sys.exit('denied: permission_denied: write_package ' + name + ' by ' + str(who))
sha = lambda b: hashlib.sha256(b).hexdigest()
def digest(ref):
    name, _, d = ref.partition('@')
    if not d: name, _, t = ref.rpartition(':'); d = state['tags'].get(name, {}).get(t)
    if d is None or d not in state['blobs'] or name not in state['blobs'][d]['in']: sys.exit('manifest unknown: ' + ref)
    return d
def blob(d): return base64.b64decode(state['blobs'][d]['data'])
if state.get('offline') == tool: sys.exit(tool + ': network is unreachable')
if tool == 'docker':
    if a[:2] == ['buildx', 'build'] and '--target' in a:
        d = Path(opt('--output').split('dest=')[1]); d.mkdir(parents=True); shutil.copy(S / 'trivy', d / 'trivy')
        state['scannerSources'].append(a[-1]); save()
    elif a[:2] == ['buildx', 'build']:
        exec((S / 'build.py').read_text())
    elif a[:4] == ['buildx', 'imagetools', 'inspect', '--raw']: put(blob(digest(a[4])))
    elif a[:2] == ['image', 'inspect']:
        d = digest(a[-1]); config = json.loads(blob(d))['config']['digest']
        put({'localId': config, 'os': 'linux', 'architecture': 'amd64', 'repoDigests': [a[-1]]})
    elif a[0] == 'create': digest(a[1]); print(a[1].split('sha256:')[1])
    elif a[0] == 'cp':
        i, path = a[1].split(':'); assert path == '/app/home-packages'
        # Like the real one: the directory is read-only (0555), so a copy to a path fails without root.
        if a[2] != '-': sys.exit('open ' + a[2] + '/INSTALL-SHA256SUMS: permission denied')
        import tarfile
        def mode(t): t.mode = 0o555 if t.isdir() else 0o444; return t
        with tarfile.open(fileobj=sys.stdout.buffer, mode='w|') as t: t.add(S / 'images' / i, 'home-packages', filter=mode)
    elif a[0] == 'run':
        ref, path = a[-2:]; i = digest(ref).split(':')[1]
        print(sha((S / 'trivy').read_bytes() if path == '/usr/local/bin/trivy' else (S / 'images' / i / 'RELEASE-INDEX.json').read_bytes()), path)
    elif a[0] == 'pull': digest(a[-1])
    elif a[0] not in ('rm',) and a[:2] != ['buildx', 'version']: sys.exit('unexpected docker ' + ' '.join(a))
elif tool == 'skopeo':
    if a[0] == 'inspect': d = digest(a[-1][len('docker://'):]); put(blob(json.loads(blob(d))['config']['digest']))
    else:
        assert a[:3] == ['copy', '--all', '--preserve-digests'] and identity(opt('--src-authfile')) == 'workflow', a
        may_write(identity(opt('--dest-authfile')), a[-1][len('docker://'):].rpartition(':')[0])
        source, (name, _, tag) = a[-2][len('docker://'):], a[-1][len('docker://'):].rpartition(':')
        d = digest(source)
        def copy():
            for x in (d, *(m['digest'] for m in json.loads(blob(d))['manifests'])):
                if x in state['blobs']: state['blobs'][x]['in'].append(name)
            if tag in state['tags'].setdefault(name, {}): state['calls'].append('OVERWRITE')
            state['tags'][name][tag] = d
        step('copy', copy)
elif tool == 'git':  # only a push comes here
    step('reserve', lambda: sys.exit('git: rejected') if subprocess.run([state['git'], *a]).returncode else None)
elif tool == 'sudo':
    if a[0] == 'env': a = a[2:]
    if len(a) > 2 and a[2].endswith('agent-container.test.py'):
        d = Path(opt('--output')); cases = []
        for c in opt('--cases').split(','):
            (d / f'container.{c}.log').write_text('SIMULATED ' + c); t = state.get('agentResult', {}).get(c, 'PASS')
            cases.append(dict(id='container.' + c, result=t, startedAt=state['now'], finishedAt=state['now'], logSha256=sha(b'SIMULATED ' + c.encode())))
        key = json.loads(Path('release/trust-roots.json').read_text())['roots']['production']['keyId']
        (d / 'agent-container.json').write_text(json.dumps(dict(kind='container', system='debian-12 linux-amd64', packagesSha256=sha((Path(opt('--packages')) / 'RELEASE-INDEX.json').read_bytes()), keyId=key, server=opt('--image'), cases=cases)))
        sys.exit('FAILED' if any(c['result'] != 'PASS' for c in cases) else 0)
    sys.exit(subprocess.run(a).returncode)
elif a[0] == 'api':
    e = a[-1]; P = f'repos/{R}'
    releases = state['releases']
    view = lambda r: {**r, 'assets': [{k: v for k, v in x.items() if k != 'data'} for x in r['assets']]}
    if state.get('api', {}).get(e): put(state['api'][e])
    elif e == 'user':
        assert '--include' in a and os.environ['GH_TOKEN'] == 'publishing-credential', 'the wrong credential asks'
        who = state['publisher']
        put('HTTP/2.0 200 OK\r\n' + ''.join(f'{k}: {v}\r\n' for k, v in who['head'].items()) + '\r\n' + json.dumps({'login': who['login']}))
    elif e == P: put({'owner': {'login': R.split('/')[0], 'type': 'User'}})
    elif e == P + '/git/ref/heads/main': put({'object': {'type': 'commit', 'sha': git('rev-parse', 'refs/heads/main').stdout.strip()}})
    elif e.startswith(P + '/compare/'): put({'status': 'ahead' if git('merge-base', '--is-ancestor', e.split('/')[-1].split('...')[0], 'refs/heads/main').returncode == 0 else 'diverged'})
    elif m := re.fullmatch(P + '/environments/([a-z-]+)', e): put(state['environments'][m[1]])
    elif e.endswith('/deployment-branch-policies'): put({'branch_policies': state['branches']})
    elif e.startswith(P + '/actions/workflows/ci.yml/runs?'): put({'total_count': state.get('runCount', len(state['runs'])), 'workflow_runs': list(state['runs'].values())})
    elif m := re.fullmatch(P + r'/actions/runs/(\d+)', e): put(state['runs'][m[1]])
    elif m := re.fullmatch(P + r'/actions/runs/(\d+)/attempts/(\d+)/jobs\?per_page=100', e): j = state['jobs'][m[1]]; put({'total_count': len(j), 'jobs': j})
    elif m := re.fullmatch(P + r'/actions/runs/(\d+)/artifacts\?per_page=100&name=(\S+)', e): put({'artifacts': [x for x in state['artifacts'] if x['name'] == m[2] and str(x['workflow_run']['id']) == m[1]]})
    elif m := re.fullmatch(P + r'/actions/artifacts/(\d+)/zip', e): put((S / 'artifacts' / m[1]).read_bytes())
    elif m := re.fullmatch(r'users/example/packages/container/(patchplan-home(?:-candidate)?)(/versions\?per_page=100)?', e):
        if not m[2]: put({'visibility': 'private' if m[1].endswith('-candidate') else 'public'})
        else:
            by = {}
            for t, d in state['tags'].get('ghcr.io/example/' + m[1], {}).items(): by.setdefault(d, []).append(t)
            put([[{'name': d, 'metadata': {'container': {'tags': t}}} for d, t in by.items()]])
    elif e == P + '/releases?per_page=100': put([[view(r) for r in releases]])
    elif m := re.fullmatch(P + r'/releases/tags/(\S+)', e): put(view(next(r for r in releases if r['tag_name'] == m[1] and not r['draft'])))
    elif m := re.fullmatch(P + r'/releases/assets/(\d+)', e): put(base64.b64decode(next(x for r in releases for x in r['assets'] if x['id'] == int(m[1]))['data']))
    elif m := re.fullmatch(P + r'/git/ref/tags/(\S+)', e): put({'object': {'type': 'commit', 'sha': git('rev-parse', 'refs/tags/' + m[1]).stdout.strip()}})
    else: sys.exit('404 ' + e)
elif a[:2] == ['attestation', 'verify']:
    subject = a[2]; d = subject.split('@')[1][7:] if subject.startswith('oci://') else sha(Path(subject).read_bytes())
    assert '--deny-self-hosted-runners' in a and opt('--format') == 'json'
    good = [x for x in state['attestations'] if x['digest'] == d and (x['runner'] == 'github-hosted') and
            (x['repo'], x['repo'] + '/' + x['workflow'], x['commit'], x['commit'], x['ref']) == (opt('--repo'), opt('--signer-workflow'), opt('--signer-digest'), opt('--source-digest'), opt('--source-ref'))]
    if not good: sys.exit('no matching attestation')
    put([{'verificationResult': {'signature': {'certificate': {'runInvocationURI': f"https://github.com/{x['repo']}/actions/runs/{x['run']}/attempts/{x['attempt']}", 'runnerEnvironment': x['runner'],
          'sourceRepositoryURI': 'https://github.com/' + x['repo'], 'sourceRepositoryDigest': x['commit'], 'sourceRepositoryRef': x['ref']}}}} for x in good])
elif a[0] == 'release':
    found = [r for r in state['releases'] if r['tag_name'] == a[2]]
    if a[1] == 'create':
        assert '--draft' in a
        step('create', lambda: state['releases'].append(dict(id=len(state['releases']) + 1, tag_name=a[2], draft=True, target_commitish=opt('--target'), published_at=None, assets=[])))
    elif a[1] == 'view': print('\n'.join(x['name'] for x in found[0]['assets']))
    elif a[1] == 'upload':
        f = Path(a[-1]); raw = f.read_bytes()
        if any(x['name'] == f.name for x in found[0]['assets']): sys.exit('asset exists')
        step('upload', lambda: found[0]['assets'].append(dict(id=state['next'] + len([1 for r in state['releases'] for _ in r['assets']]), name=f.name, size=len(raw), digest='sha256:' + sha(raw), data=base64.b64encode(raw).decode())))
    elif a[1] == 'edit':
        assert '--draft=false' in a
        step('publish', lambda: (found[0].update(draft=False, published_at=state['now']), git('tag', a[2], found[0]['target_commitish'])))
elif a[:2] == ['pr', 'list']: assert opt('--state') == 'open' and opt('--base') == 'main'; print('\n'.join('1' for p in state['pulls'] if p == opt('--head')))
elif a[:2] == ['pr', 'create']:
    if state.get('noPulls'): sys.exit('GitHub Actions is not permitted to create or approve pull requests')
    state['pulls'].append(opt('--head')); save()
else: sys.exit('unexpected ' + tool + ' ' + ' '.join(a))
'''
BUILD = r'''
import runpy
AF = runpy.run_path('scripts/acceptance_fixture.py')
args = dict(x.split('=', 1) for i, x in enumerate(a) if a[i - 1] == '--build-arg')
_, externals = AF['GATE']['check_dockerfile'](Path('Dockerfile').read_text())
commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
name, _, tag = opt('--tag').rpartition(':')
may_write(identity(os.environ['DOCKER_CONFIG'] + '/config.json'), name)
_, image, _, files = AF['server_image'](commit, externals, args['PATCHPLAN_RELEASE_PUBKEY'], build_args=args, index_sha=args['PATCHPLAN_RELEASE_INDEX_SHA256'], repository=name)
Path(opt('--metadata-file')).write_bytes(files['build/server-image.metadata.json'])
for d, raw in ((image['indexDigest'], files['image/index.json']), (image['manifestDigest'], files['image/manifest.json']), (image['imageId'], AF['image_config'](commit))):
    state['blobs'][d] = {'data': base64.b64encode(raw).decode(), 'in': [name]}
state['tags'].setdefault(name, {})[tag] = image['indexDigest']
shutil.copytree(opt('--build-context').split('=', 1)[1], S / 'images' / image['manifestDigest'].split(':')[1], dirs_exist_ok=True)
save()
'''
TRIVY = r'''#!/usr/bin/python3
import datetime, json, sys
from pathlib import Path
S = Path(%r)
a = sys.argv[1:]; opt = lambda n: a[a.index(n) + 1]
z = lambda minutes=0: (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=minutes)).strftime('%%Y-%%m-%%dT%%H:%%M:%%S.%%fZ')
state = json.loads((S / 'state.json').read_text())
if a == ['--version']: print('Version: 0.77.0'); sys.exit()
if '--download-db-only' in a:  # no image and no result yet: a SIMULATED database, old as often as the state says
    sources = [v for i, v in enumerate(a) if a[i - 1] == '--db-repository']
    assert sources in (['mirror.gcr.io/aquasec/trivy-db:2', 'ghcr.io/aquasecurity/trivy-db:2'], ['ghcr.io/aquasecurity/trivy-db:2']), sources
    with (S / 'downloads').open('a') as f: f.write(str(len(sources)) + '\n')
    db = Path(opt('--cache-dir')) / 'db'; db.mkdir()
    stale = 60 * 24 * 5 if state.get('staleDatabase') or (state.get('staleMirror') and len(sources) == 2) else 0
    (db / 'trivy.db').write_text('SIMULATED database, ' + ('of the source' if len(sources) == 1 else 'first'))
    (db / 'metadata.json').write_text(json.dumps({'Version': 2, 'UpdatedAt': z(-300 - stale), 'NextUpdate': z(1000 - stale), 'DownloadedAt': z()}))
    sys.exit()
# Every scan reads the database that was accepted before, and loads none.
assert '--skip-db-update' in a and '--db-repository' not in a and (Path(opt('--cache-dir')) / 'db/trivy.db').read_text() == 'SIMULATED database, ' + ('of the source' if state.get('staleMirror') else 'first')
if '--input' in a:  # the integration image, from the consistent synthetic set of scripts/integration-scan.test.py
    assert Path(opt('--input')).read_bytes() == b'SIMULATED integration image'
    if opt('--format') == 'cyclonedx':
        doc = json.loads((S / 'integration.sbom').read_text()); doc['metadata']['timestamp'] = z()
    else:
        assert '--list-all-pkgs' in a
        doc = json.loads((S / 'integration.report').read_text()); doc['CreatedAt'] = z(); doc['Results'][0]['Vulnerabilities'] = state.get('integrationFindings', [])
    Path(opt('--output')).write_text(json.dumps(doc)); sys.exit()
ref = a[-1]; manifest = json.loads(__import__('base64').b64decode(state['blobs'][ref.split('@')[1]]['data']))
if opt('--format') == 'cyclonedx':
    Path(opt('--output')).write_text(json.dumps({'bomFormat': 'CycloneDX', 'components': [{'name': 'SIMULATED'}], 'metadata': {'component': {'properties': [{'name': 'aquasecurity:trivy:RepoDigest', 'value': ref}]}}}))
    sys.exit()
report = {'SchemaVersion': 2, 'CreatedAt': z(), 'ArtifactName': state.get('scanOther', ref), 'ArtifactType': 'container_image',
          'Metadata': {'ImageID': manifest['config']['digest'], 'RepoDigests': [ref], 'ImageConfig': {'config': {'Env': ['SIMULATED-PRIVATE']}}},
          'Results': [{'Target': 'simulated (alpine 3.25)', 'Class': 'os-pkgs', 'Type': 'alpine', 'Packages': [{'Name': 'musl'}], 'Vulnerabilities': state.get('findings', [])},
                      {'Target': 'Node.js', 'Class': 'lang-pkgs', 'Type': 'node-pkg', 'Packages': [{'Name': 'pdf-lib'}]},
                      {'Target': 'usr/local/bin/trivy', 'Class': 'lang-pkgs', 'Type': 'gobinary', 'Packages': [{'Name': 'stdlib', 'Version': 'v1.27.5'}, {'Name': 'golang.org/x/net', 'Version': 'v0.64.0'}, *({'Name': 'go.opentelemetry.io/otel/exporters/otlp/' + n, 'Version': 'v1.48.0'} for n in ('otlptrace', 'otlptrace/otlptracegrpc', 'otlpmetric/otlpmetricgrpc'))]}]}
Path(opt('--output')).write_text(json.dumps(report))
'''


class World:
    """A repository with its origin, a runner and the fake services."""

    def __init__(self, base):
        self.base = base
        self.src, self.fake, self.bin, self.origin = (base / n for n in ('src', 'fake', 'bin', 'origin.git'))

    def create(self):
        for d in (self.src, self.fake, self.fake / 'images', self.fake / 'artifacts', self.bin):
            d.mkdir(parents=True)
        for f in subprocess.check_output(['git', '-C', str(ROOT), 'ls-files', '-co', '--exclude-standard'], text=True).splitlines():
            if (ROOT / f).is_file():
                (self.src / f).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / f, self.src / f)
        for n in ('docker', 'skopeo', 'gh', 'sudo', 'git-push/git'):
            (self.bin / n).parent.mkdir(exist_ok=True)
            (self.bin / n).write_text(FAKE)
            (self.bin / n).chmod(0o755)
        real = shutil.which('git')
        (self.bin / 'git').write_text(f'#!/bin/sh\ncase " $* " in *" push "*) exec "$0-push/git" "$@" ;; esac\nexec {real} "$@"\n')
        (self.bin / 'git').chmod(0o755)
        (self.fake / 'build.py').write_text(BUILD)
        (self.fake / 'trivy').write_text(TRIVY % str(self.fake))
        (self.fake / 'trivy').chmod(0o755)
        node = shutil.which('node')
        if not node:
            raise SystemExit('BLOCKED: node is required for the fixture signer')
        self.signer = self.fake / 'release-sign'
        self.signer.write_text(f'#!/bin/sh\nexec "{node}" "{ROOT}/scripts/test-release-signer.mjs" "$@"\n')
        self.signer.chmod(0o755)
        V = runpy.run_path(str(ROOT / 'packaging/release_verify.py'))
        roots = {}
        for role in ('production', 'acceptance', 'lab'):
            public = subprocess.run([self.signer, 'keygen', self.fake / (role + '.pem')], capture_output=True, text=True, check=True).stdout.split()[1]
            raw = V['parse_public_key'](public)
            roots[role] = {'publicKey': public, 'keyId': V['key_id'](raw), 'sha256': sha(raw)}
        subprocess.run(['git', 'init', '-q', '--bare', '-b', 'main', self.origin], check=True)
        self.git('init', '-q', '-b', 'main')
        self.git('remote', 'add', 'origin', str(self.origin))
        self.git('config', 'user.name', 'Fixture'); self.git('config', 'user.email', 'fixture@invalid'); self.git('config', 'commit.gpgsign', 'false')
        # What is not simulated elsewhere: the start of the image. CI does it with the real image.
        (self.src / 'scripts/image-runtime-smoke.sh').write_text('#!/usr/bin/env bash\necho "SIMULATED start of $1"\n')
        (self.src / 'release/trust-roots.json').write_text(json.dumps({'schemaVersion': 1, 'roots': roots}))
        # Nothing is published here. The real ledger names this version as soon as it is released.
        (self.src / 'release/published-packages.json').write_text('{"schema": "patchplan-home-published-packages-v1", "releases": []}\n')
        # The story below starts with the first release of the generation, whatever this source is numbered now.
        package = json.loads((self.src / 'package.json').read_text())
        (self.src / 'package.json').write_text(json.dumps({**package, 'version': '3.3.0', 'agentVersion': '3.3.0'}, indent=2) + '\n')
        (self.src / 'CHANGELOG.md').write_text('# Changelog\n\n## 3.3.0 — not published yet\n\nTest release.\n')
        first = self.commit('first')
        policy = json.loads((self.src / 'release/risk-policy.json').read_text())
        policy['initialBaseline'] = first
        (self.src / 'release/risk-policy.json').write_text(json.dumps(policy))
        self.roots = roots
        reviewers = {'protection_rules': [{'type': 'required_reviewers', 'reviewers': [{'type': 'User'}]}], 'can_admins_bypass': False, 'deployment_branch_policy': {'custom_branch_policies': True, 'protected_branches': False}}
        self.write(dict(git=real, scannerSources=[], access={'patchplan-home': ['publisher'], 'patchplan-home-candidate': ['workflow']},
                        publisher={'login': 'publisher', 'head': {'X-Oauth-Scopes': 'write:packages', 'Github-Authentication-Token-Expiration': '2027-03-01 00:00:00 UTC'}},
                        repo=REPO, origin=str(self.origin), now=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), calls=[], tags={}, blobs={}, releases=[], artifacts=[], attestations=[], pulls=[], runs={}, jobs={}, next=100,
                        environments={'production-signing': reviewers, 'production-publish': reviewers}, branches=[{'name': 'main', 'type': 'branch'}]))
        self.approved = self.commit('approved policy')
        return self

    def copy(self, base):
        """An independent copy of the whole world, so that one refusal cannot hide another."""
        shutil.copytree(self.base, base, symlinks=True)
        w = copy.copy(self)
        World.__init__(w, base)
        w.git('remote', 'set-url', 'origin', str(w.origin))
        (w.fake / 'trivy').write_text(TRIVY % str(w.fake))
        with w.edit() as s:
            s['origin'] = str(w.origin)
        return w

    def git(self, *args):
        return subprocess.run(['git', '-C', str(self.src), *map(str, args)], capture_output=True, text=True, check=True).stdout.strip()

    def commit(self, message, **files):
        for name, text in files.items():
            (self.src / name).write_text(text)
        self.git('add', '-A')
        self.git('commit', '-q', '--allow-empty', '-m', message)
        self.git('push', '-q', 'origin', 'HEAD:main')
        return self.git('rev-parse', 'HEAD')

    def state(self): return json.loads((self.fake / 'state.json').read_text())
    def write(self, s): (self.fake / 'state.json').write_text(json.dumps(s))

    @contextlib.contextmanager
    def edit(self):
        s = self.state()
        yield s
        self.write(s)

    # What the runner and the official actions do.
    def upload(self, directory, name, run):
        with self.edit() as s:
            number = s['next'] = s['next'] + 1
            z = self.fake / 'artifacts' / str(number)
            with zipfile.ZipFile(z, 'w') as f:
                for p in sorted(directory.rglob('*')) if directory.is_dir() else [directory]:
                    if p.is_file():
                        f.write(p, p.relative_to(directory).as_posix() if directory.is_dir() else p.name)
            s['artifacts'].append(dict(id=number, name=name, expired=False, size_in_bytes=z.stat().st_size, digest='sha256:' + sha(z.read_bytes()), workflow_run=dict(id=int(run), head_sha=self.head, head_branch='main')))

    def attest(self, digest, workflow, run, attempt, **changes):
        with self.edit() as s:
            s['attestations'].append(dict(dict(digest=digest, repo=REPO, workflow=workflow, commit=self.head, ref='refs/heads/main', run=str(run), attempt=attempt, runner='github-hosted'), **changes))

    def job(self, name, *command, run='2002', attempt=1, ok=True, needle=None, **env):
        temp = self.base / f'runner-{name}-{run}-{attempt}'
        temp.mkdir(exist_ok=True)
        auth = temp / 'docker'
        auth.mkdir(exist_ok=True)
        (auth / 'config.json').write_text(json.dumps({'auths': {'ghcr.io': {'auth': base64.b64encode(b'actor:simulated').decode()}}}))
        keys = {k: self.roots[r]['publicKey'] for k, r in (('PRODUCTION_PUBKEY', 'production'), ('ACCEPTANCE_PUBKEY', 'acceptance'), ('LAB_PUBKEY', 'lab'))} if name in ('candidate', 'publish') else {}
        full = dict(PATH=f'{self.bin}:{os.environ["PATH"]}', HOME=str(temp), FAKE=str(self.fake), GITHUB_REPOSITORY=REPO, GITHUB_SHA=self.head, GITHUB_REF='refs/heads/main', GITHUB_RUN_ID=run, GITHUB_RUN_ATTEMPT=str(attempt), GITHUB_JOB=name,
                    GITHUB_WORKSPACE=str(self.src), GITHUB_OUTPUT=str(temp / 'output'), GITHUB_ENV=str(temp / 'env'), RUNNER_TEMP=str(temp), DOCKER_CONFIG=str(auth), GH_TOKEN='simulated', **keys)
        if (temp / 'env').is_file():
            full.update(l.split('=', 1) for l in (temp / 'env').read_text().splitlines())
        full.update(env)
        done = subprocess.run([str(c) for c in command], cwd=self.src, env=full, capture_output=True, text=True)
        text = done.stdout + done.stderr
        for secret in ('simulated', 'publishing-credential', 'BEGIN PRIVATE KEY', base64.b64encode(b'x-access-token:simulated').decode(), base64.b64encode(b'publisher:publishing-credential').decode()):
            assert secret not in text, 'a credential is in the log'
        if ok:
            assert done.returncode == 0, (name, command, text[-3000:])
        else:
            assert done.returncode != 0 and needle in text, (name, needle, text[-3000:])
        return text

    def policy(self, name, revision, **kw):
        """The step of the workflow itself, with its own text and the program of the approved commit."""
        block = (ROOT / RELEASE).read_text().split(f'\n  {name}:\n', 1)[1]
        step = block.split('- name: The approved release policy judges this commit\n', 1)[1].split('        run: |\n', 1)[1].split('      - ', 1)[0].replace('\n          ', '\n').strip()
        return self.job(name, 'bash', '-c', step, POLICY_REVISION=revision, **kw)

    def pipeline(self, name, *args, **kw):
        return self.job(name, sys.executable, '-I', 'scripts/production-pipeline.py', *args, **kw)

    def ci(self, run='1001', attempt=1, change=None, commit=None, **fields):
        """A finished CI run of the head of main with complete synthetic results in the real format."""
        AF = runpy.run_path(str(self.src / 'scripts/acceptance_fixture.py'))
        raw = (self.src / 'release/ci-contract.json').read_bytes()
        contract = json.loads(raw)
        doc = AF['ci_results'](contract, raw, self.head, REPO, time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() - 60)), run=run, attempt=attempt)
        # The integration image that this run has kept, and its attested description.
        source = (ROOT / 'scripts/integration-scan.test.py').read_text().split('\ndef run(docs', 1)[0]
        space = {'__file__': str(ROOT / 'scripts/integration-scan.test.py')}
        exec(compile(source, 'integration-scan fixture', 'exec'), space)
        docs, kept = space['documents'](), self.base / f'integration-{run}-{attempt}'
        kept.mkdir(exist_ok=True)
        for n, value in (('image.tar', 'SIMULATED integration image'), ('identity.json', docs['identity']), ('packages.json', docs['packages']), ('files.json', {}), ('apk.txt', docs['apk']), ('apk-hashes.txt', docs['hashes'])):
            (kept / n).write_text(value if isinstance(value, str) else json.dumps(value))
        (self.fake / 'integration.report').write_text(json.dumps(docs['report']))
        (self.fake / 'integration.sbom').write_text(json.dumps(docs['sbom']))
        self.upload(kept, f'integration-image-{attempt}', run)
        scan = doc['scans']['integration']
        scan.update(imageId=docs['identity']['imageId'], archive=sha((kept / 'image.tar').read_bytes()))
        scan['files'].update({f.name: sha(f.read_bytes()) for f in kept.iterdir() if f.name != 'image.tar'})
        if change:
            change(doc)
        f = self.base / 'ci-results.json'
        f.write_text(json.dumps(doc))
        self.upload(f, f'ci-results-{attempt}', run)
        self.attest(sha(f.read_bytes()), CI, run, attempt)
        with self.edit() as s:
            s['runs'][run] = dict(dict(id=int(run), run_attempt=attempt, head_sha=self.head, head_branch='main', path=CI, event='workflow_dispatch', status='completed', conclusion='success', run_started_at=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), head_repository={'full_name': REPO}), **fields)
            s['jobs'][run] = [dict(name=n, status='completed', conclusion='success', head_sha=self.head, runner_group_name='GitHub Actions', steps=[{'conclusion': 'success'}]) for n in [*contract['jobs'], 'release-readiness']]

    @property
    def head(self): return self.git('rev-parse', 'HEAD')

    # The jobs of the release workflow, step by step as the workflow runs them.
    def plan(self, version='', **kw):
        if not version:
            version = json.loads((self.src / 'package.json').read_text())['version']
        pipeline = 'python3 -I scripts/production-pipeline.py '
        return self.job('plan', 'bash', '-c', f'set -e; {pipeline} start {version}; {pipeline} verify-ci {self.base}/ci-plan-{time.time_ns()}', **kw)

    def candidate(self, run='2002', attempt=1, key='production', revision=None, stop=None, **kw):
        temp = self.base / f'runner-candidate-{run}-{attempt}'
        work = temp / 'patchplan-release'
        work.mkdir(parents=True)
        if stop == 'policy':
            out = self.policy('candidate', self.approved if revision is None else revision, run=run, attempt=attempt, **kw)
            assert not (work / 'release-input').exists() and not list(work.glob('private.*'))
            return out
        self.policy('candidate', self.approved if revision is None else revision, run=run, attempt=attempt)
        self.pipeline('candidate', 'verify-ci', work / 'ci', run=run, attempt=attempt)
        bins = work / 'bin-home'
        bins.mkdir()
        for n in ('patchplan-agent-linux-amd64', 'patchplan-agent-linux-arm64', 'patchplan-windows-inventory.exe', 'guard-linux-amd64', 'guard-linux-arm64', 'guard-windows-amd64'):
            # Unchanged agent sources give unchanged binaries, as the reproducible build does.
            (bins / n).write_bytes(b'SIMULATED ' + n.encode() + self.git('rev-parse', 'HEAD:guard/main.go').encode())
        shutil.copy2(self.signer, work / 'release-sign')
        out = self.job('candidate', 'bash', 'scripts/production-sign.sh', run=run, attempt=attempt, PRODUCTION_KEY=(self.fake / (key + '.pem')).read_text(), **(kw if key != 'production' else {}))
        if key != 'production':
            return out
        out = self.job('candidate', 'bash', 'scripts/production-candidate.sh', run=run, attempt=attempt, POLICY_REVISION=revision or self.approved, **kw)
        if kw.get('ok') is False:
            return out
        assert self.state()['scannerSources'][-1] == f'{temp}/approved-policy'
        told = dict(l.split('=', 1) for l in (temp / 'output').read_text().splitlines())
        assert told['subject_name'] == STAGING
        self.attest(told['subject_digest'][7:], RELEASE, run, attempt)
        self.attest(sha((work / 'candidate-metadata/candidate.json').read_bytes()), RELEASE, run, attempt)
        self.upload(work / 'candidate-metadata', f'candidate-{attempt}-NOT-RELEASE-APPROVED', run)
        return out

    def accept(self, run='2002', attempt=1, **kw):
        out = self.job('accept', 'bash', 'scripts/production-accept.sh', run=run, attempt=attempt, CANDIDATE_ATTEMPT='1', **kw)
        if kw.get('ok') is not False:
            e = self.base / f'runner-accept-{run}-{attempt}/patchplan-accept/evidence'
            self.attest(sha((e / 'release-evidence.json').read_bytes()), RELEASE, run, attempt)
            self.upload(e, f'release-evidence-{attempt}', run)
        return out

    def publish(self, run='2002', attempt=1, revision=None, evidence=1, at=None, ok=True, needle=None, between=None, token='publishing-credential', **kw):
        """The steps of the job in their order. at: the step that must stop, when ok is False."""
        temp = self.base / f'runner-publish-{run}-{attempt}'
        (temp / 'patchplan-release-publish').mkdir(parents=True)
        revision = self.approved if revision is None else revision
        both = dict(run=run, attempt=attempt, POLICY_REVISION=revision, PUBLISH_USER='publisher', **kw)
        steps = {'policy': lambda **o: self.policy('publish', revision, run=run, attempt=attempt, **o),
                 'verify': lambda **o: self.job('publish', 'bash', 'scripts/production-publish.sh', 'verify', EVIDENCE_ATTEMPT=str(evidence), PUBLISHER_PRESENT=str(bool(token)).lower(), **both, **o),
                 'copy': lambda **o: self.job('publish', 'bash', 'scripts/production-publish.sh', 'copy', PUBLISH_TOKEN=token, **both, **o),
                 'release': lambda **o: self.job('publish', 'bash', 'scripts/production-publish.sh', 'release', **both, **o)}
        out = ''
        for name, step in steps.items():
            if not ok and name == (at or 'verify'):
                return step(ok=False, needle=needle)
            out += step()
            if between:
                between(name)
        assert self.state()['scannerSources'][-2:] == [f'{temp}/approved-policy'] * 2
        f = temp / 'patchplan-release-publish/release-receipt.json'
        self.attest(sha(f.read_bytes()), RELEASE, run, attempt)
        self.upload(f, f'release-receipt-{attempt}', run)
        out += self.job('publish', 'bash', 'scripts/production-publish.sh', 'documentation', **both)
        return out

    def release(self, run):
        self.plan(run=run); self.candidate(run=run); self.accept(run=run); self.publish(run=run)
        self.merge_ledger()

    def merge_ledger(self):
        version = json.loads((self.src / 'package.json').read_text())['version']
        self.git('fetch', '-q', 'origin', 'ledger/v' + version)
        self.git('merge', '-q', '--ff-only', 'FETCH_HEAD')
        self.git('push', '-q', 'origin', 'main')

    def assert_nothing_public(self):
        s = self.state()
        assert not s['tags'].get(PUBLIC) and not s['releases'] and not {'reserve', 'copy', 'create', 'upload', 'publish'} & set(s['calls']), s['calls']

    def assert_published(self, version, assets=None):
        s = self.state()
        releases = [r for r in s['releases'] if r['tag_name'] == 'v' + version]
        assert len(releases) == 1 and releases[0]['draft'] is False and 'OVERWRITE' not in s['calls'], releases
        index = s['tags'][PUBLIC][version]
        assert index in s['tags'][STAGING].values() and self.git('ls-remote', 'origin', 'refs/tags/v' + version).split()[0] == releases[0]['target_commitish']
        names = {a['name'] for a in releases[0]['assets']}
        assert {'RELEASE-INDEX.json', 'RELEASE-INDEX.sig', 'RELEASE-TRUST.txt', 'APPROVED-IMAGE.txt'} <= names and len(names) == len(releases[0]['assets'])


def publication_checks(published):
    """Replay only the post-attestation step against local disposable services."""
    def rerun(w, **kw):
        return w.job('publish', 'bash', 'scripts/production-publish.sh', 'documentation', **kw)
    w = published.copy(published.base.parent / 'docs-replay')
    before = w.git('ls-remote', '--heads', 'origin')
    receipt = w.base / 'runner-publish-2002-1/patchplan-release-publish/release-receipt.json'
    original = receipt.read_bytes()
    receipt.write_bytes(original + b' ')
    rerun(w, ok=False, needle='Receipt changed after attestation')
    receipt.write_bytes(original)
    with w.edit() as state:
        state.update(pulls=[], noPulls=True)
    assert '::warning::The release is complete' in rerun(w)
    with w.edit() as state:
        state['noPulls'] = False
    rerun(w)
    rerun(w)
    assert w.state()['pulls'] == ['ledger/v3.3.0']
    assert w.git('ls-remote', '--heads', 'origin') == before
    w.git('fetch', '-q', 'origin', 'ledger/v3.3.0')
    w.git('switch', '-q', '--detach', 'FETCH_HEAD')
    w.git('commit', '-qm', 'unexpected branch change', '--allow-empty')
    w.git('push', '-q', 'origin', 'HEAD:refs/heads/ledger/v3.3.0')
    w.git('switch', '-q', 'main')
    changed = w.git('ls-remote', '--heads', 'origin')
    rerun(w, ok=False, needle='Branch differs from the exact reservation')
    assert w.git('ls-remote', '--heads', 'origin') == changed
    shutil.rmtree(w.base)
    print('PASS (simulated): changed receipt and divergent branch refused, closed or missing PR recovered once, denied PR permission leaves branch unchanged')


def normal(work):
    """Start to ledger without any ID, and then the next versions."""
    w = World(work / 'normal').create()
    w.ci()
    assert 'PASS: release 3.3.0' in w.plan() and w.state()['calls'] == []
    w.assert_nothing_public()
    text = w.candidate()
    assert 'NOT RELEASE-APPROVED' in text
    metadata = w.base / 'runner-candidate-2002-1/patchplan-release/candidate-metadata'
    assert not any(b'SIMULATED-PRIVATE' in p.read_bytes() for p in metadata.rglob('*') if p.is_file()), 'raw image configuration exported'
    signed = w.copy(work / 'candidate')
    assert 'READY: complete evidence' in w.accept()
    w.assert_nothing_public()
    ready = w.copy(work / 'ready')
    assert 'APPROVED: evidence' in w.publish()
    w.assert_published('3.3.0')
    published = w.copy(work / 'published')
    s = w.state()
    assert s['pulls'] == ['ledger/v3.3.0'] and s['calls'][0] == 'reserve' and s['calls'][1] == 'copy' and w.git('ls-remote', 'origin', 'refs/heads/main').split()[0] == w.head
    w.git('fetch', '-q', 'origin', 'ledger/v3.3.0')
    assert w.git('diff', '--name-only', w.head, 'FETCH_HEAD~1') == 'release/published-packages.json' and w.git('rev-parse', 'FETCH_HEAD~2') == w.head
    assert set(w.git('diff', '--name-only', 'FETCH_HEAD~1', 'FETCH_HEAD').split()) <= {'README.md', 'SECURITY.md', 'CHANGELOG.md', 'docs/COMPATIBILITY.md', 'docs/RELEASE-NOTES.md', 'docs/PUBLICATION.md'}
    assert '## 3.3.0 — ' + s['now'][:10] in w.git('show', 'FETCH_HEAD:CHANGELOG.md')
    assert w.git('show', 'FETCH_HEAD:release/published-packages.json') == w.git('show', 'FETCH_HEAD~1:release/published-packages.json')
    w.publish(attempt=2)  # nothing is left to do: no second write of any kind
    assert w.state()['calls'] == s['calls'] and w.state()['pulls'] == s['pulls']
    weekly(w, 'The ledger on main does not know 3.3.0')
    w.merge_ledger()
    weekly(w)
    print('PASS (simulated): one start leads from green CI to a published release and its ledger pull request, without an ID, a manual test or a write to main; the identity is reserved before the first public byte')
    return signed, ready, published, w


def weekly(w, needle=None):
    """The weekly scan finds the image that is really public, or stops; it never takes an older one."""
    def image(w, needle=None):
        return w.pipeline('security-scan', 'published-image', ok=needle is None, needle=needle).strip()
    def scan(w, ref, name, **kw):
        return w.job('security-scan', 'bash', 'scripts/scan-image.sh', 'remote', ref, str(w.base / name), **kw)
    if needle:
        return image(w, needle)
    before = w.state()['calls']
    ref = image(w)
    index = w.state()['tags'][PUBLIC]['3.3.0']
    assert ref == PUBLIC + '@' + json.loads(base64.b64decode(w.state()['blobs'][index]['data']))['manifests'][0]['digest']
    assert 'PASS: complete scan with a current database' in scan(w, ref, 'weekly')
    # The mirror has an old copy and the source a current one: that one is used, and the scan is as complete as any.
    behind = w.copy(w.base.parent / 'weekly-mirror')
    with behind.edit() as s:
        s['staleMirror'] = True
    said = scan(behind, ref, 'weekly-mirror-scan')
    assert 'PASS: complete scan with a current database' in said and 'accepted after 2 downloads' in said and (behind.fake / 'downloads').read_text().split()[-2:] == ['2', '1']
    def changed(number, change, needle, action=image):
        c = w.copy(w.base.parent / f'weekly-{number}')
        with c.edit() as s:
            change(s)
        action(c, needle)
        shutil.rmtree(c.base)
    finding = dict(VulnerabilityID='CVE-2099-0001', PkgName='musl', InstalledVersion='1', FixedVersion='2', Severity='LOW')
    changes = (
        (lambda s: s['tags'][PUBLIC].update({'3.4.0': index}), 'does not know 3.4.0'),
        (lambda s: s['releases'].append(dict(s['releases'][0], id=99, tag_name='v3.4.0')), 'does not know 3.4.0'),
        (lambda s: s['tags'][PUBLIC].update({'3.3.0': index[:-4] + '0000'}), 'RELEASE BLOCKED'),
        (lambda s: s['tags'][PUBLIC].pop('3.3.0'), 'Release 3.3.0 is not complete'),
        (lambda s: s.update(releases=[]), 'Release 3.3.0 is not complete'),
        (lambda s: [x.update(digest='sha256:' + '6' * 64) for x in s['releases'][0]['assets'] if x['name'] == 'RELEASE-INDEX.json'], 'has other packages than the ledger'),
        (lambda s: [x.update(digest='sha256:' + '6' * 64) for x in s['releases'][0]['assets'] if x['name'] == 'APPROVED-IMAGE.txt'], 'another image than release 3.3.0 approved'),
        (lambda s: s.update(attestations=[]), 'RELEASE BLOCKED'),
        (lambda s: s.update(offline='gh'), 'RELEASE BLOCKED'),
    )
    for number, (change, needle) in enumerate(changes):
        changed(number, change, needle)
    for number, (change, needle) in enumerate(((lambda s: s.update(findings=[finding]), 'CVE-2099-0001'), (lambda s: s.update(staleDatabase=True), 'database is not current')), len(changes)):
        changed(number, change, needle, lambda c, needle: scan(c, ref, 'weekly-refused', ok=False, needle=needle))
    assert w.state()['calls'] == before
    print('PASS (simulated): the weekly scan takes the newest published digest only when ledger, registry, release and attestation agree; a finding, an old database and a release without its ledger entry stop it')


def next_releases(w):
    """The representative changes after the first release. The approved policy stays the same."""
    entry = lambda v: next(r for r in json.loads((w.src / 'release/published-packages.json').read_text())['releases'] if r['product'] == v)
    risk = lambda: json.loads(subprocess.run([sys.executable, '-I', 'scripts/risk-release.py', 'plan', '--commit', w.head], cwd=w.src, capture_output=True, text=True, check=True).stdout)

    def change(name, *pairs):
        f = w.src / name
        text = f.read_text()
        for old, new in pairs:
            assert text.count(old) == 1, (name, old)
            text = text.replace(old, new)
        f.write_text(text)
    def product(old, new):
        change('package.json', (f'"version": "{old}"', f'"version": "{new}"'))
        (w.src / 'CHANGELOG.md').write_text(f'# Changelog\n\n## {new} — not published yet\n\nTest release.\n')
    # The released version again: refused at once.
    w.commit('documentation', **{'README.md': (w.src / 'README.md').read_text() + '\nChanged.\n'})
    assert risk()['groups'] == ['R-BUILD'] and risk()['base'] == entry('3.3.0')['commit']
    w.ci(run='1002')
    w.pipeline('plan', 'start', '3.3.0', ok=False, needle='already published')
    # A patch of the server with byte-identical packages: the package version stays.
    product('3.3.0', '3.3.1')
    (w.src / 'reports.mjs').write_text((w.src / 'reports.mjs').read_text() + '// changed\n')
    w.commit('server patch')
    assert {'R-SERVER', 'R-UI'} <= set(risk()['groups'])
    w.ci(run='1003')
    w.release('2003')
    assert entry('3.3.1')['packages'] == '3.3.0' and entry('3.3.1')['releaseIndexSha256'] == entry('3.3.0')['releaseIndexSha256']
    # A change of the agents without a new package version: stopped before anything is pushed.
    product('3.3.1', '3.3.2')
    change('guard/main.go', ('const guardVersion = "3.3.0"', 'const guardVersion = "3.3.2"'))
    change('package.json', ('"guard": "3.3.0"', '"guard": "3.3.2"'))
    w.commit('guard change')
    assert {'R-LINUX', 'R-WINDOWS', 'R-SECURITY'} <= set(risk()['groups']) and risk()['packageInputsChanged']
    w.ci(run='1004')
    w.plan(run='2004')
    before = w.state()['tags']
    w.candidate(run='2004', ok=False, needle='raise agentVersion')
    assert w.state()['tags'] == before
    # The same change with its package version: a new set for the hosts.
    change('package.json', ('"agentVersion": "3.3.0"', '"agentVersion": "3.3.2"'))
    w.commit('package version')
    w.ci(run='1005')
    w.release('2005')
    assert entry('3.3.2')['packages'] == '3.3.2' and entry('3.3.2')['releaseIndexSha256'] != entry('3.3.1')['releaseIndexSha256']
    # A dependency of the server: again the same packages.
    product('3.3.2', '3.3.3')
    lock = (w.src / 'package-lock.json').read_text()
    old = json.loads(lock)['packages']['node_modules/nodemailer']['integrity']
    w.commit('dependency', **{'package-lock.json': lock.replace(old, 'sha512-' + 'A' * 86 + '==')})
    assert {'R-SERVER', 'R-BUILD'} <= set(risk()['groups']) and not risk()['protectedChanges']
    w.ci(run='1007')
    w.release('2007')
    assert entry('3.3.3')['packages'] == '3.3.2' and entry('3.3.3')['releaseIndexSha256'] == entry('3.3.2')['releaseIndexSha256']
    # A new base image: every group that it can reach, and again the same packages.
    product('3.3.3', '3.3.4')
    digest = next(l for l in (w.src / 'Dockerfile').read_text().splitlines() if l.startswith('FROM node:') and ' AS build' in l).split('@sha256:')[1].split()[0]
    text = (w.src / 'Dockerfile').read_text()
    w.commit('base image', Dockerfile=text.replace(digest, 'd' * 64))
    assert {'R-SERVER', 'R-BUILD', 'R-LINUX', 'R-WINDOWS'} <= set(risk()['groups']) and not risk()['protectedChanges']
    w.ci(run='1006')
    w.release('2006')
    assert entry('3.3.4')['packages'] == '3.3.2' and [r['product'] for r in json.loads((w.src / 'release/published-packages.json').read_text())['releases']] == ['3.3.0', '3.3.1', '3.3.2', '3.3.3', '3.3.4']
    print('PASS (simulated): five releases under one approved policy, each with two approvals: the first, a server patch, a dependency and a new base image with byte-identical packages, and changed agents with a new package version; a repeated version and changed agents without a new version are refused')


def interrupted(ready):
    """Every write can fail before or after its effect. The same run finishes exactly the approved bytes."""
    assets, faults = None, (['before', 'reserve', 1], ['after', 'reserve', 1], ['before', 'copy', 1], ['after', 'copy', 1], ['before', 'create', 1], ['after', 'create', 1], ['before', 'upload', 1], ['after', 'upload', 4], ['before', 'publish', 1], ['after', 'publish', 1])
    for number, fault in enumerate(faults):
        w = ready.copy(ready.base.parent / f'fault-{number}')
        with w.edit() as s:
            s['fault'] = fault
        w.publish(ok=False, needle='SIMULATED interruption' if fault[1] != 'reserve' else 'git cannot push', at='copy' if fault[1] in ('reserve', 'copy') else 'release')
        halfway = w.state()
        reserved = bool(w.git('ls-remote', 'origin', 'refs/heads/ledger/v3.3.0'))
        assert reserved == (fault[:2] != ['before', 'reserve']) and (reserved or not halfway['tags'].get(PUBLIC)), 'something is public without a reservation'
        if reserved:
            # Another run cannot take over a half-finished version.
            w.pipeline('plan', 'start', '3.3.0', run='3003', ok=False, needle='Finish it in the same run')
        if fault[1] in ('reserve', 'copy'):
            orphan(w, reserved, fault)
        if fault == ['after', 'copy', 1]:
            # A new commit on main does not end it, nor does a ledger pull request that was merged early.
            for name in ('fault-main', 'fault-merged'):
                newer = w.copy(ready.base.parent / name)
                release = newer.head
                if name == 'fault-main':
                    newer.commit('later', **{'README.md': 'later'})
                else:
                    newer.merge_ledger()
                    newer.git('push', '-q', 'origin', ':refs/heads/ledger/v3.3.0')
                newer.git('switch', '-q', '--detach', release)
                newer.publish(attempt=2)
                newer.assert_published('3.3.0')
        w.publish(attempt=2)
        w.assert_published('3.3.0')
        found = sorted((a['name'], a['digest']) for a in w.state()['releases'][0]['assets'])
        assets = assets or found
        assert found == assets and w.state()['tags'][PUBLIC] == (halfway['tags'].get(PUBLIC) or w.state()['tags'][PUBLIC]) and w.state()['pulls'] == ['ledger/v3.3.0']
        shutil.rmtree(w.base)
    print(f'PASS (simulated): {len(faults)} interruptions of the publication: the same run completes the same bytes, nothing is overwritten, another run is refused')
    print('PASS (simulated): an image without a finished release blocks the next version until its identity is in the ledger; then changed packages under the same agent version are refused and unchanged ones are accepted')


def orphan(w, reserved, fault):
    """The run can never be finished, and a later product version follows (F05)."""
    def later(name, guard, notes=True):
        n = w.copy(w.base.parent / f'{w.base.name}-{name}')
        package = (n.src / 'package.json').read_text().replace('"version": "3.3.0"', '"version": "3.3.1"')
        if guard:
            package = package.replace('"guard": "3.3.0"', '"guard": "3.3.1"')
            main = n.src / 'guard/main.go'
            main.write_text(main.read_text().replace('const guardVersion = "3.3.0"', 'const guardVersion = "3.3.1"'))
        log = {'CHANGELOG.md': '# Changelog\n\n## 3.3.1 — not published yet\n\nTest release.\n'} if notes else {}
        n.commit('next version', **{'package.json': package, **log})
        n.ci(run='1002')
        return n
    changed = later('changed', True)
    before = changed.state()['tags']
    if not reserved:
        changed.plan(run='4004')  # nothing was public and nothing reserved: there is nothing to protect
        shutil.rmtree(changed.base)
        return
    changed.plan(run='4004', ok=False, needle='3.3.0 is reserved in the branch ledger/v3.3.0; merge its pull request first')
    if fault == ['after', 'copy', 1]:
        # Even without the reservation the image itself is a trace that stops the next release.
        bare = changed.copy(changed.base.parent / 'bare')
        bare.git('push', '-q', 'origin', ':refs/heads/ledger/v3.3.0')
        bare.plan(run='4004', ok=False, needle='the image 3.3.0 is in the production registry but not in')
        bare.candidate(run='4004', ok=False, needle='the image 3.3.0 is in the production registry but not in')
        same, silent = later('same', False), later('silent', False, notes=False)
        for n in (changed, same, silent):
            n.git('fetch', '-q', 'origin', 'ledger/v3.3.0')
            n.git('merge', '-q', '-m', 'ledger', 'FETCH_HEAD')
            n.git('push', '-q', 'origin', 'main')
            n.ci(run='1003')
            n.plan(run='4005')
        changed.candidate(run='4005', ok=False, needle='raise agentVersion')
        same.release('4005')
        same.assert_published('3.3.1')
        # A version without its notes in CHANGELOG.md stops before the first write.
        silent.candidate(run='4005'); silent.accept(run='4005')
        silent.publish(run='4005', ok=False, needle='Missing release notes')
        assert silent.state()['tags'][PUBLIC] == before[PUBLIC] and not silent.git('ls-remote', 'origin', 'refs/heads/ledger/v3.3.1')
        assert same.state()['tags'][PUBLIC]['3.3.0'] == before[PUBLIC]['3.3.0'] and changed.state()['tags'][PUBLIC] == before[PUBLIC]
        for n in (bare, same, silent):
            shutil.rmtree(n.base)
    shutil.rmtree(changed.base)


def one_pull_request(published):
    """The ledger entry of the release before comes to main in the version pull request of the next one."""
    def merged(name, change=None):
        n = published.copy(published.base.parent / name)
        n.git('fetch', '-q', 'origin', 'ledger/v3.3.0')
        n.git('switch', '-q', '-c', 'version')
        f = n.src / 'package.json'
        f.write_text(f.read_text().replace('"version": "3.3.0"', '"version": "3.3.1"'))
        n.git('commit', '-qam', 'version')
        n.git('merge', '-q', '-m', 'ledger of 3.3.0', 'FETCH_HEAD')
        (n.src / 'CHANGELOG.md').write_text('# Changelog\n\n## 3.3.1 — not published yet\n\nTest.\n')
        n.git('commit', '-qam', 'release notes')
        if change:
            f = n.src / 'release/published-packages.json'
            f.write_text(change(f.read_text()))
            n.git('commit', '-qam', 'changed ledger')
        n.git('switch', '-q', 'main')
        n.git('merge', '-q', '--no-ff', '-m', 'one pull request', 'version')
        n.git('push', '-q', 'origin', 'main')
        n.ci(run='1002')
        return n
    n = merged('one-pull-request')
    before = n.state()['tags'][PUBLIC]['3.3.0']
    n.release('2005')
    n.assert_published('3.3.1')
    assert n.state()['tags'][PUBLIC]['3.3.0'] == before
    entries = json.loads((n.src / 'release/published-packages.json').read_text())['releases']
    assert [e['product'] for e in entries] == ['3.3.0', '3.3.1'] and len({e['releaseIndexSha256'] for e in entries}) == 1
    shutil.rmtree(n.base)
    empty = '{"schema": "patchplan-home-published-packages-v1", "releases": []}\n'
    digest, commit = entries[0]['releaseIndexSha256'], entries[0]['commit']
    for name, change in (('entry-removed', lambda text: empty), ('entry-changed', lambda text: text.replace(digest, '6' * 64)), ('entry-of-other-commit', lambda text: text.replace(commit, '7' * 40))):
        n = merged(name, change)
        n.plan(run='2005', ok=False, needle='an entry of an earlier commit was changed or removed')
        assert '3.3.1' not in n.state()['tags'][PUBLIC]
        shutil.rmtree(n.base)
    print('PASS (simulated): the ledger entry in the version pull request of the next release is enough; an entry that is removed or changed on the way is refused')


def refusals(signed, ready, published):
    count = 0

    pool = concurrent.futures.ThreadPoolExecutor(4)
    waiting = []

    def case(*args, **kw):
        nonlocal count
        count += 1
        waiting.append(pool.submit(one, count, *args, **kw))

    def one(number, source, step, needle, change=None, **kw):
        w = source.copy(source.base.parent / f'case-{number}')
        if change:
            change(w)
        getattr(w, step)(ok=False, needle=needle, **kw)
        if source is not published:
            w.assert_nothing_public()
        shutil.rmtree(w.base)

    def state(fn):
        def change(w):
            with w.edit() as s:
                fn(s)
        return change
    run = lambda **fields: state(lambda s: s['runs']['1001'].update(fields))
    # Start: intent, reviewers, main, CI. Nothing is found by guessing.
    case(signed, 'plan', "was started for '3.3.1'", version='3.3.1')
    case(signed, 'plan', 'has no required reviewer', state(lambda s: s['environments']['production-publish'].update(protection_rules=[])))
    case(signed, 'plan', 'has no required reviewer', state(lambda s: s['environments']['production-signing'].update(protection_rules=[{'type': 'wait_timer'}])))
    case(signed, 'plan', 'lets an administrator skip the approval', state(lambda s: s['environments']['production-publish'].update(can_admins_bypass=True)))
    case(signed, 'plan', 'lets an administrator skip the approval', state(lambda s: s['environments']['production-signing'].pop('can_admins_bypass')))
    case(signed, 'plan', 'must allow only the branch main', state(lambda s: s['branches'].append({'name': 'release/*', 'type': 'branch'})))
    case(signed, 'plan', 'must be limited to main', state(lambda s: s['environments']['production-publish'].update(deployment_branch_policy=None)))
    case(signed, 'plan', 'only on main', GITHUB_REF='refs/heads/feature')
    for status in ('in_progress', 'queued', 'waiting', 'requested', 'pending'):
        case(signed, 'plan', f'CI run 1001 of this commit is {status.replace("_", " ")}', run(status=status, conclusion=None))
    for conclusion in ('failure', 'cancelled', 'timed_out', 'neutral', 'skipped', 'action_required'):
        case(signed, 'plan', f'The newest CI run 1001 of this commit ended with {conclusion}', run(conclusion=conclusion))
    for fields in (dict(event='push'), dict(event='schedule'), dict(path='.github/workflows/rapid-ci.yml'), dict(event='pull_request'), dict(event='pull_request_target'), dict(event='workflow_run'), dict(head_branch='feature'), dict(head_sha='b' * 40), dict(path='.github/workflows/other.yml'), dict(head_repository={'full_name': 'another/fork'})):
        case(signed, 'plan', 'There is no CI for this commit on main', run(**fields))
    case(signed, 'plan', 'has no start time', run(run_started_at=None))
    case(signed, 'plan', 'cannot be listed completely', state(lambda s: s.update(runCount=101)))

    # F07: a second run of the same commit. The green one of before never hides it, neither at the start nor
    # after the approval; a run that was started again counts from its new start.
    def second(minutes=5, **fields):
        def do(s):
            stamp = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() + 60 * minutes))
            s['runs']['1002'] = dict(s['runs']['1001'], **dict(dict(id=1002, run_started_at=stamp), **fields))
        return state(do)
    for step, source in (('plan', signed), ('publish', ready)):
        for fields, needle in ((dict(conclusion='failure'), 'The newest CI run 1002 of this commit ended with failure'), (dict(conclusion='cancelled'), 'The newest CI run 1002 of this commit ended with cancelled'),
                               (dict(status='queued', conclusion=None), 'CI run 1002 of this commit is queued'), (dict(status='in_progress', conclusion=None), 'CI run 1002 of this commit is in progress'),
                               (dict(conclusion='timed_out'), 'The newest CI run 1002'), (dict(id=900, conclusion='failure'), 'The newest CI run 900'),
                               (dict(minutes=-60, status='in_progress', conclusion=None), 'CI run 1002 of this commit is in progress')):
            case(source, step, needle, second(**fields))
        # It says success, but nothing of it can be verified.
        case(source, step, 'Expected exactly one artifact ci-results-1 in run 1002', lambda w: (second()(w), state(lambda s: s['jobs'].update({'1002': s['jobs']['1001']}))(w)))
    def accepted(source, step, change, **kw):
        nonlocal count
        count += 1
        w = source.copy(source.base.parent / f'case-{count}')
        change(w)
        getattr(w, step)(**kw)
        shutil.rmtree(w.base)
    accepted(signed, 'plan', second(minutes=-60, conclusion='failure'))  # corrected by the newer green one
    accepted(signed, 'plan', second(event='pull_request', status='in_progress', head_branch='feature', conclusion=None))  # not a run of main
    accepted(signed, 'plan', second(head_repository={'full_name': 'another/fork'}, conclusion='failure'))
    accepted(signed, 'plan', second(event='push', conclusion='failure'))  # only a run that was started by hand decides
    accepted(ready, 'publish', lambda w: (time.sleep(1.1), w.ci(run='1002')))  # a complete newer run while the approval waited
    for fields in (dict(conclusion='failure'), dict(conclusion='skipped'), dict(status='queued'), dict(runner_group_name='self-hosted'), dict(head_sha='b' * 40)):
        case(signed, 'plan', 'is not a success on a GitHub-hosted runner', state(lambda s, fields=fields: s['jobs']['1001'][0].update(fields)))
    case(signed, 'plan', 'has a step without success', state(lambda s: s['jobs']['1001'][1]['steps'].append({'conclusion': 'failure'})))
    case(signed, 'plan', 'CI jobs differ from the contract', state(lambda s: s['jobs']['1001'].pop()))
    case(signed, 'plan', 'CI jobs differ from the contract', state(lambda s: s['jobs']['1001'][0].update(name='renamed')))
    named = lambda name: lambda s: next(a for a in s['artifacts'] if a['name'].startswith(name))
    case(signed, 'plan', 'is expired, too large or from another run', state(lambda s: named('ci-results')(s).update(expired=True)))
    case(signed, 'plan', 'is expired, too large or from another run', state(lambda s: named('ci-results')(s)['workflow_run'].update(head_sha='b' * 40)))
    case(signed, 'plan', 'is expired, too large or from another run', state(lambda s: named('ci-results')(s).update(size_in_bytes=10 ** 9)))
    case(signed, 'plan', 'download differs from its digest', state(lambda s: named('ci-results')(s).update(digest='sha256:' + '0' * 64)))
    case(signed, 'plan', 'Expected exactly one artifact', state(lambda s: s['artifacts'].append(dict(named('ci-results')(s), id=9))))
    # What a later scan of the integration image needs is attested too.
    case(signed, 'plan', 'network is unreachable', state(lambda s: s.update(offline='gh')))
    # Attestations: the subject, the workflow, the commit, the branch, the repository, the runner, the run.
    for fields in (dict(digest='0' * 64), dict(workflow=RELEASE), dict(commit='b' * 40), dict(ref='refs/heads/feature'), dict(repo='another/fork'), dict(runner='self-hosted')):
        case(signed, 'plan', 'no matching attestation', state(lambda s, fields=fields: s['attestations'][0].update(fields)))
    case(signed, 'plan', 'no matching attestation', state(lambda s: s['attestations'].clear()))
    for fields in (dict(run='9'), dict(attempt=2)):
        case(signed, 'plan', 'from another run or attempt', state(lambda s, fields=fields: s['attestations'][0].update(fields)))
    # An attested result of a run that did less than the contract.
    for needle, change in (('mandatory tests without a result', lambda d: d['tests'].pop('server.browser')), ('is not PASS', lambda d: d['tests']['server.browser'].update(result='SKIPPED')),
                           ('integration image: findings', lambda d: d['scans']['integration']['severities'].update(LOW=1))):
        def change_ci(w, change=change):
            with w.edit() as s:
                s['artifacts'] = [a for a in s['artifacts'] if not a['name'].startswith('ci-results')]
            w.ci(change=change)
        case(signed, 'plan', needle, change_ci)
    # The candidate job.
    fresh = lambda w: shutil.rmtree(w.base / 'runner-candidate-2002-1')
    case(signed, 'candidate', 'does not match the pinned public key', fresh, key='lab')
    for severity in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'):
        finding = {'VulnerabilityID': 'CVE-0000-0001', 'Severity': severity, 'PkgName': 'fixture', 'InstalledVersion': '1.0', 'PkgPath': 'usr/lib/fixture'}
        case(signed, 'candidate', 'CVE rule refused the scan: CVE-0000-0001 in fixture 1.0', lambda w, finding=finding: (fresh(w), state(lambda s: s.update(findings=[finding]))(w)))
        case(ready, 'publish', 'CVE rule refused the scan: CVE-0000-0001 in fixture 1.0', state(lambda s, finding=finding: s.update(findings=[finding])))
        # A vulnerability that became known after the green CI, in the image that only CI has built.
        late = {'VulnerabilityID': 'CVE-0000-0002', 'PkgName': 'musl', 'InstalledVersion': '1.2.6-r7', 'Severity': severity}
        case(ready, 'publish', '1 findings: CVE-0000-0002 ' + severity, state(lambda s, late=late: s.update(integrationFindings=[late])))
    case(signed, 'candidate', 'database is not current', lambda w: (fresh(w), state(lambda s: s.update(staleDatabase=True))(w)))
    case(signed, 'candidate', 'another image', lambda w: (fresh(w), state(lambda s: s.update(scanOther='ghcr.io/other@sha256:' + '1' * 64))(w)))
    case(signed, 'candidate', 'must already exist and be private', lambda w: (fresh(w), state(lambda s: s.update(api={'users/example/packages/container/patchplan-home-candidate': {'visibility': 'public'}}))(w)))
    # The acceptance of the candidate.
    for result in ('FAIL', 'PARTIAL'):
        case(signed, 'accept', '', state(lambda s, result=result: s.update(agentResult={'patch-exact': result})))
    case(signed, 'accept', 'no matching attestation', state(lambda s: s['attestations'][2].update(digest='0' * 64)))
    case(signed, 'accept', 'no matching attestation', state(lambda s: s['attestations'][1].update(digest='0' * 64)))
    case(signed, 'accept', 'another run or attempt', state(lambda s: s['attestations'][2].update(run='1999')))
    case(signed, 'accept', 'Expected exactly one artifact candidate-1', state(lambda s: named('candidate-')(s).update(name='candidate-2-NOT-RELEASE-APPROVED')))

    def replace_zip(name, change):
        """Exchange an artifact together with its digest: only the attestation and the hashes are left."""
        def do(w):
            with w.edit() as s:
                a = next(a for a in s['artifacts'] if a['name'].startswith(name))
                f = w.fake / 'artifacts' / str(a['id'])
                with zipfile.ZipFile(f) as z:
                    files = {n: z.read(n) for n in z.namelist()}
                links = change(files) or {}
                with zipfile.ZipFile(f, 'w') as z:
                    for n, b in files.items():
                        i = zipfile.ZipInfo(n)
                        i.external_attr = links.get(n, 0o100600) << 16
                        z.writestr(i, b)
                a.update(digest='sha256:' + sha(f.read_bytes()), size_in_bytes=f.stat().st_size)
        return do
    scan = 'scan/server-image.trivy.json'
    case(signed, 'accept', 'Candidate files differ from the attested list', replace_zip('candidate-', lambda f: f.update({scan: b'{}'})))
    case(signed, 'accept', 'Candidate files differ from the attested list', replace_zip('candidate-', lambda f: f.pop(scan) and None))
    case(signed, 'accept', 'Unexpected file in archive', replace_zip('candidate-', lambda f: f.update({'notes.txt': b'x'})))
    case(signed, 'accept', 'Unsafe path in archive', replace_zip('candidate-', lambda f: f.update({'../candidate.json': b'x'})))
    case(signed, 'accept', 'nonregular entry', replace_zip('candidate-', lambda f: {scan: 0o120777}))
    # The approval: everything again, live. An evidence file without its attestation is worth nothing.
    case(ready, 'publish', 'no matching attestation', state(lambda s: s['attestations'].pop()))
    case(ready, 'publish', 'no matching attestation', replace_zip('release-evidence', lambda f: f.update({'release-evidence.json': f['release-evidence.json'].replace(b'3.3.0', b'3.3.9')})))
    case(ready, 'publish', 'missing or altered file ci/ci-results.json', replace_zip('release-evidence', lambda f: f.update({'ci/ci-results.json': b'{}'})))
    case(ready, 'publish', 'other files than the manifest names', replace_zip('release-evidence', lambda f: f.update({'ci/extra.json': b'{}'})))
    # The kept integration image: gone, or no longer the bytes of the attested results.
    case(ready, 'publish', 'is expired, too large or from another run', state(lambda s: named('integration-image')(s).update(expired=True)))
    case(ready, 'publish', 'Expected exactly one artifact integration-image-1', state(lambda s: named('integration-image')(s).update(name='other')))
    for n in ('image.tar', 'identity.json', 'apk.txt'):
        case(ready, 'publish', 'The integration image is not the one of the attested CI results', replace_zip('integration-image', lambda f, n=n: f.update({n: f[n] + b' '})))
    # The publishing identity: missing, the owner, too many rights, no end, or not the account of the registry.
    case(ready, 'publish', 'BLOCKED: the environment production-publish has no PATCHPLAN_PUBLISH_TOKEN', token='')
    for needle, change in (('does not belong to the separate account', lambda x: x.update(login='example')), ('does not belong to the separate account', lambda x: x.update(login='stranger')),
                           ('must have the scope write:packages and no other', lambda x: x['head'].update({'X-Oauth-Scopes': 'repo, write:packages'})), ('must have the scope write:packages and no other', lambda x: x['head'].update({'X-Oauth-Scopes': 'write:packages, delete:packages'})),
                           ('must have the scope write:packages and no other', lambda x: x['head'].pop('X-Oauth-Scopes')), ('has no expiry date', lambda x: x['head'].pop('Github-Authentication-Token-Expiration'))):
        case(ready, 'publish', needle, state(lambda s, change=change: change(s['publisher'])), at='copy')
    case(ready, 'publish', 'No successful trusted CI', run(conclusion='failure'))
    case(ready, 'publish', 'Expected exactly one artifact ci-results-2', run(run_attempt=2))
    case(ready, 'publish', 'has no required reviewer', state(lambda s: s['environments']['production-publish'].update(protection_rules=[])))
    case(ready, 'publish', 'Expected exactly one artifact release-evidence-2', evidence=2)
    case(ready, 'publish', 'Expected exactly one artifact release-evidence-1 in run 3003', run='3003')
    case(ready, 'publish', 'scan', state(lambda s: s.update(scanOther='ghcr.io/other@sha256:' + '1' * 64)))
    case(ready, 'publish', 'database is not current', state(lambda s: s.update(staleDatabase=True)))
    case(ready, 'publish', 'network is unreachable', state(lambda s: s.update(offline='gh')))

    def newer_main(w):
        old = w.head
        w.commit('later', **{'README.md': 'later'})
        w.git('switch', '-q', '--detach', old)
    case(ready, 'publish', 'main has a newer commit', newer_main)
    case(signed, 'plan', 'main has a newer commit', newer_main)
    # Registry: other bytes behind the approved digest, another image pulled, a tag that is taken.
    staged = lambda s: s['blobs'][next(iter(s['tags'][STAGING].values()))]
    case(ready, 'publish', 'Registry manifest bytes differ', state(lambda s: staged(s).update(data=base64.b64encode(b'{"altered":1}').decode())))

    def other_config(s):
        config = next(d for d, b in s['blobs'].items() if b'"os"' in base64.b64decode(b['data']) and b'SYNTHETIC' in base64.b64decode(b['data']) and b'layers' not in base64.b64decode(b['data']) and b'manifests' not in base64.b64decode(b['data']))
        s['blobs'][config]['data'] = base64.b64encode(b'{"os":"linux","architecture":"amd64"}').decode()
    case(ready, 'publish', 'config blob size or SHA-256 differs', state(other_config))
    for change, needle in ((lambda s: s['tags'].update({PUBLIC: {'3.3.0': 'sha256:' + '5' * 64}}), 'already names other content'),
                           (lambda s: s['releases'].append(dict(id=9, tag_name='v3.3.0', draft=True, target_commitish='b' * 40, published_at=None, assets=[])), 'has other content'),
                           (lambda s: s['releases'].append(dict(id=9, tag_name='v3.3.0', draft=False, target_commitish='b' * 40, published_at='x', assets=[])), 'already published with other content')):
        count += 1
        w = ready.copy(ready.base.parent / f'case-{count}')
        state(change)(w)
        before = w.state()
        w.publish(ok=False, needle=needle)
        after = w.state()
        assert (after['tags'], after['releases']) == (before['tags'], before['releases']) and not {'copy', 'create', 'upload', 'publish'} & set(after['calls'])
        shutil.rmtree(w.base)

    def git_tag(w):
        subprocess.run(['git', '-C', w.origin, 'tag', 'v3.3.0', w.approved + '~1'], check=True)
    case(ready, 'publish', 'names another commit', git_tag)
    # Policy, before the key and again before the publication: missing, unknown, from another history, older
    # than a change of the control chain, or judged by a commit that approves itself.
    first = ready.git('rev-parse', 'HEAD~1')
    for source, step, extra in ((signed, 'candidate', dict(stop='policy')), (ready, 'publish', dict(at='policy'))):
        def clean(w, step=step):
            shutil.rmtree(w.base / f'runner-{step}-2002-1', ignore_errors=True)
        for revision, needle in (('', 'BLOCKED: this environment has no variable PATCHPLAN_POLICY_REVISION'), ('main', 'BLOCKED: this environment has no variable'), ('0' * 40, 'invalid reference'), (first, 'differs from the approved policy revision')):
            case(source, step, needle, clean, revision=revision, **extra)

        def unrelated(w, clean=clean):
            clean(w)
            tree = w.git('rev-parse', 'HEAD^{tree}')
            (w.base / 'unrelated').write_text(w.git('commit-tree', tree, '-m', 'the same files without the history'))
        count += 1
        w = source.copy(source.base.parent / f'case-{count}')
        unrelated(w)
        getattr(w, step)(ok=False, needle='is not part of the history of the release commit', revision=(w.base / 'unrelated').read_text(), **extra)
        for name, change in (('a checker that approves itself', {'scripts/risk-release.py': lambda t: t.replace('    if changed:\n', '    if False:\n')}), ('a weaker rule', {'release/risk-policy.json': lambda t: t.replace('scripts/.+', 'scripts/release-gate')}),
                             ('a Windows test that only ends', {'scripts/windows-upgrade-recovery.test.ps1': lambda t: 'exit 0\n'}), ('another scanner', {'Dockerfile': lambda t: t.replace('RUN bash /tmp/build-scanner.sh', 'RUN mkdir /out; cp /bin/true /out/trivy')})):
            count += 1
            w = source.copy(source.base.parent / f'case-{count}')
            clean(w)
            files = {n: edit((w.src / n).read_text()) for n, edit in change.items()}
            assert all((w.src / n).read_text() != t for n, t in files.items())
            w.commit(name, **files)
            getattr(w, step)(ok=False, needle='The release chain differs from the approved policy revision', **extra)
            shutil.rmtree(w.base)
    # Signed under one approved revision, published under another: both are good, but they are not the same.
    count += 1
    w = signed.copy(signed.base.parent / 'two-policies')
    shutil.rmtree(w.base / 'runner-candidate-2002-1')
    with w.edit() as s:
        s['artifacts'] = [a for a in s['artifacts'] if not a['name'].startswith(('candidate', 'ci-results', 'integration'))]
        s['attestations'], s['runs'], s['jobs'] = [], {}, {}
    shutil.rmtree(w.base / 'integration-1001-1')
    w.commit('documentation', **{'README.md': 'the policy is the same here'})
    w.ci(run='1002')
    w.candidate()
    w.accept()
    w.publish(revision=w.head, ok=False, needle='signed under another release policy than the one approved for publishing')
    # A product file named as a Python module beside the package builder. The policy refuses it; and if the
    # owner had approved it, it must still not run in the step that has the signing key.
    count += 1
    n = signed.copy(signed.base.parent / 'shadow')
    shutil.rmtree(n.base / 'runner-candidate-2002-1')
    shutil.rmtree(n.base / 'integration-1001-1')
    with n.edit() as s:
        s['artifacts'], s['attestations'], s['runs'], s['jobs'] = [], [], {}, {}
    marker = n.base / 'ran-beside-the-key'
    n.commit('a new file', **{f'packaging/{m}.py': f'open({str(marker)!r}, "a").write({m!r})\nraise SystemExit(1)\n' for m in ('hashlib', 'json', 'zipfile', 'base64')})
    n.ci(run='1002')
    n.candidate(ok=False, stop='policy', needle='The release chain differs from the approved policy revision')
    n.candidate(revision=n.head, attempt=2)
    assert not marker.exists(), 'product code ran beside the signing key'
    shutil.rmtree(n.base)
    # The identity of the candidate job cannot write the public package; that is a right of the registry.
    count += 1
    index = next(iter(w.state()['tags'][STAGING].values()))
    auth = w.base / 'runner-candidate-2002-1/docker/config.json'
    w.job('candidate', 'skopeo', 'copy', '--all', '--preserve-digests', '--src-authfile', auth, '--dest-authfile', auth, f'docker://{STAGING}@{index}', f'docker://{PUBLIC}:3.3.0', ok=False, needle='denied: permission_denied: write_package')
    w.assert_nothing_public()
    # After the publication: the same version again, and the next one before the ledger is merged.
    case(published, 'plan', 'has already been published or its publication was interrupted: reservation, image tag, Git tag, GitHub release or draft exists')
    assert '::warning::The release is complete' in (lambda w: (state(lambda s: s.update(noPulls=True))(w), w.publish())[1])(ready.copy(ready.base.parent / 'no-pulls'))
    w = published.copy(published.base.parent / 'forgotten')
    package = w.src / 'package.json'
    w.commit('next version without the ledger', **{'package.json': package.read_text().replace('"version": "3.3.0"', '"version": "3.3.1"')})
    w.ci(run='1002')
    w.plan(run='2005', ok=False, needle='3.3.0 is reserved in the branch ledger/v3.3.0; merge its pull request first')
    w.candidate(run='2005', ok=False, needle='is published but not entered in')
    # A reservation is never changed, and a branch of another form is no reservation.
    w = ready.copy(ready.base.parent / 'reserved')
    w.git('switch', '-q', '-c', 'other')
    (w.src / 'release/published-packages.json').write_text(json.dumps({'schema': 'patchplan-home-published-packages-v1', 'releases': [dict(product='3.3.0', packages='3.3.0', releaseIndexSha256='6' * 64, commit=w.approved)]}))
    w.git('commit', '-qam', 'another reservation')
    w.git('push', '-q', 'origin', 'HEAD:refs/heads/ledger/v3.3.0')
    w.git('switch', '-q', 'main')
    w.publish(ok=False, at='copy', needle='is reserved for other packages or another commit')
    w.assert_nothing_public()
    w.git('push', '-q', 'origin', 'other:refs/heads/ledger/3.3')
    w.plan(ok=False, needle='Unknown branch ledger/3.3')
    count += 5
    failed = [w.exception() for w in waiting if w.exception()]
    assert not failed, '\n'.join(map(repr, failed))
    print(f'PASS (simulated): {count} releases with a wrong start, CI, attestation, artifact, scan, registry, policy or version are refused by the real scripts, and nothing becomes public')


if __name__ == '__main__':
    os.umask(0o022)
    work = Path(tempfile.mkdtemp(prefix='flow-', dir=os.path.expanduser('~')))
    try:
        signed, ready, published, w = normal(work)
        publication_checks(published)
        next_releases(w)
        interrupted(ready)
        one_pull_request(published)
        refusals(signed, ready, published)
    finally:
        shutil.rmtree(work, ignore_errors=True)
