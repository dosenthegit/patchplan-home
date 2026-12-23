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
def git(*x): return subprocess.run(['git', '-C', state['origin'], *x], capture_output=True, text=True)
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
        assert a[:3] == ['copy', '--all', '--preserve-digests'], a
        source, (name, _, tag) = a[-2][len('docker://'):], a[-1][len('docker://'):].rpartition(':')
        d = digest(source)
        def copy():
            for x in (d, *(m['digest'] for m in json.loads(blob(d))['manifests'])):
                if x in state['blobs']: state['blobs'][x]['in'].append(name)
            if tag in state['tags'].setdefault(name, {}): state['calls'].append('OVERWRITE')
            state['tags'][name][tag] = d
        step('copy', copy)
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
    elif e == P: put({'owner': {'login': R.split('/')[0], 'type': 'User'}})
    elif e == P + '/git/ref/heads/main': put({'object': {'type': 'commit', 'sha': git('rev-parse', 'refs/heads/main').stdout.strip()}})
    elif e.startswith(P + '/compare/'): put({'status': 'ahead' if git('merge-base', '--is-ancestor', e.split('/')[-1].split('...')[0], 'refs/heads/main').returncode == 0 else 'diverged'})
    elif m := re.fullmatch(P + '/environments/([a-z-]+)', e): put(state['environments'][m[1]])
    elif e.endswith('/deployment-branch-policies'): put({'branch_policies': state['branches']})
    elif e.startswith(P + '/actions/workflows/ci.yml/runs?'): put({'workflow_runs': list(state['runs'].values())})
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
elif a[:2] == ['pr', 'list']: print('\n'.join('1' for p in state['pulls'] if p == opt('--head')))
elif a[:2] == ['pr', 'create']:
    if state.get('noPulls'): sys.exit('GitHub Actions is not permitted to create or approve pull requests')
    state['pulls'].append(opt('--head')); save()
elif a[:2] == ['workflow', 'run']: state['calls'].append('workflow ' + a[2] + ' ' + opt('--ref')); save()
else: sys.exit('unexpected ' + tool + ' ' + ' '.join(a))
'''
BUILD = r'''
import runpy
AF = runpy.run_path('scripts/acceptance_fixture.py')
args = dict(x.split('=', 1) for i, x in enumerate(a) if a[i - 1] == '--build-arg')
_, externals = AF['GATE']['check_dockerfile'](Path('Dockerfile').read_text())
commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
name, _, tag = opt('--tag').rpartition(':')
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
ref = a[-1]; manifest = json.loads(__import__('base64').b64decode(state['blobs'][ref.split('@')[1]]['data']))
if opt('--format') == 'cyclonedx':
    Path(opt('--output')).write_text(json.dumps({'bomFormat': 'CycloneDX', 'components': [{'name': 'SIMULATED'}], 'metadata': {'component': {'properties': [{'name': 'aquasecurity:trivy:RepoDigest', 'value': ref}]}}}))
    sys.exit()
db = Path(opt('--cache-dir')) / 'db'; db.mkdir(parents=True)
stale = 60 * 24 * 3 if state.get('staleDatabase') else 0
(db / 'metadata.json').write_text(json.dumps({'Version': 2, 'UpdatedAt': z(-300 - stale), 'NextUpdate': z(1000 - stale), 'DownloadedAt': z()}))
report = {'SchemaVersion': 2, 'CreatedAt': z(), 'ArtifactName': state.get('scanOther', ref), 'ArtifactType': 'container_image',
          'Metadata': {'ImageID': manifest['config']['digest'], 'RepoDigests': [ref], 'ImageConfig': {'config': {'Env': ['SIMULATED-PRIVATE']}}},
          'Results': [{'Target': 'simulated (alpine 3.25)', 'Class': 'os-pkgs', 'Type': 'alpine', 'Packages': [{'Name': 'musl'}], 'Vulnerabilities': state.get('findings', [])},
                      {'Target': 'Node.js', 'Class': 'lang-pkgs', 'Type': 'node-pkg', 'Packages': [{'Name': 'pdf-lib'}]},
                      {'Target': 'usr/local/bin/trivy', 'Class': 'lang-pkgs', 'Type': 'gobinary', 'Packages': [{'Name': 'stdlib', 'Version': 'v1.27.5'}, {'Name': 'golang.org/x/net', 'Version': 'v0.64.0'}]}]}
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
        for n in ('docker', 'skopeo', 'gh', 'sudo'):
            (self.bin / n).write_text(FAKE)
            (self.bin / n).chmod(0o755)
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
        first = self.commit('first')
        policy = json.loads((self.src / 'release/risk-policy.json').read_text())
        policy['initialBaseline'] = first
        (self.src / 'release/risk-policy.json').write_text(json.dumps(policy))
        self.roots = roots
        reviewers = {'protection_rules': [{'type': 'required_reviewers', 'reviewers': [{'type': 'User'}]}], 'deployment_branch_policy': {'custom_branch_policies': True, 'protected_branches': False}}
        self.write(dict(repo=REPO, origin=str(self.origin), now=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), calls=[], tags={}, blobs={}, releases=[], artifacts=[], attestations=[], pulls=[], runs={}, jobs={}, next=100,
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
        (auth / 'config.json').write_text('{}')
        keys = {k: self.roots[r]['publicKey'] for k, r in (('PRODUCTION_PUBKEY', 'production'), ('ACCEPTANCE_PUBKEY', 'acceptance'), ('LAB_PUBKEY', 'lab'))} if name in ('candidate', 'publish') else {}
        full = dict(PATH=f'{self.bin}:{os.environ["PATH"]}', HOME=str(temp), FAKE=str(self.fake), GITHUB_REPOSITORY=REPO, GITHUB_SHA=self.head, GITHUB_REF='refs/heads/main', GITHUB_RUN_ID=run, GITHUB_RUN_ATTEMPT=str(attempt), GITHUB_JOB=name,
                    GITHUB_WORKSPACE=str(self.src), GITHUB_OUTPUT=str(temp / 'output'), RUNNER_TEMP=str(temp), DOCKER_CONFIG=str(auth), GH_TOKEN='simulated', **keys)
        full.update(env)
        done = subprocess.run([str(c) for c in command], cwd=self.src, env=full, capture_output=True, text=True)
        text = done.stdout + done.stderr
        assert 'simulated' not in text and base64.b64encode(b'x-access-token:simulated').decode() not in text.replace('::add-mask::', '\n').split('\n', 1)[-1] or name == 'ledger', 'token in the log'
        if ok:
            assert done.returncode == 0, (name, command, text[-3000:])
        else:
            assert done.returncode != 0 and needle in text, (name, needle, text[-3000:])
        return text

    def pipeline(self, name, *args, **kw):
        return self.job(name, sys.executable, '-I', 'scripts/production-pipeline.py', *args, **kw)

    def ci(self, run='1001', attempt=1, change=None, commit=None, **fields):
        """A finished CI run of the head of main with complete synthetic results in the real format."""
        AF = runpy.run_path(str(self.src / 'scripts/acceptance_fixture.py'))
        raw = (self.src / 'release/ci-contract.json').read_bytes()
        contract = json.loads(raw)
        doc = AF['ci_results'](contract, raw, self.head, REPO, time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() - 60)), run=run, attempt=attempt)
        if change:
            change(doc)
        f = self.base / 'ci-results.json'
        f.write_text(json.dumps(doc))
        self.upload(f, f'ci-results-{attempt}', run)
        self.attest(sha(f.read_bytes()), CI, run, attempt)
        with self.edit() as s:
            s['runs'][run] = dict(dict(id=int(run), run_attempt=attempt, head_sha=self.head, head_branch='main', path=CI, event='push', status='completed', conclusion='success', head_repository={'full_name': REPO}), **fields)
            s['jobs'][run] = [dict(name=n, status='completed', conclusion='success', head_sha=self.head, runner_group_name='GitHub Actions', steps=[{'conclusion': 'success'}]) for n in [*contract['jobs'], 'release-readiness']]

    @property
    def head(self): return self.git('rev-parse', 'HEAD')

    # The jobs of the release workflow, step by step as the workflow runs them.
    def plan(self, version='', **kw):
        if not version:
            version = json.loads((self.src / 'package.json').read_text())['version']
        pipeline = 'python3 -I scripts/production-pipeline.py '
        return self.job('plan', 'bash', '-c', f'set -e; {pipeline} start {version}; {pipeline} verify-ci {self.base}/ci-plan-{time.time_ns()}', **kw)

    def candidate(self, run='2002', attempt=1, key='production', **kw):
        temp = self.base / f'runner-candidate-{run}-{attempt}'
        work = temp / 'patchplan-release'
        work.mkdir(parents=True)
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
        out = self.job('candidate', 'bash', 'scripts/production-candidate.sh', run=run, attempt=attempt, **kw)
        if kw.get('ok') is False:
            return out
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
            (self.base / f'runner-accept-{run}-{attempt}/patchplan-release-publish').mkdir()
            before = self.state()['calls']
            rehearsed = self.job('accept', 'bash', 'scripts/production-publish.sh', run=run, attempt=attempt, POLICY_REVISION=self.head, EVIDENCE_ATTEMPT=str(attempt), REHEARSAL='true')
            assert 'APPROVED: evidence' in rehearsed and 'REHEARSED, NOT PUBLISHED' in rehearsed and self.state()['calls'] == before
        return out

    def publish(self, run='2002', attempt=1, revision=None, evidence=1, **kw):
        (self.base / f'runner-publish-{run}-{attempt}/patchplan-release-publish').mkdir(parents=True)
        out = self.job('publish', 'bash', 'scripts/production-publish.sh', run=run, attempt=attempt, POLICY_REVISION=revision or self.approved, EVIDENCE_ATTEMPT=str(evidence), **kw)
        if kw.get('ok') is not False:
            f = self.base / f'runner-publish-{run}-{attempt}/patchplan-release-publish/release-receipt.json'
            self.attest(sha(f.read_bytes()), RELEASE, run, attempt)
            self.upload(f, f'release-receipt-{attempt}', run)
        return out

    def ledger(self, run='2002', attempt=1, receipt=1, **kw):
        out = self.job('ledger', 'bash', 'scripts/production-ledger.sh', run=run, attempt=attempt, RECEIPT_ATTEMPT=str(receipt), **kw)
        self.git('switch', '-q', '--discard-changes', 'main')
        return out

    def release(self, run):
        self.plan(run=run); self.candidate(run=run); self.accept(run=run); self.publish(run=run); self.ledger(run=run)
        self.merge_ledger()

    def merge_ledger(self):
        version = json.loads((self.src / 'package.json').read_text())['version']
        self.git('fetch', '-q', 'origin', 'ledger/v' + version)
        self.git('merge', '-q', '--ff-only', 'FETCH_HEAD')
        self.git('push', '-q', 'origin', 'main')

    def assert_nothing_public(self):
        s = self.state()
        assert not s['tags'].get(PUBLIC) and not s['releases'] and not {'copy', 'create', 'upload', 'publish'} & set(s['calls']), s['calls']

    def assert_published(self, version, assets=None):
        s = self.state()
        releases = [r for r in s['releases'] if r['tag_name'] == 'v' + version]
        assert len(releases) == 1 and releases[0]['draft'] is False and 'OVERWRITE' not in s['calls'], releases
        index = s['tags'][PUBLIC][version]
        assert index in s['tags'][STAGING].values() and self.git('ls-remote', 'origin', 'refs/tags/v' + version).split()[0] == releases[0]['target_commitish']
        names = {a['name'] for a in releases[0]['assets']}
        assert {'RELEASE-INDEX.json', 'RELEASE-INDEX.sig', 'RELEASE-TRUST.txt', 'APPROVED-IMAGE.txt'} <= names and len(names) == len(releases[0]['assets'])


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
    w.ledger()
    s = w.state()
    assert s['pulls'] == ['ledger/v3.3.0'] and s['calls'][-1] == 'workflow ci.yml ledger/v3.3.0' and w.git('ls-remote', 'origin', 'refs/heads/main').split()[0] == w.head
    assert 'already has the entry' in w.ledger(attempt=2) and w.state()['pulls'] == ['ledger/v3.3.0']
    released = w.head
    w.merge_ledger()
    w.git('switch', '-q', '--detach', released)
    assert 'already has 3.3.0' in w.ledger(attempt=3)
    print('PASS (simulated): one start leads from green CI to a published release and a ledger proposal, without an ID, a manual test or a write to main')
    return signed, ready, published, w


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
    product = lambda old, new: change('package.json', (f'"version": "{old}"', f'"version": "{new}"'))
    # The released version again: refused at once.
    w.commit('documentation', **{'README.md': 'changed'})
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
    # A new base image: every group that it can reach, and again the same packages.
    product('3.3.2', '3.3.3')
    digest = next(l for l in (w.src / 'Dockerfile').read_text().splitlines() if l.startswith('FROM node:') and ' AS build' in l).split('@sha256:')[1].split()[0]
    text = (w.src / 'Dockerfile').read_text()
    w.commit('base image', Dockerfile=text.replace(digest, 'd' * 64))
    assert {'R-SERVER', 'R-BUILD', 'R-LINUX', 'R-WINDOWS'} <= set(risk()['groups']) and not risk()['protectedChanges']
    w.ci(run='1006')
    w.release('2006')
    assert entry('3.3.3')['packages'] == '3.3.2' and [r['product'] for r in json.loads((w.src / 'release/published-packages.json').read_text())['releases']] == ['3.3.0', '3.3.1', '3.3.2', '3.3.3']
    print('PASS (simulated): four releases under one approved policy: the first, a server patch and a new base image with byte-identical packages, and changed agents with a new package version; a repeated version and changed agents without a new version are refused')


def interrupted(ready):
    """Every write can fail before or after its effect. The same run finishes exactly the approved bytes."""
    assets = None
    for number, fault in enumerate((['before', 'copy', 1], ['after', 'copy', 1], ['before', 'create', 1], ['after', 'create', 1], ['before', 'upload', 1], ['after', 'upload', 4], ['before', 'publish', 1], ['after', 'publish', 1])):
        w = ready.copy(ready.base.parent / f'fault-{number}')
        with w.edit() as s:
            s['fault'] = fault
        w.publish(ok=False, needle='SIMULATED interruption')
        halfway = w.state()
        if fault == ['after', 'copy', 1]:
            # Another run cannot take over a half-finished version, and a new commit on main does not end it.
            w.pipeline('plan', 'start', '3.3.0', run='3003', ok=False, needle='Finish it in the same run')
            newer = w.copy(ready.base.parent / 'fault-main')
            release = newer.head
            newer.commit('later', **{'README.md': 'later'})
            newer.git('switch', '-q', '--detach', release)
            newer.publish(attempt=2)
            newer.assert_published('3.3.0')
        w.publish(attempt=2)
        w.assert_published('3.3.0')
        found = sorted((a['name'], a['digest']) for a in w.state()['releases'][0]['assets'])
        assets = assets or found
        assert found == assets and w.state()['tags'][PUBLIC] == (halfway['tags'].get(PUBLIC) or w.state()['tags'][PUBLIC])
        shutil.rmtree(w.base)
    print('PASS (simulated): eight interruptions of the publication: the same run completes the same bytes, nothing is overwritten, another run is refused')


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
    case(signed, 'plan', 'must allow only the branch main', state(lambda s: s['branches'].append({'name': 'release/*', 'type': 'branch'})))
    case(signed, 'plan', 'must be limited to main', state(lambda s: s['environments']['production-publish'].update(deployment_branch_policy=None)))
    case(signed, 'plan', 'only on main', GITHUB_REF='refs/heads/feature')
    case(signed, 'plan', 'CI for this commit is still running', run(status='in_progress', conclusion=None))
    for fields in (dict(conclusion='failure'), dict(conclusion='cancelled'), dict(conclusion='timed_out'), dict(conclusion='neutral'), dict(event='pull_request'), dict(event='schedule'), dict(head_branch='feature'), dict(head_sha='b' * 40),
                   dict(path='.github/workflows/other.yml'), dict(head_repository={'full_name': 'another/fork'})):
        case(signed, 'plan', 'There is no green CI for this commit', run(**fields))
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
    # Policy: missing, unknown, from another history, or older than a change of the release chain.
    for revision in ('0' * 40, 'main'):
        case(ready, 'publish', 'approved policy revision is missing', revision=revision)
    w = ready.copy(ready.base.parent / 'policy')
    w.publish(revision=w.git('rev-parse', 'HEAD~1'), ok=False, needle='differs from the approved policy revision')
    w.assert_nothing_public()
    # The step of the workflow itself, with the program of the approved commit.
    text = (ROOT / RELEASE).read_text()
    step = text.split('- name: The approved release policy judges this commit\n', 1)[1].split('        run: |\n', 1)[1].split('      - name:', 1)[0].replace('\n          ', '\n').strip()
    w.job('publish', 'bash', '-c', step, POLICY_REVISION='', ok=False, needle='BLOCKED: the environment production-publish has no variable')
    assert 'the release chain is the approved one' in w.job('publish', 'bash', '-c', step, POLICY_REVISION=w.approved)
    w.git('worktree', 'prune')
    weaker = w.copy(ready.base.parent / 'weaker')
    gate = weaker.src / 'scripts/risk-release.py'
    weaker.commit('a candidate that approves itself', **{'scripts/risk-release.py': gate.read_text().replace('    if changed:\n', '    if False:\n')})
    assert 'PASS' in weaker.job('publish', sys.executable, '-I', 'scripts/risk-release.py', 'policy', '--revision', weaker.head, '--commit', weaker.head, '--repository', '.')
    weaker.job('publish', 'bash', '-c', step.replace('approved-policy', 'approved-policy-2'), POLICY_REVISION=w.approved, ok=False, needle='The release chain differs from the approved policy revision')
    count += 5
    # The receipt and the ledger.
    case(published, 'ledger', 'no matching attestation', state(lambda s: s['attestations'].pop()))
    case(published, 'ledger', 'Expected exactly one artifact release-receipt-2', receipt=2)
    case(published, 'ledger', 'The entry is on the branch ledger/v3.3.0', state(lambda s: s.update(noPulls=True)))
    case(published, 'plan', 'has already been published or its publication was interrupted: image tag, Git tag, GitHub release or draft exists')
    w = published.copy(published.base.parent / 'forgotten')
    package = w.src / 'package.json'
    w.commit('next version without the ledger', **{'package.json': package.read_text().replace('"version": "3.3.0"', '"version": "3.3.1"')})
    w.ci(run='1002')
    w.plan(run='2005')
    w.candidate(run='2005', ok=False, needle='is published but not entered in')
    count += 1
    failed = [w.exception() for w in waiting if w.exception()]
    assert not failed, '\n'.join(map(repr, failed))
    print(f'PASS (simulated): {count} releases with a wrong start, CI, attestation, artifact, scan, registry, policy or version are refused by the real scripts, and nothing becomes public')


if __name__ == '__main__':
    os.umask(0o022)
    work = Path(tempfile.mkdtemp(prefix='flow-', dir=os.path.expanduser('~')))
    try:
        signed, ready, published, w = normal(work)
        next_releases(w)
        interrupted(ready)
        refusals(signed, ready, published)
    finally:
        shutil.rmtree(work, ignore_errors=True)
