"""Risk plan, approved policy and the refusals of the lab tools. Disposable repositories, no real release."""
import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
P = runpy.run_path(str(ROOT / 'scripts/risk-release.py'))
RULES = P['policy']()
ALL = sorted(RULES['groups'])


def git(repo, *args):
    return subprocess.check_output(['git', '-C', str(repo), '-c', 'user.name=Fixture', '-c', 'user.email=fixture@invalid', '-c', 'commit.gpgsign=false', *args], stderr=subprocess.PIPE).decode().strip()


def commit(repo):
    git(repo, 'add', '-A', '-f')
    git(repo, 'commit', '-qm', 'fixture')
    return git(repo, 'rev-parse', 'HEAD')


def refused(fn, needle):
    try:
        fn()
    except ValueError as e:
        assert needle in str(e), (needle, str(e))
    else:
        raise AssertionError('accepted: ' + needle)


with tempfile.TemporaryDirectory() as work:
    r = Path(work) / 'repo'
    r.mkdir()
    git(r, 'init', '-q')

    def put(name, text, mode=0o644):
        (r / name).parent.mkdir(parents=True, exist_ok=True)
        (r / name).write_text(text)
        (r / name).chmod(mode)
    LEDGER = lambda *entries: json.dumps({'schema': 'patchplan-home-published-packages-v1', 'releases': [dict(product=v, packages=v, releaseIndexSha256='0' * 64, commit=c) for v, c in entries]})
    put('Dockerfile', 'FROM node:26@sha256:' + 'a' * 64 + '\nCOPY . .\n')
    for name in ('README.md', 'package.json', 'public/styles.css', 'schedule.mjs', 'reports.mjs', 'agents/go/main.go', 'agents/windows/Runner.ps1', 'guard/main.go', 'integrations/worker.mjs',
                 'scripts/release-gate.py', 'scripts/a.test.mjs', 'lab/linux/cases.py'):
        put(name, 'fixture')
    for name in ('release/risk-policy.json', 'scripts/risk-release.py'):
        put(name, (ROOT / name).read_text())
    put('release/published-packages.json', LEDGER())
    base = commit(r)

    def plan(edit, old=base):
        git(r, 'checkout', '-q', '-f', base)
        edit()
        new = commit(r)
        return new, P['plan'](r, new, old)

    def groups(edit, *wanted):
        new, p = plan(edit)
        assert p['groups'] == sorted('R-' + g for g in wanted) and p['releaseApproved'] is False, p
        return new, p
    groups(lambda: put('README.md', 'x'))
    groups(lambda: put('public/styles.css', 'x'), 'UI', 'SERVER')
    groups(lambda: put('reports.mjs', 'x'), 'SERVER', 'UI')
    groups(lambda: put('agents/go/main.go', 'x'), 'LINUX', 'BUILD', 'SECURITY')
    groups(lambda: put('agents/go/main.go', 'fixture', 0o755), 'LINUX', 'BUILD', 'SECURITY')
    groups(lambda: put('agents/windows/Runner.ps1', 'x'), 'WINDOWS', 'BUILD', 'SECURITY')
    groups(lambda: put('integrations/worker.mjs', 'x'), 'INTEGRATION', 'SERVER', 'SECURITY')
    groups(lambda: put('schedule.mjs', 'x'), 'LINUX', 'WINDOWS', 'SERVER', 'UI', 'SECURITY')
    # Several components: their groups are added together, in every order. A renamed file counts twice.
    _, p = groups(lambda: (put('agents/go/main.go', 'x'), put('public/styles.css', 'x')), 'LINUX', 'BUILD', 'SECURITY', 'UI', 'SERVER')
    assert p['components'] == ['agent-linux', 'interface'] and p['packageInputsChanged']
    _, p = groups(lambda: (r / 'agents/go/main.go').rename(r / 'docs.md'), 'LINUX', 'BUILD', 'SECURITY')
    assert p['components'] == ['agent-linux', 'documentation']
    groups(lambda: (r / 'integrations/worker.mjs').rename(r / 'public/worker.js'), 'INTEGRATION', 'SERVER', 'SECURITY', 'UI')
    # Unknown, a link, a test, the gate, the policy or the workflow itself: everything.
    for name in ('release-lock', 'docs/run.sh', 'scripts/release-gate.py', 'scripts/a.test.mjs', 'release/risk-policy.json', '.github/workflows/ci.yml', 'lab/linux/cases.py'):
        assert plan(lambda: put(name, 'changed'))[1]['groups'] == ALL, name
    _, p = plan(lambda: ((r / 'README.md').unlink(), (r / 'README.md').symlink_to('package.json')))
    assert p['groups'] == ALL and p['components'] == ['unknown']
    # A history that cannot be compared: everything. The previous release is found in the ledger, not given.
    new, p = plan(lambda: put('README.md', 'x'))
    for old in ('0' * 40, 'main', None, ''):
        q = P['plan'](r, new, old or 'x')
        assert q['groups'] == ALL and q['changes'] is None and 'no comparable history' in q['comparison'], q
    assert P['plan'](r, base, new)['groups'] == ALL  # not an ancestor
    assert P['plan'](r, base)['base'] == RULES['initialBaseline'] and P['plan'](r, base)['groups'] == ALL
    git(r, 'checkout', '-q', '-f', base)
    put('release/published-packages.json', LEDGER(('3.2.10', '1' * 40), ('3.10.0', base), ('3.9.0', '2' * 40)))
    released = commit(r)
    p = P['plan'](r, released)
    assert p['base'] == base and p['components'] == ['ledger'] and '3.10.0' in p['comparison'], p
    put('release/published-packages.json', '{}')
    assert P['plan'](r, commit(r))['groups'] == ALL
    print('PASS: risk plan: groups of all changed components, renames, modes and links, unknown files and history mean every group, the base comes from the ledger')

    # The approved policy is a commit outside the candidate. Documentation, product and ledger may change after it.
    git(r, 'checkout', '-q', '-f', base)
    approve = lambda revision, c: P['approved_policy'](r, revision, c)
    digest = approve(base, base)
    ordinary = plan(lambda: (put('README.md', 'x'), put('guard/main.go', 'x'), put('release/published-packages.json', LEDGER(('3.3.0', base)))))[0]
    assert approve(base, ordinary) == digest
    for name in ('.github/workflows/production-release.yml', '.github/workflows/ci.yml', 'release/risk-policy.json', 'release/ci-contract.json', 'release/trust-roots.json', 'release/acceptance-requirements.json',
                 'scripts/release-gate.py', 'scripts/production-pipeline.py', 'scripts/production-publish.sh', 'scripts/scan-image.sh', 'scripts/vulnerability-database.py', 'scripts/ci-evidence.py', 'scripts/risk-release.py', 'scripts/check-integration-scan.py',
                 'scripts/agent-container.test.py', 'scripts/browser-check.mjs', 'lab/common.py', 'packaging/release_verify.py'):
        weaker, p = plan(lambda: put(name, 'weaker'))
        assert name in p['protectedChanges'], name
        refused(lambda: approve(base, weaker), 'differs from the approved policy revision')
        assert approve(weaker, weaker) != digest  # approving it is a decision of the owner, outside the commit
    for revision in ('', 'main', '0' * 40, None):
        refused(lambda: approve(revision or '', ordinary), 'missing, is no full commit ID or is not part of the history')
    refused(lambda: approve(weaker, base), 'not part of the history')
    # The command that the publication runs belongs to the approved commit and refuses to run from another one.
    git(r, 'checkout', '-q', '-f', base)
    command = lambda revision, c: subprocess.run([sys.executable, '-I', str(r / 'scripts/risk-release.py'), 'policy', '--revision', revision, '--commit', c, '--repository', str(r)], capture_output=True, text=True)
    done = command(base, ordinary)
    assert done.returncode == 0 and digest in done.stdout, done
    assert 'RELEASE BLOCKED: The release chain differs' in command(base, weaker).stderr
    assert 'clean checkout of the approved revision' in command(ordinary, ordinary).stderr
    put('scripts/risk-release.py', (r / 'scripts/risk-release.py').read_text() + '# changed\n')
    assert 'clean checkout of the approved revision' in command(base, ordinary).stderr
    print('PASS: a candidate cannot change its own policy: 17 protected files, unknown revisions and a changed checker are refused; ordinary changes need no new approval')

# The same decision for the real files of this repository, with the real command: the approved revision is
# checked out beside the candidate and its own program judges. Every change is one commit after it.
with tempfile.TemporaryDirectory() as work:
    r, approved = Path(work) / 'repo', Path(work) / 'approved'
    files = [f for f in subprocess.check_output(['git', '-C', str(ROOT), 'ls-files', '-co', '--exclude-standard']).decode().splitlines() if (ROOT / f).is_file()]
    for f in files:
        (r / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / f, r / f)
    git(r, 'init', '-q')
    git(r, 'config', 'core.autocrlf', 'false')
    base = commit(r)
    git(r, 'worktree', 'add', '-q', '--detach', str(approved), base)

    def judge(edit):
        git(r, 'checkout', '-q', '-f', base)
        git(r, 'clean', '-qfdx')
        edit()
        new = commit(r)
        return subprocess.run([sys.executable, '-I', str(approved / 'scripts/risk-release.py'), 'policy', '--revision', base, '--commit', new, '--repository', str(r)], capture_output=True, text=True)

    def text(name, *pairs, every=False):
        def edit():
            raw = (r / name).read_text()
            for old, new in pairs:
                assert raw.count(old) == 1 or every and old in raw, (name, old)
                raw = raw.replace(old, new)
            (r / name).write_text(raw)
        return edit
    write = lambda name, value: lambda: ((r / name).parent.mkdir(parents=True, exist_ok=True), (r / name).write_text(value))
    move = lambda old, new: lambda: (r / old).rename(r / new)
    refusals = {
        # The reproduced example of the review: a mandatory Windows test that only ends successfully.
        'scripts/windows-upgrade-recovery.test.ps1': write('scripts/windows-upgrade-recovery.test.ps1', 'exit 0\n')}
    kinds = {'Go': 'guard/hardening_test.go', 'Node.js': 'scripts/database.test.mjs', 'Python': 'scripts/home-online.test.py', 'PowerShell': 'scripts/windows-task-native.test.ps1',
             'helper': 'scripts/ps-analysis.ps1', 'fixture': 'scripts/acceptance_fixture.py', 'lab': 'lab/linux/cases.py', 'signer': 'tools/release-sign/main.go', 'package builder': 'packaging/build.py',
             'package verifier': 'packaging/ReleaseVerify.ps1', 'scanner build': 'scripts/build-scanner.sh', 'scan rule': 'scripts/check-integration-scan.py', 'workflow': '.github/workflows/ci.yml', 'contract': 'release/ci-contract.json'}
    for kind, name in kinds.items():
        assert name in files, name
        refusals[f'{kind} changed'] = lambda name=name: (r / name).write_text((r / name).read_text() + '\n')
        refusals[f'{kind} removed'] = lambda name=name: (r / name).unlink()
        refusals[f'{kind} renamed'] = move(name, name + '.old')
        refusals[f'{kind} executable'] = lambda name=name: (r / name).chmod(0o755 if not (r / name).stat().st_mode & 0o100 else 0o644)
        refusals[f'{kind} as a link'] = lambda name=name: ((r / name).unlink(), (r / name).symlink_to('/dev/null'))
    for name in ('scripts/new.test.py', 'scripts/new.test.mjs', 'scripts/new.test.ps1', 'guard/new_test.go', 'agents/go/testdata/x', 'tools/other/main.go', 'lab/new.py', '.github/workflows/new.yml', '.npmrc', '.gitattributes', 'go.work',
                 'new-program', 'agents/other/run.py', 'packaging/hashlib.py', 'packaging/json/__init__.py'):
        refusals['added ' + name] = write(name, 'x\n')
    refusals['a product file as a link'] = lambda: ((r / 'server.mjs').unlink(), (r / 'server.mjs').symlink_to('demo.mjs'))
    docker = (r / 'Dockerfile').read_text()
    scanner = re.search(r'FROM (ghcr\.io/aquasecurity/trivy\S+) AS trivy', docker)[1]
    refusals.update({
        'scanner base image': text('Dockerfile', (scanner, scanner.replace('0.77.0', '0.77.1'))),
        'scanner build stage': text('Dockerfile', ('RUN bash /tmp/build-scanner.sh', 'RUN mkdir /out && printf "#!/bin/sh" > /out/trivy')),
        'exported scanner': text('Dockerfile', ('COPY --from=patched-scanner /out/trivy /trivy', 'COPY --from=build /app/trivy /trivy')),
        'stage between scanner and export': text('Dockerfile', ('FROM scratch AS scanner-export', 'FROM alpine AS other\nFROM scratch AS scanner-export')),
        'Node.js tests in the image build': text('Dockerfile', ('node --test scripts/*.test.mjs', 'node --test scripts/database.test.mjs')),
        'verification of signed packages': lambda: (r / 'Dockerfile').write_text(re.sub(r'--scope signing', '--scope none', docker)),
        'parser directive': lambda: (r / 'Dockerfile').write_text('# syntax=example/other\n' + docker),
        'repeated stage': lambda: (r / 'Dockerfile').write_text(docker + '\nFROM scratch AS build\n')})
    for name, edit in refusals.items():
        done = judge(edit)
        assert done.returncode == 1 and 'RELEASE BLOCKED: The release chain differs from the approved policy revision' in done.stderr, (name, done)
    node = re.search(r'node:[0-9.]+-alpine[0-9.]+@sha256:[0-9a-f]{64}', docker)[0]
    python = re.search(r'python:3\.12-slim@sha256:[0-9a-f]{64}', docker)[0]
    ordinary = {
        'server': lambda: (r / 'server.mjs').write_text((r / 'server.mjs').read_text() + '\n// changed\n'),
        'dependency': lambda: [(r / n).write_text((r / n).read_text().replace('"version"', '"version" ', 1)) for n in ('package.json', 'package-lock.json')],
        'base images': text('Dockerfile', (node, re.sub(r'[0-9a-f]{64}', 'b' * 64, node).replace('alpine3.25', 'alpine3.26')), (python, re.sub(r'[0-9a-f]{64}', 'c' * 64, python)), every=True),
        'correction in the server image': text('Dockerfile', ('fixed=1.38.0-r13', 'fixed=1.38.0-r14')),
        'agent, Guard and installer': lambda: [(r / n).write_text((r / n).read_text() + '\n') for n in ('agents/go/main.go', 'guard/main.go', 'packaging/Setup.ps1', 'packaging/upgrade-linux.py')],
        'integration, documentation and ledger': lambda: [(r / n).write_text((r / n).read_text() + '\n') for n in ('integrations/Dockerfile', 'docs/MAINTENANCE.md', '.env.example', 'release/published-packages.json')]}
    for name, edit in ordinary.items():
        done = judge(edit)
        assert done.returncode == 0 and 'PASS' in done.stdout, (name, done)
    # The one-time check of the package rights: the step before the publishing token, as it stands in the workflow,
    # with the program of the approved commit. A step without a condition runs only when the one before succeeded.
    access = '.github/workflows/registry-access.yml'
    gate = (ROOT / access).read_text().split('- name: The approved release policy judges this commit\n', 1)[1].split('        run: |\n', 1)[1].split('      - ', 1)[0].replace('\n          ', '\n').strip()

    def before_token(revision, edit=lambda: None):
        git(r, 'checkout', '-q', '-f', base)
        git(r, 'clean', '-qfdx')
        edit()
        git(r, 'add', '-A', '-f')
        git(r, 'commit', '-qm', 'fixture', '--allow-empty')
        with tempfile.TemporaryDirectory() as temp:
            env = dict(os.environ, POLICY_REVISION=revision, GITHUB_SHA=git(r, 'rev-parse', 'HEAD'), GITHUB_WORKSPACE=str(r), RUNNER_TEMP=temp)
            done = subprocess.run(['bash', '-c', gate], cwd=r, env=env, capture_output=True, text=True)
        git(r, 'worktree', 'prune')
        return done
    done = before_token(base)
    assert done.returncode == 0 and 'PASS' in done.stdout, done
    done = before_token(base, ordinary['server'])
    assert done.returncode == 0 and 'PASS' in done.stdout, done
    git(r, 'checkout', '-q', '-f', base)
    git(r, 'commit', '-qm', 'beside', '--allow-empty')
    beside = git(r, 'rev-parse', 'HEAD')
    change = lambda name: lambda: (r / name).write_text((r / name).read_text() + '\n# changed\n')
    stopped = {'no revision': ('', None, 'BLOCKED: this environment has no variable'), 'a branch': ('main', None, 'BLOCKED: this environment has no variable'), 'a short ID': (base[:12], None, 'BLOCKED: this environment has no variable'),
               'an unknown commit': ('0' * 40, None, 'invalid reference'), 'a commit beside': (beside, None, 'not part of the history'),
               'a changed check': (base, change('scripts/registry-access-check.sh'), 'differs from the approved policy revision'), 'a changed workflow': (base, change(access), 'differs from the approved policy revision')}
    for name, (revision, edit, needle) in stopped.items():
        done = before_token(revision, edit or ordinary['server'])
        assert done.returncode != 0 and needle in done.stdout + done.stderr, (name, done)
    print(f'PASS: the check of the package rights reaches its publishing token only under the approved policy; {len(stopped)} missing, unknown or differing revisions stop before it')
    # Every test, and everything that a workflow or a release script starts, is part of the control chain.
    chain = P['control_chain'](r, base, RULES)
    judged = {'package.json', 'compose.yaml', 'healthcheck.mjs', 'docs/PRODUCTION-RELEASE.md', 'docs/RELEASE-ACCEPTANCE.md', 'Dockerfile', 'integrations/Dockerfile', 'integrations/service.mjs', 'integrations/sbom.mjs'}  # what is tested, not what tests
    named = {f for source in files if re.fullmatch(r'\.github/workflows/.+|scripts/.+\.sh', source) for f in re.findall(r'[A-Za-z0-9_./-]+\.[a-z0-9]+', (r / source).read_text()) if f in files}
    tests = {f for f in files if re.search(r'(\.test\.|_test\.|/testdata/|fixture)', f)}
    assert len(named) > 30 and len(tests) > 60, (len(named), len(tests))
    assert not (named - judged | tests) - set(chain), sorted((named - judged | tests) - set(chain))
    print(f'PASS: the program of the approved revision refuses {len(refusals)} changes of tests, helpers, signer, builder, verifiers, scanner and workflows (changed, removed, renamed, added, mode, link), and accepts {len(ordinary)} ordinary changes with base images and dependencies')

N=runpy.run_path(str(ROOT/'scripts/native-acceptance.py'))
p='ubuntu-24.04'
config={'platform':p,'commands':dict.fromkeys(N['NATIVE'][p]['tests'])}
assert N['validate_config'](config,p)==config['commands']
for bad in ({'platform':p,'commands':{}},{'platform':'wrong','commands':config['commands']}):
    try:N['validate_config'](bad,p)
    except SystemExit:pass
    else:raise AssertionError('bad native harness accepted')
E=N['E'];GUEST=('Ubuntu','24.04','amd64')
with tempfile.TemporaryDirectory() as w:
    d=Path(w);(d/'logs'/p).mkdir(parents=True)
    tested=('1'*64,'sha256:'+'2'*64,[{'name':'a.zip','sha256':'3'*64}])
    def observe(header,guest=E['GATE']['guest_line'](*GUEST)+'\n'):
        raw=header.encode()+guest.encode()+b'RESULT PASS\n';(d/'logs'/p/'reboot.log').write_bytes(raw)
        (d/'logs'/p/'reboot.result.json').write_text(json.dumps({'id':'reboot','result':'PASS','log':f'logs/{p}/reboot.log','logSha256':hashlib.sha256(raw).hexdigest()}))
    header=lambda *t:E['GATE']['observation_header']('a'*40,p,'reboot',*t)
    observe(header(*tested));assert N['already_passed'](d,p,'reboot','a'*40,tested)
    for other in ((('9'*64),*tested[1:]),(tested[0],'sha256:'+'9'*64,tested[2]),(*tested[:2],[{'name':'a.zip','sha256':'9'*64}])):
        observe(header(*other))
        try:N['already_passed'](d,p,'reboot','a'*40,tested)
        except SystemExit as e:assert 'other packages' in str(e)
        else:raise AssertionError('observation of another release accepted')
    for guest in ('','GUEST Ubuntu | 22.04 | amd64\n','GUEST Ubuntu | 24.04 | arm64\n'):
        observe(header(*tested),guest)
        try:N['already_passed'](d,p,'reboot','a'*40,tested)
        except SystemExit as e:assert 'Existing observation of reboot' in str(e)
        else:raise AssertionError('observation of another system accepted')
    # Development shortcuts cannot reach formal acceptance.
    for script,args in (('native-acceptance.py',['run','--platform',p,'--config',str(d/'c'),'--dir',w,'--packages',w,'--candidate',str(d/'c'),'--pubkey',str(d/'c'),'--commit','a'*40,'--disposable-lab','isolated-native-vm']),
                        ('acceptance-evidence.py',['record','--dir',w,'--platform',p,'--test','reboot','--commit','a'*40,'--','true'])):
        (d/'c').write_text(json.dumps(config))
        r=subprocess.run([sys.executable,'-I',str(ROOT/'scripts'/script),*args],env={**os.environ,'LAB_REUSE':'1'},capture_output=True,text=True)
        assert r.returncode and 'LAB_REUSE is for development only' in r.stderr,r.stderr
print('PASS: earlier observations of other packages are refused and LAB_REUSE cannot be used in formal acceptance')
print('PASS: no synthetic native commands or automatic PASS for absent cases')

# The real component map: every tracked file is classified on purpose, and no module that serves
# agents is treated as interface only.
def ids(f):
    found = P['components'](f, ('100644 x',), RULES)
    return [c['id'] for c in found] if found else []


files = [f for f in subprocess.check_output(['git', '-C', str(ROOT), 'ls-files', '-co', '--exclude-standard']).decode().splitlines() if (ROOT / f).is_file()]
unknown = [f for f in files if not ids(f)]
assert not unknown, unknown
seen, queue = set(), ['schedule.mjs', 'server.mjs']
while queue:
    f = queue.pop()
    if f in seen:
        continue
    seen.add(f)
    if f not in ('server.mjs', 'trivy-central.mjs'):
        queue += re.findall(r"from '\./([a-z-]+\.mjs)'", (ROOT / f).read_text())
assert all('server-boundary' in ids(f) for f in seen - {'trivy-central.mjs'}), seen  # the scanner only adds findings to stored inventories
served = set(re.findall(r"from '\./([a-z-]+\.mjs)'", (ROOT / 'server.mjs').read_text()))
assert all({'server-boundary', 'server-process', 'integration'} & set(ids(f)) and 'interface' not in ids(f) for f in served), served
assert all(len(c['why']) > 30 and set(c['groups']) <= set(ALL) for c in RULES['components'])
# Every protected pattern still names something, but for the two kinds of file that may come. Every group has a test in the contract.
assert [x for x in RULES['protected'] if not any(re.fullmatch(x, f) for f in files)] == [r'(.+/)?testdata/.+', r'(.+/)?go\.work(\.sum)?']
contract = json.loads((ROOT / 'release/ci-contract.json').read_text())
covered = {g for j in contract['jobs'].values() for t in j['tests'].values() for g in t['groups']}
assert covered == set(ALL), covered ^ set(ALL)
print('PASS: every tracked file has a component; all modules behind the agent API concern the agents; every group has a mandatory test')
