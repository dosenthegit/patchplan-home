"""Risk plan, approved policy and the refusals of the lab tools. Disposable repositories, no real release."""
import hashlib
import json
import re
import runpy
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
    git(repo, 'add', '-A')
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
    for name in ('README.md', 'package.json', 'Dockerfile', 'public/styles.css', 'schedule.mjs', 'reports.mjs', 'agents/go/main.go', 'agents/windows/Runner.ps1', 'guard/main.go', 'integrations/worker.mjs',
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
                 'scripts/release-gate.py', 'scripts/production-pipeline.py', 'scripts/production-publish.sh', 'scripts/scan-image.sh', 'scripts/ci-evidence.py', 'scripts/risk-release.py', 'scripts/check-integration-scan.py',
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

import os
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
# Every protected pattern still names something, and every group has a test in the contract.
assert all(any(re.fullmatch(x, f) for f in files) for x in RULES['protected'])
contract = json.loads((ROOT / 'release/ci-contract.json').read_text())
covered = {g for j in contract['jobs'].values() for t in j['tests'].values() for g in t['groups']}
assert covered == set(ALL), covered ^ set(ALL)
print('PASS: every tracked file has a component; all modules behind the agent API concern the agents; every group has a mandatory test')
