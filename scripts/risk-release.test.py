"""Planner and candidate observation negative tests. No real release approval."""
import datetime as dt
import hashlib,json,runpy,subprocess,tempfile
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
P=runpy.run_path(str(ROOT/'scripts/risk-release.py'))
O=runpy.run_path(str(ROOT/'scripts/candidate-observations.py'))

def git(repo,*args):
    return subprocess.check_output(['git','-C',str(repo),'-c','user.name=Fixture','-c','user.email=fixture@invalid','-c','commit.gpgsign=false',*args],stderr=subprocess.PIPE).decode().strip()

def commit(repo):
    git(repo,'add','-A');git(repo,'commit','-qm','fixture')
    return git(repo,'rev-parse','HEAD')

with tempfile.TemporaryDirectory() as work:
    r=Path(work)/'repo';r.mkdir();git(r,'init','-q')
    def put(name,text,mode=0o644):
        (r/name).parent.mkdir(parents=True,exist_ok=True);(r/name).write_text(text);(r/name).chmod(mode)
    def dockerfile(node='1',command='true'):
        put('Dockerfile',f'FROM node:26.15.{node}-alpine3.25@sha256:{node*64} AS build\nRUN {command}\n')
    put('package.json','{"version":"3.3.0","agentVersion":"3.3.0","dependencies":{"a":"1"}}');dockerfile()
    put('package-lock.json','{"version":"3.3.0","packages":{"":{"version":"3.3.0"},"node_modules/a":{"version":"1"}}}')
    for name in ('README.md','public/styles.css','schedule.mjs','agents/go/main.go','agents/windows/Runner.ps1','guard/main.go',
                 'release/trust-roots.json','scripts/release-gate.py','lab/linux/cases.py','lab/windows/Cases.ps1','lab/driver.py'):put(name,'fixture')
    old=commit(r)
    ALL=['linux','windows','server']
    PL={p['id']:p for p in json.loads((ROOT/'release/acceptance-requirements.json').read_text())['platforms']}
    def change(edit,risk,families,components=None,sentinels=False):
        git(r,'checkout','-q','-f',old);edit();new=commit(r)
        p=P['classify'](r,old,new)
        assert (p['risk'],p['families'])==(risk,families),p
        assert components is None or p['components']==components,p
        assert not P['eligible'](p,PL['server-image'])
        for x in PL.values():
            first=x['id'] in ('ubuntu-24.04','windows-server-2025')
            assert x['family']=='server' or P['eligible'](p,x)==(x['family'] not in families and not (sentinels and first)),(x['id'],p)
        return new
    change(lambda:put('README.md','x'),'documentation',['server'],['documentation'])
    change(lambda:put('public/styles.css','x'),'targeted',['server'],['interface'])
    change(lambda:put('package.json','{"version":"3.3.1","agentVersion":"3.3.0","dependencies":{"a":"1"}}'),'targeted',['server'],['release-identity'])
    change(lambda:put('package.json','{"version":"3.3.0","agentVersion":"3.3.0","dependencies":{"a":"2"}}'),'full',ALL)
    lock='{"version":"%s","packages":{"":{"version":"%s"},"node_modules/a":{"version":"%s"}}}'
    change(lambda:put('package-lock.json',lock%('3.3.1','3.3.1','1')),'targeted',['server'])
    change(lambda:put('package-lock.json',lock%('3.3.0','3.3.0','2')),'full',ALL)
    change(lambda:put('package.json','{"version":"3.3.1","agentVersion":"3.3.1","dependencies":{"a":"1"}}'),'full',ALL)
    change(lambda:dockerfile('2'),'targeted',['server'],['server-image','server-runtime'],sentinels=True)
    change(lambda:put('home-login.mjs','x'),'targeted',['server'],['server-process'],sentinels=True)
    change(lambda:put('reports.mjs','x'),'targeted',['server'],['server-process'],sentinels=True)
    change(lambda:put('compose.yaml','x'),'targeted',['server'],['server-deployment'])
    change(lambda:put('.github/workflows/ci.yml','x'),'targeted',['server'],['delivery-chain'])
    change(lambda:put('scripts/a.test.mjs','x'),'targeted',['server'],['regression-tests'])
    change(lambda:put('scripts/a.test.ps1','x'),'targeted',['windows','server'],['native-tests-windows'])
    change(lambda:put('home-https.mjs','x'),'full',ALL,['server-agent-protocol'])
    change(lambda:put('packaging/build.py','x'),'full',ALL,['packages-and-signing'])
    change(lambda:dockerfile(command='false'),'full',ALL)
    change(lambda:put('agents/go/main.go','x'),'targeted',['linux','server'],['agent-linux'])
    change(lambda:put('agents/windows/Runner.ps1','x'),'targeted',['windows','server'],['agent-windows'])
    change(lambda:put('agents/go/main.go','fixture',0o755),'targeted',['linux','server'])
    change(lambda:put('lab/linux/cases.py','x'),'targeted',['linux','server'],['native-tests-linux'])
    change(lambda:(put('agents/go/new.go','x'),(r/'README.md').rename(r/'NOTES.md')),'targeted',['linux','server'],['agent-linux','documentation'])
    for name in ('guard/main.go','schedule.mjs','release/trust-roots.json','scripts/release-gate.py','lab/driver.py','release-lock','docs/run.sh'):
        change(lambda:put(name,'changed'),'full',ALL)
    change(lambda:(r/'guard/main.go').unlink(),'full',ALL)
    change(lambda:((r/'README.md').unlink(),(r/'README.md').symlink_to('package.json')),'full',ALL)
    new=change(lambda:put('README.md','x'),'documentation',['server'])
    assert P['classify'](r,new,old)['components']==['unknown-history'] and P['classify'](r,'0'*40,new)['risk']=='full'
    # Candidate observation fixture: the real emitter needs passed checks, exact CI,
    # and a signed review is still required if the scan has an unresolved finding.
    w=Path(work);e=w/'candidate';(e/'scan').mkdir(parents=True)
    (e/'scan/server-image.trivy.json').write_text('{}')
    (e/'scan/server-image.cdx.json').write_text(json.dumps({'bomFormat':'CycloneDX','components':[{'name':'fixture'}],'metadata':{'component':{'name':'x@sha256:'+'2'*64}}}))
    c=dict(commit='a'*40,indexDigest='sha256:'+'1'*64,manifestDigest='sha256:'+'2'*64,
           releaseApproved=False,configVerified=True,criticalReviewRequired=True)
    (e/'candidate.json').write_text(json.dumps(c))
    d=dict(commit=c['commit'],checkpoint='scan-verified',scanIdentityVerified=True,selectedManifestDigest=c['manifestDigest'],
           candidateGate={'blocked':False},scanDecision={'passed':True,'reviewRequired':True})
    (w/'candidate-digest-diagnostics.json').write_text(json.dumps(d))
    ci=w/'ci';ci.mkdir()
    (ci/'ci-verification.json').write_text('fixture')
    (ci/'ci-results.json').write_text(json.dumps(dict(commit=c['commit'],run='https://example.invalid/actions/runs/123',
          jobs={'linux':'PASS','windows':'PASS'})))
    out=w/'observations'
    O['emit'](e,ci,out,'2026-12-01T12:00:00Z','456','123')
    a=O['validate'](out,e/'candidate.json')
    assert a['imageScanReviewRequired'] and len(a['files'])==6 and 'image-scan.log' not in a['files']
    with patch.object(subprocess,'run',return_value=subprocess.CompletedProcess([],0)) as verify:
        O['import_verified'](out,e/'candidate.json',w/'evidence','example/patchplan-home')
        assert '--signer-workflow' in verify.call_args.args[0]
    (out/'docker-build.log').write_text('tampered')
    try:O['validate'](out,e/'candidate.json')
    except ValueError:pass
    else:raise AssertionError('tampered log accepted')
print('PASS: risk classifier, platform scope, unsafe history, no automatic CVE exception, verified import and tamper refusal')

N=runpy.run_path(str(ROOT/'scripts/native-acceptance.py'))
p='ubuntu-24.04'
config={'platform':p,'commands':dict.fromkeys(N['NATIVE'][p]['tests'])}
assert N['validate_config'](config,p)==config['commands']
for bad in ({'platform':p,'commands':{}},{'platform':'wrong','commands':config['commands']}):
    try:N['validate_config'](bad,p)
    except SystemExit:pass
    else:raise AssertionError('bad native harness accepted')
import os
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
        r=subprocess.run(['python3','-I',str(ROOT/'scripts'/script),*args],env={**os.environ,'LAB_REUSE':'1'},capture_output=True,text=True)
        assert r.returncode and 'LAB_REUSE is for development only' in r.stderr,r.stderr
print('PASS: earlier observations of other packages are refused and LAB_REUSE cannot be used in formal acceptance')
print('PASS: no synthetic native commands or automatic PASS for absent cases')

# The real component map: every tracked file is classified on purpose, and no module that serves
# agents is treated as interface only.
import re
files=[f for f in subprocess.check_output(['git','-C',str(ROOT),'ls-files','-co','--exclude-standard']).decode().splitlines() if (ROOT/f).is_file()]
unknown=[f for f in files if P['component'](f)['id']=='unknown']
assert not unknown,unknown
seen,queue=set(),['schedule.mjs','server.mjs']
while queue:
    f=queue.pop()
    if f in seen:continue
    seen.add(f)
    if f not in ('server.mjs','trivy-central.mjs'):queue+=re.findall(r"from '\./([a-z-]+\.mjs)'",(ROOT/f).read_text())
assert all(P['component'](f)['id']=='server-agent-protocol' for f in seen-{'trivy-central.mjs'}),seen  # the scanner only adds findings to stored inventories
assert all(len(c['why'])>30 for c in P['POLICY']['components'])
served=set(re.findall(r"from '\./([a-z-]+\.mjs)'",(ROOT/'server.mjs').read_text()))
assert all(P['component'](f)['id'] in ('server-agent-protocol','server-process') for f in served),served  # nothing in the server process is interface only
print('PASS: every tracked file has a component; all modules behind the agent API require native acceptance')
