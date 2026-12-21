"""K38 planner and candidate observation negative tests. No real release approval."""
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
    (r/'package.json').write_text('{"version":"3.3.0","agentVersion":"3.2.3"}')
    (r/'public').mkdir();(r/'public/styles.css').write_text('a{}')
    (r/'agents/go').mkdir(parents=True);(r/'agents/go/patchplan-agent-go.timer').write_text('fixture')
    (r/'agents/windows').mkdir();(r/'agents/windows/Inventory.ps1').write_text('fixture')
    old=commit(r)
    (r/'README.md').write_text('docs')
    docs=commit(r)
    p=P['classify'](r,old,docs)
    assert p['risk']=='documentation' and all(P['eligible'](p,f) for f in ('linux','windows'))
    assert not P['eligible'](p,'server')
    (r/'package.json').write_text('{"version":"3.3.1","agentVersion":"3.2.3"}')
    (r/'public/styles.css').write_text('b{}')
    server=commit(r)
    assert P['classify'](r,old,server)['risk']=='targeted'
    (r/'agents/go/patchplan-agent-go.timer').write_text('linux timer')
    linux=commit(r)
    p=P['classify'](r,old,linux)
    assert not P['eligible'](p,'linux') and P['eligible'](p,'windows')
    (r/'agents/windows/Inventory.ps1').write_text('inventory')
    both=commit(r)
    assert not any(P['eligible'](P['classify'](r,old,both),f) for f in ('linux','windows'))
    (r/'release-lock').write_text('unknown policy')
    unknown=commit(r)
    assert P['classify'](r,old,unknown)['risk']=='full'
    assert P['classify'](r,unknown,old)['risk']=='full'
    git(r,'checkout','-q',old)
    (r/'README.md').symlink_to('package.json')
    assert P['classify'](r,old,commit(r))['risk']=='full'
    # Candidate observation fixture: the real emitter needs passed checks, exact CI,
    # and a signed review is still required if the scan has an unresolved finding.
    w=Path(work);e=w/'candidate';(e/'scan').mkdir(parents=True)
    (e/'scan/server-image.trivy.json').write_text('{}')
    c=dict(commit='a'*40,indexDigest='sha256:'+'1'*64,manifestDigest='sha256:'+'2'*64,
           releaseApproved=False,configVerified=True,criticalReviewRequired=True)
    (e/'candidate.json').write_text(json.dumps(c))
    d=dict(commit=c['commit'],checkpoint='scan-verified',scanIdentityVerified=True,selectedManifestDigest=c['manifestDigest'],
           candidateGate={'blocked':False},comparisonK3771={'passed':True,'archiveRequirementMet':True})
    (w/'candidate-digest-diagnostics.json').write_text(json.dumps(d))
    ci=w/'ci';ci.mkdir()
    (ci/'ci-verification.json').write_text('fixture')
    (ci/'ci-results.json').write_text(json.dumps(dict(commit=c['commit'],run='https://example.invalid/actions/runs/123',
          jobs={'linux':'PASS','windows':'PASS','migration-323':'PASS'})))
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
print('PASS: K38 risk classifier, platform scope, unsafe history, no automatic CVE exception, verified import and tamper refusal')

N=runpy.run_path(str(ROOT/'scripts/native-acceptance.py'))
p='ubuntu-24.04'
config={'platform':p,'commands':dict.fromkeys(N['NATIVE'][p]['tests'])}
assert N['validate_config'](config,p)==config['commands']
for bad in ({'platform':p,'commands':{}},{'platform':'wrong','commands':config['commands']}):
    try:N['validate_config'](bad,p)
    except SystemExit:pass
    else:raise AssertionError('bad native harness accepted')
print('PASS: no synthetic native commands or automatic PASS for absent cases')
