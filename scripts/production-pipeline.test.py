"""K37 regression fixtures. No registry, release credentials, native evidence or publication."""
import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import tempfile
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
P = runpy.run_path(str(ROOT / 'scripts/production-pipeline.py'))
M = P['keys'].__globals__
COMMIT = 'a' * 40
D1 = 'sha256:' + '1' * 64
D2 = 'sha256:' + '2' * 64
D3 = 'sha256:' + '3' * 64
REPO = 'example/patchplan-home'
VARS = ('PRODUCTION_PUBKEY', 'ACCEPTANCE_PUBKEY', 'LAB_PUBKEY')


def reject(fn, needle):
    try:
        fn()
    except (ValueError, subprocess.CalledProcessError) as e:
        assert needle in str(e), (needle, str(e))
    else:
        raise AssertionError('Expected rejection: ' + needle)


def core(work):
    env = {k: base64.b64encode(bytes([[1,3,6][i]])*32).decode() for i,k in enumerate(VARS)}
    with patch.dict(os.environ, env):
        assert len(P['keys']()) == 3
        with patch.dict(os.environ, {VARS[1]: env[VARS[0]]}):
            reject(P['keys'], 'distinct')
        with patch.dict(os.environ, {VARS[2]: ''}):
            reject(P['keys'], 'key')
    baseline = json.loads((ROOT/'release/baseline-3.2.3.json').read_text())
    ci = {'commit': COMMIT, 'run': f'https://github.com/{REPO}/actions/runs/123',
          'jobs': {'linux':'PASS','windows':'PASS','migration-323':'PASS'},
          'migration': {'commit':COMMIT,'result':'PASS','baselineSha256':baseline['sha256'],'exitCode':0}}
    P['ci_check'](ci, REPO, COMMIT, '123')
    for change in ({'commit':'b'*40}, {'jobs':{'linux':'PASS'}},
                   {'migration':dict(ci['migration'],baselineSha256='0'*64)}, {'run':'https://example.invalid/'}):
        reject(lambda: P['ci_check'](dict(ci, **change), REPO, COMMIT, '123'), 'CI' if 'migration' not in change else 'migration')
    trusted_run={'head_sha':COMMIT,'head_branch':'main','path':'.github/workflows/ci.yml',
                 'event':'push','status':'completed','conclusion':'success',
                 'head_repository':{'full_name':REPO}}
    ci_calls=[]
    def fake_cmd(*args, **kw):
        ci_calls.append(args)
        if args[:3]==('gh','run','download'):
            Path(args[-1], 'ci-results.json').write_text(json.dumps(ci))
        if args[:3]==('gh','attestation','verify'):
            assert '--source-digest' in args and COMMIT in args
            assert REPO+'/.github/workflows/ci.yml' in args and '--deny-self-hosted-runners' in args
            kw['stdout'].write(b'fixture verification')
    with patch.dict(M,{'checkout':lambda:(REPO,COMMIT),'api':lambda _:trusted_run,'cmd':fake_cmd}):
        P['verify_ci']('123',work/'ci-verified')
        assert len(ci_calls)==2
    for bad_run in ({'head_sha':'b'*40},{'event':'pull_request'},{'path':'.github/workflows/other.yml'},
                    {'head_repository':{'full_name':'another/fork'}},{'conclusion':'failure'}):
        with patch.dict(M,{'checkout':lambda:(REPO,COMMIT),'api':lambda _:dict(trusted_run,**bad_run),'cmd':fake_cmd}):
            reject(lambda:P['verify_ci']('123',work/'ci-invalid'),'trusted CI')
    assert len(ci_calls)==2
    index = {'mediaType':'application/vnd.oci.image.index.v1+json','manifests':[
        {'digest':D1,'platform':{'os':'linux','architecture':'amd64'}},
        {'digest':D2,'platform':{'os':'unknown','architecture':'unknown'}}]}
    raw = json.dumps(index).encode()
    assert P['select_manifest'](raw) == D1
    with patch.dict(M, {'output':lambda *args: raw+b'\n'}):
        assert P['raw_manifest']('example.invalid/image', 'sha256:'+hashlib.sha256(raw).hexdigest()) == raw
        reject(lambda:P['raw_manifest']('example.invalid/image',D3),'differ')
    index['manifests'].append(index['manifests'][0])
    reject(lambda:P['select_manifest'](json.dumps(index).encode()),'exactly one')
    for n, (name,mode) in enumerate([('../bad',None), ('logs/../bad',None), ('/bad',None),
        ('logs/debian-12/x.log',stat.S_IFLNK|0o777), ('private.pem',None), ('logs/debian-12/x.log:ads',None)]):
        z=work/f'bad{n}.zip'
        with zipfile.ZipFile(z,'w') as f:
            i=zipfile.ZipInfo(name)
            if mode: i.external_attr=mode<<16
            f.writestr(i,b'fixture')
        reject(lambda:P['safe_extract'](z,work/f'bad{n}'),'evidence' if n!=3 else 'nonregular')
    z=work/'good.zip'
    with zipfile.ZipFile(z,'w') as f:
        f.writestr('debian-12.json','{}')
        f.writestr('debian-12.json.sig','fixture signature')
        f.writestr('logs/debian-12/install-clean.log','fixture log')
    out=work/'good'
    P['safe_extract'](z,out)
    assert (out/'logs/debian-12/install-clean.log').read_text()=='fixture log'
    # CI and candidate repository-side constraints use isolated API fixtures.
    with patch.dict(M, {'package_endpoint':lambda *_:'fixture','api':lambda _: {'visibility':'public'}}):
        reject(P['private_candidate'],'private')
    with patch.dict(M, {'package_endpoint':lambda *_:'fixture','api':lambda _: {'visibility':'private'}}):
        P['private_candidate']()
    print('PASS: independent key roles, exact CI/pinned baseline, registry privacy, digest validation, safe private evidence extraction')


def promotion(work):
    packages=work/'packages'; packages.mkdir()
    evidence=work/'evidence'; evidence.mkdir()
    staging='ghcr.io/'+REPO+'-candidate'
    now=dt.datetime.now(dt.timezone.utc)
    img={'indexDigest':D1,'manifestDigest':D2,'imageId':D3,'ref':staging+'@'+D2}
    doc={'image':img,'scan':{'target':img['ref'],'report':{'file':'scan/report.json'}}}
    (evidence/'scan').mkdir()
    (evidence/'server-image.json').write_text(json.dumps(doc))
    report=evidence/'scan/report.json'
    report.write_text(json.dumps({'CreatedAt':now.isoformat()}))
    calls=[]
    def gate(args,**kw):
        calls.append(args)
        assert '--scope' not in args and '--evidence' in args and '--evidence-pubkey' in args
        return subprocess.CompletedProcess(args,0,b'fixture gate output',b'')
    mocks={'checkout':lambda:(REPO,COMMIT),'keys':lambda:('pub','accept','lab'),
           'raw_manifest':lambda ref,digest: b'{}' if digest==D1 else json.dumps({'config':{'digest':D3}}).encode(),
           'select_manifest':lambda _:D2}
    with patch.dict(M,mocks):
        with patch('subprocess.run',side_effect=gate):
            P['promotion_preflight'](evidence,packages,D1)
            reject(lambda:P['promotion_preflight'](evidence,packages,D2),'selected private candidate')
            report.write_text(json.dumps({'CreatedAt':(now-dt.timedelta(days=8)).isoformat()}))
            reject(lambda:P['promotion_preflight'](evidence,packages,D1),'older than seven')
        with patch('subprocess.run',return_value=subprocess.CompletedProcess([],1,b'private gate diagnostic',b'')):
            reject(lambda:P['promotion_preflight'](evidence,packages,D1),'Full release gate refused')
    assert len(calls)==3
    print('PASS: full gate required before candidate approval; wrong digest, stale scan and gate failure refused')


def publication_order(work):
    # Execute the real shell orchestration with isolated executable stubs. The
    # real gate, signer, Docker, registry and GitHub are NOT invoked by this test.
    fake=work/'fake';fake.mkdir()
    log=work/'calls'
    stub='''#!/bin/bash
set -eu
tool=${0##*/}
printf '%s %s\n' "$tool" "$*" >> "$CALLS"
if [[ $tool == python3 ]]; then
  case "${3:-}" in
    approve) test "${MODE:-}" != gate-fail ;;
    resolve-index) echo "ghcr.io/example/patchplan-home-candidate@sha256:$(printf '2%.0s' {1..64})" ;;
    check-published) test "${MODE:-}" != copy-mismatch ;;
  esac
  if [[ ${1:-} == -c ]]; then echo 3.3.0; fi
elif [[ $tool == docker ]]; then
  if [[ ${1:-} == create ]]; then echo disposable; fi
  if [[ ${1:-} == cp ]]; then mkdir -p "$3"; touch "$3/RELEASE-INDEX.json"; fi
elif [[ $tool == skopeo ]]; then
  test "${MODE:-}" != copy-fail
fi
'''
    for n in ('python3','docker','skopeo','gh'):
        p=fake/n;p.write_text(stub);p.chmod(0o700)
    temp=work/'temporary';pub=temp/'patchplan-k37-publish';pub.mkdir(parents=True)
    (pub/'evidence').mkdir()
    env=dict(os.environ,PATH=str(fake)+':'+os.environ['PATH'],CALLS=str(log),RUNNER_TEMP=str(temp),
             GITHUB_REPOSITORY=REPO,GITHUB_SHA=COMMIT,CANDIDATE_INDEX=D1,DOCKER_CONFIG=str(temp))
    env.pop('PRODUCTION_KEY',None)
    for mode in ('gate-fail','copy-fail','copy-mismatch','success'):
        log.write_text('')
        r=subprocess.run(['bash',str(ROOT/'scripts/production-publish.sh')],cwd=ROOT,
                         env=dict(env,MODE=mode),capture_output=True,text=True)
        calls=log.read_text()
        if mode=='gate-fail':
            assert r.returncode and 'skopeo ' not in calls and 'gh release' not in calls,calls
        elif mode in ('copy-fail','copy-mismatch'):
            assert r.returncode and 'skopeo copy' in calls and 'gh release' not in calls,calls
        else:
            assert r.returncode==0,(r.stderr,calls)
            assert calls.index(' approve ') < calls.index('skopeo copy') < calls.index('check-published') < calls.index('gh release create') < calls.index('gh release edit')
    print('PASS: publication orchestration never copies or publishes after failed gate; failed copy/mismatch never publishes release')


def static():
    wf=(ROOT/'.github/workflows/production-candidate.yml').read_text()
    pub=(ROOT/'.github/workflows/production-publish.yml').read_text()
    assert 'workflow_dispatch:' in wf and 'workflow_dispatch:' in pub and 'pull_request:' not in wf+pub
    assert 'environment: production-signing' in wf and 'environment: production-publish' in pub
    assert wf.count('secrets.PATCHPLAN_PRODUCTION_RELEASE_KEY')==1 and 'PATCHPLAN_PRODUCTION_RELEASE_KEY' not in pub
    assert 'path: ${{ runner.temp }}/patchplan-k37/candidate-metadata/' in wf
    for workflow, suffix in ((wf, 'docker'), (pub, 'publish-docker')):
        job_env = workflow.split('    env:\n', 1)[1].split('    steps:\n', 1)[0]
        assert 'runner.' not in job_env and 'DOCKER_CONFIG:' not in job_env
        assert f'patchplan-k37-{suffix}' in workflow
        assert '"$RUNNER_TEMP" >> "$GITHUB_ENV"' in workflow
        assert workflow.index('Set runner-local Docker configuration path') < workflow.index('uses: actions/checkout')
    ci = (ROOT/'.github/workflows/ci.yml').read_text()
    assert 'actionlint@v1.7.7' in ci and '.github/workflows/*.yml' in ci
    assert 'private-evidence' in pub and 'secrets.PATCHPLAN_PRIVATE_EVIDENCE_TOKEN' in pub
    assert not any(s in wf+pub for s in ('continue-on-error','|| true','set +e'))
    sign=(ROOT/'scripts/production-sign.sh').read_text()
    candidate=(ROOT/'scripts/production-candidate.sh').read_text()
    assert 'unset PRODUCTION_KEY' in sign and 'docker ' not in sign.lower().split('set -euo pipefail',1)[1]
    assert 'BUILDX_METADATA_PROVENANCE=max' in candidate and '--provenance=mode=max' in candidate
    assert '--image-src remote' in candidate and 'private-candidate' in candidate
    assert 'production-pipeline; do' in (ROOT/'.github/workflows/ci.yml').read_text()
    failures,refs=P['G']['check_dockerfile']((ROOT/'Dockerfile').read_text())
    assert not failures and len(refs)==4,failures
    print('PASS: independent protected workflows, private-only signing/candidate stage, pinned Dockerfile, mandatory CI fixture')


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        for func in (core,promotion,publication_order):
            d=root/func.__name__;d.mkdir();func(d)
    static()
