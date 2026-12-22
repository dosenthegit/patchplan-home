"""Generate/import unsigned, attested observations for real candidate checks.
No native agent PASS is inferred. Never sign here.
"""
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT=Path(__file__).resolve().parents[1]
HEX=re.compile(r'[a-f0-9]{64}')
COMMIT=re.compile(r'[a-f0-9]{40}')
NUMBER=re.compile(r'[0-9]+')
TESTS=frozenset(('docker-build','ci-linux','ci-windows','image-scan'))


def read(p):return json.loads(Path(p).read_bytes())
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def need(ok):
    if not ok:raise ValueError('Candidate observation binding or verification failed')


def emit(evidence, ci_dir, out, started, run_id, ci_id):
    c=read(evidence/'candidate.json')
    diag=read(evidence.parent/'candidate-digest-diagnostics.json')
    ci=read(ci_dir/'ci-results.json')
    need(c['releaseApproved'] is False and c['configVerified'] is True
         and diag['checkpoint']=='scan-verified' and diag['scanIdentityVerified'] is True
         and diag['scanDecision']['passed'] is True and diag['scanDecision']['reviewRequired'] is c['criticalReviewRequired']
         and diag['candidateGate']['blocked'] is False and diag['commit']==c['commit']
         and diag['selectedManifestDigest']==c['manifestDigest'])
    need(ci['commit']==c['commit'] and ci['jobs']=={'linux':'PASS','windows':'PASS'}
         and ci['run'].endswith('/actions/runs/'+ci_id) and (ci_dir/'ci-verification.json').stat().st_size>0)
    need(COMMIT.fullmatch(c['commit']) and all(HEX.fullmatch(c[k].removeprefix('sha256:')) and c[k].startswith('sha256:') for k in ('indexDigest','manifestDigest')))
    need(NUMBER.fullmatch(run_id) and NUMBER.fullmatch(ci_id))
    finish=dt.datetime.now(dt.timezone.utc).isoformat(timespec='microseconds').replace('+00:00','Z')
    scan_hash=sha(evidence/'scan/server-image.trivy.json')
    notes={'docker-build':'Protected candidate build, signing gate, raw OCI binding and runtime smoke passed.',
           'ci-linux':'Exact main CI verified by GitHub attestation before candidate signing.',
           'ci-windows':'Exact main CI Windows suite verified by GitHub attestation before candidate signing.'}
    if not c['criticalReviewRequired']:
        notes['image-scan']='Exact manifest scan and scanner policy passed with no unresolved CRITICAL findings. Owner review remains required.'
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    files={}
    for test,note in notes.items():
        name=test+'.log'
        data=(f'COMMIT {c["commit"]}\nPLATFORM server-image\nTEST {test}\nIMAGE {c["manifestDigest"]}\n'
              f'STARTED {started}\nFINISHED {finish}\n'
              f'CANDIDATE RUN {run_id}\nCI RUN {ci_id}\nCI RECEIPT SHA256 {sha(ci_dir/"ci-results.json")}\n'
              f'SCAN SHA256 {scan_hash}\n{note}\nRESULT PASS\n')
        p=out/name;p.write_text(data)
        meta={'id':test,'result':'PASS','log':'logs/server-image/'+name,'logSha256':sha(p),'startedAt':started,'finishedAt':finish}
        (out/(test+'.result.json')).write_text(json.dumps(meta,sort_keys=True)+'\n')
        for n in (name,test+'.result.json'):files[n]=sha(out/n)
    doc={k:c[k] for k in ('commit','indexDigest','manifestDigest')}
    bom=read(evidence/'scan/server-image.cdx.json')
    need(bom.get('bomFormat')=='CycloneDX' and bom.get('components') and c['manifestDigest'] in json.dumps(bom.get('metadata')))
    doc['sbomSha256']=sha(evidence/'scan/server-image.cdx.json')
    doc.update(schema='patchplan-home-candidate-observations-v1',run=run_id,ciRun=ci_id,scanSha256=scan_hash,
               imageScanReviewRequired=c['criticalReviewRequired'],files=files,releaseApproved=False)
    (out/'observations.json').write_text(json.dumps(doc,sort_keys=True)+'\n')


def validate(bundle, candidate):
    d=read(bundle/'observations.json')
    c=read(candidate)
    need(d['schema']=='patchplan-home-candidate-observations-v1' and d['releaseApproved'] is False
         and HEX.fullmatch(d['sbomSha256']) and all(d[k]==c[k] for k in ('commit','indexDigest','manifestDigest'))
         and NUMBER.fullmatch(d['run']) and NUMBER.fullmatch(d['ciRun']))
    need(d['imageScanReviewRequired'] is c['criticalReviewRequired'])
    tests=TESTS-({'image-scan'} if d['imageScanReviewRequired'] else set())
    files={t+ext for t in tests for ext in ('.log','.result.json')}
    need(set(d['files'])==files and {p.name for p in bundle.iterdir()}==files|{'observations.json'})
    for f,h in d['files'].items():need((bundle/f).is_file() and not (bundle/f).is_symlink() and HEX.fullmatch(h) and sha(bundle/f)==h)
    for t in tests:
        r=read(bundle/(t+'.result.json'))
        lines=(bundle/(t+'.log')).read_text().splitlines()
        need(r['id']==t and r['result']=='PASS' and r['log']=='logs/server-image/'+t+'.log'
             and r['logSha256']==d['files'][t+'.log'] and
             all(x in lines for x in ('COMMIT '+c['commit'],'IMAGE '+c['manifestDigest'],'TEST '+t,'RESULT PASS')))
    return d


def import_verified(bundle,candidate,dest,repo,scan_report=None):
    # The untrusted artifact cannot choose a verifier, workflow or source ref.
    need(re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repo))
    need(not (bundle/'observations.json').is_symlink())
    d=validate(bundle,candidate)
    need(COMMIT.fullmatch(d['commit']))
    if not d['imageScanReviewRequired']:
        need(scan_report is not None and sha(scan_report)==d['scanSha256'])
    subprocess.run(['gh','attestation','verify',str(bundle/'observations.json'),'--repo',repo,
                    '--signer-workflow',repo+'/.github/workflows/production-candidate.yml',
                    '--source-digest',d['commit'],'--source-ref','refs/heads/main',
                    '--deny-self-hosted-runners'],check=True)
    # Verify again after attestation; no overwrite of existing observations.
    need(d==validate(bundle,candidate))
    target=dest/'logs/server-image'
    target.mkdir(mode=0o700,parents=True,exist_ok=True)
    need(not any((target/f).exists() or (target/f).is_symlink() for f in d['files']))
    for f in d['files']:
        with (target/f).open('xb') as out:out.write((bundle/f).read_bytes())
    print('Imported verified candidate observations. Independent review and signature still required.')


def main():
    p=argparse.ArgumentParser()
    sub=p.add_subparsers(dest='op',required=True)
    e=sub.add_parser('emit')
    for n in ('evidence','ci','out'):e.add_argument(n,type=Path)
    for n in ('started','run','ci_run'):e.add_argument(n)
    i=sub.add_parser('import')
    for n in ('bundle','candidate','dest'):i.add_argument(n,type=Path)
    i.add_argument('--repo',required=True)
    i.add_argument('--scan-report',type=Path)
    a=p.parse_args()
    if a.op=='emit':emit(a.evidence,a.ci,a.out,a.started,a.run,a.ci_run)
    else:import_verified(a.bundle,a.candidate,a.dest,a.repo,a.scan_report)


if __name__=='__main__':main()
