"""Read-only review of the frozen K37.7.1 candidate."""
import hashlib, json, os, runpy, subprocess, sys
from pathlib import Path

repo = 'dosenthegit/patchplan-home'
base = 'ghcr.io/' + repo + '-candidate@'
commit = '831743e9f50775e5724ff0bdfd6fd5184d313ff7'
index = 'sha256:6e93e36104996271f3d026049c5752a4f8203bf4afec74761503e8dac3ebe388'
manifest = 'sha256:9c3c76ece1d41729aeeaf2cf0c68bbb1e2932be9d38cf647eadc46ecf73cd0e5'
config = 'sha256:49e31e62458c9d6709606205f88d7fd7353ebed7e248477eab630637d528483e'
mini = runpy.run_path(str(Path(__file__).with_name('minizip-review.py')))


def require(ok):
    if not ok:
        raise ValueError('Candidate identity or archive inventory mismatch')


def raw(digest):
    data = subprocess.check_output(['skopeo','inspect','--raw','--authfile',
        str(Path(os.environ['DOCKER_CONFIG'])/'config.json'),'docker://'+base+digest])
    require('sha256:'+hashlib.sha256(data).hexdigest()==digest)
    return json.loads(data)


def review():
    require(os.environ['GITHUB_REPOSITORY']==repo)
    subprocess.run(['gh','attestation','verify','oci://'+base+index,'--repo',repo,
        '--signer-workflow',repo+'/.github/workflows/production-candidate.yml',
        '--source-digest',commit,'--source-ref','refs/heads/main','--deny-self-hosted-runners'],check=True)
    platforms = [m['digest'] for m in raw(index)['manifests']
                 if m.get('platform',{}).get('os')=='linux' and m['platform'].get('architecture')=='amd64']
    require(platforms==[manifest] and raw(manifest)['config']['digest']==config)
    subprocess.run(['docker','pull','--platform','linux/amd64',base+manifest],check=True)
    local=json.loads(subprocess.check_output(['docker','image','inspect','--format',
        '{{json .}}',base+manifest]))
    require(local['Id'] in (manifest,config) and base+manifest in local['RepoDigests']
            and local['Os']=='linux' and local['Architecture']=='amd64')
    return mini['review_image'](base+manifest,local['Id'],os.environ['RUNNER_TEMP'])


def complete(r):
    return (r['status']=='completed' and r['regularFilesChecked']>0 and
            r['zipArchivesChecked']==3 and r['zipMembersChecked']==61 and
            r['archivesChecked']['xz']>=1 and r['archivesChecked']['gzip']>=1 and
            not r['gzipDetailsTruncated'] and not r['unexaminedArchives'] and
            not r['limitReached'] and not any(r[k] for k in r if k.endswith('Indicators')))


if __name__=='__main__':
    report=dict(commit=commit,index=index,manifest=manifest,config=config,
                reviewCommit=os.environ['GITHUB_SHA'],releaseApproved=False,
                automaticException=False, finding='CVE-2023-45853',status='verification-failed')
    try:
        result=review()
        report.update(archiveReview=result,status='checked' if complete(result) else 'incomplete-or-indicators')
    except Exception:
        print('Identity or review failed. Check preceding job steps.',file=sys.stderr)
    Path(os.environ['RUNNER_TEMP'],'k378-review.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
    sys.exit(0 if report['status']=='checked' else 1)
