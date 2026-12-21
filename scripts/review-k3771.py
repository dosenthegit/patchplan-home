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
PATH_HASH = '7cf8b61c4e4bc5804a8b603ee77107f71c89ba8fb8f38607e20c8f45134c2256'
DATA_HASH = '6cd368606c13e12657f237f25e3ddfd89c6ebc34b52b8391561ff89d0c052f62'


def ownership(stream, target):
    import tarfile
    stream.seek(0)
    owners = set()
    count = total = 0
    with tarfile.open(fileobj=stream, mode='r|') as archive:
        for i, member in enumerate(archive):
            if i >= mini['MAX_MEMBERS']:
                return dict(status='incomplete')
            path = member.name.removeprefix('./')
            if not (path.startswith('var/lib/dpkg/info/') and path.endswith('.list')):
                continue
            total += member.size
            if not member.isfile() or member.size > 2**22 or total > 2**25:
                return dict(status='incomplete')
            count += 1
            with archive.extractfile(member) as f:
                if b'/' + target in f.read().splitlines():
                    owners.add(hashlib.sha256(path.split('/')[-1][:-5].encode()).hexdigest())
    return dict(status='listed' if owners else 'unlisted' if count else 'unavailable',
                listsChecked=count, ownerCount=len(owners), ownerHashes=sorted(owners)[:8])


def inspect_frozen(stream):
    matches = []

    def classify(member, data):
        raw = member.name.encode('utf8', 'surrogateescape')
        path = raw.removeprefix(b'./')
        if not (member.size == len(data) == 83 and path.startswith(b'var/lib/')
                and path.lower().endswith((b'.gz', b'.tgz'))
                and hashlib.sha256(raw).hexdigest() == PATH_HASH
                and hashlib.sha256(data).hexdigest() == DATA_HASH
                and data.strip() and all(32 <= c <= 126 or c in (9,10,13) for c in data)
                and not mini['archive_type']('', data)
                and not mini['NAME'].search(member.name)
                and not mini['NAME'].search(data.decode('ascii'))
                and not any(s in data for s in mini['SYMBOLS'])):
            return False
        matches.append((path, data.startswith((b'auto\n', b'manual\n'))))
        return len(matches) == 1

    r = mini['inspect_tar'](stream, classify)
    r['pinnedTextMatches'] = len(matches)
    if len(matches) == 1 and not r['limitReached']:
        path, header = matches[0]
        r['pinnedText'] = dict(pathSha256=PATH_HASH, contentSha256=DATA_HASH, size=83,
            classification='ascii-text', gzipMagic=False,
            alternativesMetadata=header and path.startswith(b'var/lib/dpkg/alternatives/'),
            ownership=ownership(stream, path))
    return r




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
    return mini['review_image'](base+manifest,local['Id'],os.environ['RUNNER_TEMP'], inspector=inspect_frozen)


def complete(r):
    return (r['status']=='completed' and r['regularFilesChecked']>0 and
            r['zipArchivesChecked']==3 and r['zipMembersChecked']==61 and
            r['archivesChecked']['xz']>=1 and r.get('pinnedTextMatches')==1 and
            r.get('pinnedText',{}).get('ownership',{}).get('status') in ('listed','unlisted','unavailable') and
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
