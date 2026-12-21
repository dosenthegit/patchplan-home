"""K37.10 checks for the exact K37.7.1 scan baseline. No release authority."""
import hashlib
import runpy
from pathlib import Path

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




BASE = dict(CRITICAL=1, HIGH=15, MEDIUM=111, LOW=91, UNKNOWN=10)
EXPECTED = {'stdlib':'v1.27.5', 'golang.org/x/net':'v0.64.0'}
IDS = {'CVE-2026-'+i for i in ('97044','97047','97048','97049','97050','97053')}
ZLIB = 'CVE-2023-45853'


def compare(report):
    results = report['Results']
    scanners = [t for t in results if t.get('Target')=='usr/local/bin/trivy']
    modules = (len(scanners)==1 and scanners[0].get('Type')=='gobinary' and
               scanners[0].get('Class')=='lang-pkgs' and all(
                   [p.get('Version') for p in scanners[0].get('Packages') or [] if p.get('Name')==key]==[version]
                   for key,version in EXPECTED.items()))
    coverage = all(any(t.get('Type')==kind and t.get('Packages') for t in results)
                   for kind in ('node-pkg','debian'))
    counts = dict.fromkeys(BASE,0)
    remaining = unexpected = known = 0
    for target in results:
        for v in target.get('Vulnerabilities') or []:
            severity = v['Severity']
            counts[severity] += 1
            remaining += v['VulnerabilityID'] in IDS
            if severity=='CRITICAL':
                if (target.get('Type')=='debian' and target.get('Class')=='os-pkgs'
                    and v['VulnerabilityID']==ZLIB and v.get('PkgName')=='zlib1g'
                    and v.get('InstalledVersion')=='1:1.2.13.dfsg-1+deb12u1'):
                    known += 1
                else:
                    unexpected += 1
    return dict(baseline=BASE, baselineScanSha256='f7cc556e640596f515fbf87731712abeb8709cf81cecc2308cbe544766daaec4',
                current=counts,delta={k:counts[k]-BASE[k] for k in BASE},
                modulesVerified=modules, packageCoverage=coverage,baselineFixable=8,
                remainingTargetFindings=remaining, unexpectedCritical=unexpected,
                requiresIndependentReview=bool(known), automaticException=False,
                passed=bool(coverage and modules and not remaining and not unexpected and known<=1))


def review_ok(review, inventory):
    return (review['status']=='completed' and review['regularFilesChecked']>0
            and review['zipArchivesChecked']==3 and review['zipMembersChecked']==61
            and review['archivesChecked']['xz']>=1 and not review['gzipDetailsTruncated']
            and not review['limitReached'] and not review['unexaminedArchives']
            and not any(review[k] for k in review if k.endswith('Indicators'))
            and review.get('pinnedTextMatches')==1
            and review.get('pinnedText',{}).get('alternativesMetadata') is True
            and review['pinnedText'].get('ownership',{}).get('status')=='unlisted'
            and inventory.get('zlib1g')=='1:1.2.13.dfsg-1+deb12u1'
            and not any(value for k,value in inventory.items() if k!='zlib1g'))
