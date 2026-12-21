"""K37.7 security regression tests using synthetic archives only."""
import bz2, gzip, io, lzma, runpy, tarfile, zipfile
from pathlib import Path
root = Path(__file__).resolve().parents[1]
mini = runpy.run_path(str(root/'scripts/minizip-review.py'))
pipeline = runpy.run_path(str(root/'scripts/production-pipeline.py'))
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode='w') as archive:
    item = tarfile.TarInfo('private-fixture/pyminizip.so')
    value = b'zipOpenNewFileInZip'
    item.size = len(value)
    archive.addfile(item, io.BytesIO(value))
for kind, compress in [('gzip',gzip.compress),('bzip2',bz2.compress),('xz',lzma.compress)]:
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf,'w') as z:
        z.writestr('nested', compress(buf.getvalue()))
    r = mini['result']('completed')
    mini['review_archive']('zip', zbuf.getvalue(), r)
    assert r['archivesChecked'][kind] == r['archivesChecked']['tar'] == 1
    assert r['archiveNameIndicators'] and r['archiveContentIndicators']
    assert not r['unexaminedArchives'] and 'private-fixture' not in str(r)
    assert not r['automaticException'] and not r['absenceProven']
for kind,data in [('gzip',b'broken'),('unsupported',b'bad'),('zip',b'PK')]:
    r = mini['result']('completed')
    mini['review_archive'](kind,data,r)
    assert r['unexaminedArchives'] and r['archiveFailures'][kind]
r = mini['result']('completed')
mini['review_archive']('gzip',gzip.compress(b'x'),r,5)
assert r['limitReached']
r = mini['result']('completed')
r['expandedBytes'] = mini['MAX_EXPANDED'] - 1
mini['review_archive']('gzip',gzip.compress(b'xx'),r)
assert r['limitReached']
d = pipeline['compare_scan']({'Results':[{'Target':'usr/local/bin/trivy','Vulnerabilities':[
    {'Severity':'CRITICAL'}, {'Severity':'HIGH','FixedVersion':'2'}]}]})
assert d['delta']['HIGH']==-36 and d['delta']['CRITICAL']==0
assert d['trivyHigh']==d['highWithFix']==1 and d['npmTarHigh']==0
docker = (root/'Dockerfile').read_text().split('ENV NODE_ENV=production')[-1]
assert docker.index('npm ci --omit=dev') < docker.index('rm -rf /usr/local/lib/node_modules/npm') < docker.index('USER 1000')
print('PASS: K37.7 nested archives, bounds, redaction, scan comparison and runtime packaging')

# Execute the actual post-removal check with a primed shell command cache.
import subprocess
import tempfile
check = docker.split(' /root/.npm',1)[1].split('&& node --input-type',1)[0].replace('\\\n',' ').strip()
assert check.startswith('&& ') and 'hash -r' in check
with tempfile.TemporaryDirectory() as tmp:
    for remaining in ('none','npm','npx'):
        script = """
        set -e
        PATH="$1"
        export PATH
        /bin/ln -s /bin/true "$1/npm"
        /bin/ln -s /bin/true "$1/npx"
        npm
        npx
        if [ "$2" != npm ]; then /bin/rm "$1/npm"; fi
        if [ "$2" != npx ]; then /bin/rm "$1/npx"; fi
        """ + check[3:]
        result = subprocess.run(['/bin/sh','-c',script,'fixture',tmp,remaining],capture_output=True)
        assert result.returncode == (0 if remaining=='none' else 1), result
        for name in ('npm','npx'):
            (Path(tmp)/name).unlink(missing_ok=True)
print('PASS: cached tool paths cleared and residual npm or npx rejected')

policy=pipeline['POLICY']
scanner={'Target':'usr/local/bin/trivy','Class':'lang-pkgs','Type':'gobinary',
         'Packages':[{'Name':'stdlib','Version':'v1.27.5'},{'Name':'golang.org/x/net','Version':'v0.64.0'}]}
base=[{'Type':'debian','Class':'os-pkgs','Packages':[{'Name':'zlib1g'}]},
      {'Type':'node-pkg','Packages':[{'Name':'pdf-lib'}]}]
def passes(rows):
    return policy['compare']({'Results':rows})['passed']
assert passes(base+[scanner]) and not passes(base) and not passes([scanner])
assert not passes(base+[scanner,scanner])
for pkg in scanner['Packages']:
    assert not passes(base+[dict(scanner,Packages=[pkg])])
for key in policy['IDS']:
    assert not passes(base+[dict(scanner,Vulnerabilities=[dict(Severity='LOW',VulnerabilityID=key)])])
crit=dict(Severity='CRITICAL',VulnerabilityID='CVE-2023-45853',PkgName='zlib1g',InstalledVersion='1:1.2.13.dfsg-1+deb12u1')
base[0]['Vulnerabilities']=[crit]
assert passes(base+[scanner])
assert not policy['review_ok'](mini['result']('completed'),{})
for k in ('VulnerabilityID','PkgName','InstalledVersion'):
    base[0]['Vulnerabilities']=[dict(crit,**{k:'other'})]
    assert not passes(base+[scanner])
print('PASS: K37.10 coverage, pinned scanner modules, targeted findings and critical regression rejection')

# The K37.8.1 observation is scoped to the exact byte pair and metadata profile.
from unittest.mock import patch
import hashlib
name='var/lib/dpkg/alternatives/fixture.gz'
payload=b'auto\n'+b'a'*78
def inspect(entries):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode='w') as archive:
        for path,raw in entries:
            info=tarfile.TarInfo(path)
            info.size=len(raw)
            archive.addfile(info,io.BytesIO(raw))
    stream.seek(0)
    with patch.dict(policy['inspect_frozen'].__globals__,PATH_HASH=hashlib.sha256(name.encode()).hexdigest(),
                    DATA_HASH=hashlib.sha256(payload).hexdigest()):
        return policy['inspect_frozen'](stream)
entries=[(name,payload),('var/lib/dpkg/info/fixture.list',b'/usr/bin/example\n')]
test=inspect(entries)
assert test['status']=='completed' and test['archivesChecked']['gzip']==0
test.update(zipArchivesChecked=3,zipMembersChecked=61)
test['archivesChecked']['xz']=1
inventory={'zlib1g':'1:1.2.13.dfsg-1+deb12u1'}
assert policy['review_ok'](test,inventory)
assert not policy['review_ok'](test,dict(inventory,minizip='1'))
for extra in [(name,payload),('other.gz',payload),(name,b'x'*83)]:
    assert inspect(entries+[extra])['status']=='partial'
assert not policy['review_ok'](dict(test,fileContentIndicators=1),inventory)
print('PASS: bounded metadata classification, duplicate, changed file and MiniZip refusal')
