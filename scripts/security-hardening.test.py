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
