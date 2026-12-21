"""Offline K37.8 diagnostics and identity regressions."""
import gzip, json, os, runpy
from pathlib import Path
from unittest.mock import patch
m=runpy.run_path(str(Path(__file__).with_name('review-k3771.py')))
a=m['mini']
data=gzip.compress(b'fixture')
for raw,expected in [(data,'decoded'),(b'private-value','missing-gzip-magic'),
                     (b'','empty'), (data[:-3],'truncated'),
                     (data[:-8]+bytes([data[-8]^1])+data[-7:],'crc-mismatch'),
                     (data[:-1]+bytes([data[-1]^1]),'size-mismatch')]:
    r=a['result']('completed')
    a['review_archive']('gzip',raw,r,path='etc/private-fixture.gz')
    assert r['gzipDetails'][0]['outcome']==expected,r
    assert 'private' not in json.dumps(r)
    assert r['unexaminedArchives']==int(expected!='decoded')
    assert not m['complete'](r)
r=a['result']('completed')
r.update(regularFilesChecked=6168,zipMembersChecked=61,zipArchivesChecked=3)
r['archivesChecked'].update(xz=1,gzip=1)
assert m['complete'](r)
for key in ('unexaminedArchives','archiveContentIndicators','limitReached','gzipDetailsTruncated'):
    assert not m['complete'](dict(r,**{key:1}))
with patch.dict(os.environ, GITHUB_REPOSITORY=m['repo']), patch('subprocess.run') as call, patch.dict(
        m['review'].__globals__,raw=lambda x:{'manifests':[]}):
    try:
        m['review']()
    except ValueError:
        pass
    else:
        raise AssertionError('wrong index accepted')
    assert call.call_count==1 and m['commit'] in call.call_args.args[0]
print('PASS: GZIP outcomes, redaction, incomplete coverage and mismatched index refusal')
