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
import hashlib, io, tarfile
target='var/lib/dpkg/alternatives/fixture.gz'
payload=b'auto\n'+b'a'*78
def fixture(entries, pinned=payload, strict=False):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode='w') as t:
        for name,raw in entries:
            info=tarfile.TarInfo(name)
            info.size=len(raw)
            t.addfile(info,io.BytesIO(raw))
    stream.seek(0)
    if strict:
        return a['inspect_tar'](stream)
    with patch.dict(m['inspect_frozen'].__globals__, PATH_HASH=hashlib.sha256(target.encode()).hexdigest(),
                    DATA_HASH=hashlib.sha256(pinned).hexdigest()):
        return m['inspect_frozen'](stream)
one=[(target,payload)]
assert fixture(one,strict=True)['status']=='partial'
good=fixture(one+[('var/lib/dpkg/info/private-owner.list',b'/'+target.encode()+b'\n')])
assert good['status']=='completed' and good['pinnedTextMatches']==1
assert good['pinnedText']['ownership']['ownerCount']==1 and good['pinnedText']['alternativesMetadata']
assert good['archivesChecked']['gzip']==0 and 'private-owner' not in json.dumps(good) and target not in json.dumps(good)
for entries in [one*2,one+[('other.gz',payload)], [('other.gz',payload)],[(target,b'x'*83)]]:
    assert fixture(entries)['status']=='partial'
for bad in (b'\0'*83,b'libminizip'.ljust(83),b'unzOpenCurrentFile'.ljust(83),b'BZh'.ljust(83)):
    assert fixture([(target,bad)],bad)['status']=='partial'
assert not m['complete'](r)
r.update(pinnedTextMatches=1,pinnedText=good['pinnedText'])
r['archivesChecked']['gzip']=0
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
