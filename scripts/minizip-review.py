#!/usr/bin/env python3
"""Bounded static MiniZip indicator review; not a vulnerability exemption."""
import io
import hashlib
import gzip
import json
import re
import subprocess
import tarfile
import tempfile
import zipfile
import zlib

MAX_EXPORT = 3 * 1024**3
MAX_MEMBERS = 250000
MAX_ZIP = 64 * 1024**2
MAX_EXPANDED = 256 * 1024**2
MAX_ZIP_MEMBERS = 20000
CHUNK = 1024**2
NAME = re.compile(r'min[i_-]?zip', re.I)
SYMBOLS = (b'zipOpenNewFileInZip', b'unzOpenCurrentFile', b'libminizip', b'pyminizip')
OVERLAP = max(map(len, SYMBOLS)) - 1
ARCHIVES = ('.tar', '.tgz', '.gz', '.bz2', '.xz', '.zst', '.7z', '.rar', '.deb',
            '.rpm', '.apk', '.jar', '.whl', '.zip', '.war', '.egg')


def result(status):
    return {'status': status, 'regularFilesChecked': 0, 'fileNameIndicators': 0,
            'fileContentIndicators': 0, 'zipArchivesChecked': 0,
            'zipMembersChecked': 0, 'zipDeclaredExpandedBytes': 0, 'zipNameIndicators': 0, 'zipContentIndicators': 0,
            'unexaminedArchives': 0, 'limitReached': False,
            'archiveEntries':0, 'expandedBytes':0, 'archiveNameIndicators':0,
            'archiveContentIndicators':0,
            'archivesChecked':dict.fromkeys(('zip','tar','gzip','bzip2','xz'),0),
            'archiveFailures':dict.fromkeys(('zip','tar','gzip','bzip2','xz','unsupported','limit'),0),
            'gzipDetails':[], 'gzipDetailsTruncated':False, 'absenceProven': False, 'automaticException': False}


def search(stream, first=b''):
    hit = False
    tail = first[-OVERLAP:]
    hit |= any(s in first for s in SYMBOLS)
    while True:
        chunk = stream.read(CHUNK)
        if not chunk:
            return hit
        block = tail + chunk
        hit |= any(s in block for s in SYMBOLS)
        tail = block[-OVERLAP:]


def archive_type(name, data):
    name = name.lower()
    if data.startswith(b'PK') or name.endswith(('.zip','.jar','.whl','.war','.egg')):
        return 'zip'
    if data.startswith(b'\x1f\x8b') or name.endswith(('.gz','.tgz')):
        return 'gzip'
    if data.startswith(b'BZh') or name.endswith('.bz2'):
        return 'bzip2'
    if data.startswith(b'\xfd7zXZ\x00') or name.endswith('.xz'):
        return 'xz'
    if data[257:262] == b'ustar' or name.endswith('.tar'):
        return 'tar'
    if name.endswith(ARCHIVES) or data.startswith((b'\x28\xb5\x2f\xfd',b'7z\xbc\xaf\x27\x1c',b'Rar!',b'!<arch>')):
        return 'unsupported'
    return None


class ReviewLimit(Exception):
    pass


def review_archive(kind, data, r, depth=1, path=''):
    detail = None
    if kind == 'gzip':
        detail = dict(depth=depth, size=len(data),
                      pathSha256=hashlib.sha256(path.encode('utf8','surrogateescape')).hexdigest(),
                      contentSha256=hashlib.sha256(data).hexdigest(),
                      magic=data.startswith(b'\x1f\x8b'),
                      suffix=path.lower().endswith(('.gz','.tgz')),
                      location=next((x for x in ('usr/share/doc/', 'usr/share/man/', 'usr/local/', 'var/lib/', 'app/', 'etc/')
                                     if path.lstrip('./').startswith(x)), 'other'),
                      outcome='failed')
        if len(r['gzipDetails']) < 64:
            r['gzipDetails'].append(detail)
        else:
            r['gzipDetailsTruncated'] = True

    def member(name, content):
        r['archiveNameIndicators'] += bool(NAME.search(name))
        r['archiveContentIndicators'] += any(s in content for s in SYMBOLS)
        if kind == 'zip':
            r['zipMembersChecked'] += 1
            r['zipNameIndicators'] += bool(NAME.search(name))
            r['zipContentIndicators'] += any(s in content for s in SYMBOLS)
        nested = archive_type(name, content)
        if nested:
            review_archive(nested, content, r, depth+1, path+'!'+name)

    def reserve():
        r['archiveEntries'] += 1
        if r['archiveEntries'] > MAX_ZIP_MEMBERS:
            raise ReviewLimit

    def read(f):
        cap = min(MAX_ZIP, MAX_EXPANDED-r['expandedBytes'])
        buf = f.read(cap+1)
        r['expandedBytes'] += len(buf)
        if len(buf)>cap:
            raise ReviewLimit
        return buf

    try:
        if depth > 4 or len(data)>MAX_ZIP or r['limitReached']:
            raise ReviewLimit
        stream = io.BytesIO(data)
        if kind == 'zip':
            # Bound central directory allocation before constructing ZipInfo objects.
            if data.count(b'PK\x01\x02') > MAX_ZIP_MEMBERS-r['archiveEntries']:
                raise ReviewLimit
            with zipfile.ZipFile(stream) as z:
                for m in z.infolist():
                    reserve()
                    if m.is_dir():
                        continue
                    if m.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):
                        raise ValueError
                    r['zipDeclaredExpandedBytes'] += m.file_size
                    with z.open(m) as f:
                        member(m.filename, read(f))
            r['zipArchivesChecked'] += 1
        elif kind == 'tar':
            with tarfile.open(fileobj=stream,mode='r:') as t:
                for m in t:
                    reserve()
                    if m.isfile():
                        with t.extractfile(m) as f:
                            member(m.name, read(f))
                    elif not m.isdir():
                        r['archiveNameIndicators'] += bool(NAME.search(m.name) or NAME.search(m.linkname))
        elif kind in ('gzip','bzip2','xz'):
            reserve()
            if kind == 'xz':
                import lzma
                decoder = lzma.LZMADecompressor(memlimit=64*1024**2)
                cap = min(MAX_ZIP, MAX_EXPANDED-r['expandedBytes'])
                buf = decoder.decompress(data, max_length=cap+1)
                r['expandedBytes'] += len(buf)
                if len(buf)>cap:
                    raise ReviewLimit
                if not decoder.eof or decoder.unused_data:
                    raise ValueError
            else:
                import bz2
                if detail is not None:
                    if not detail['magic']:
                        detail['outcome'] = 'empty' if not data else 'missing-gzip-magic'
                        raise ValueError
                    if len(data)<10:
                        raise EOFError
                    if data[2]!=8 or data[3] & 224:
                        detail['outcome']='invalid-header'
                        raise ValueError
                with (gzip.GzipFile(fileobj=stream) if kind=='gzip' else bz2.BZ2File(stream)) as f:
                    buf = read(f)
            member('', buf)
        else:
            raise ValueError
        if detail is not None:
            detail.update(outcome='decoded', decodedBytes=len(buf))
        r['archivesChecked'][kind] += 1
    except ReviewLimit:
        if detail is not None:
            detail['outcome']='limit'
        r['limitReached'] = True
        r['unexaminedArchives'] += 1
        r['archiveFailures']['limit'] += 1
    except Exception as exc:
        if detail is not None and detail['outcome']=='failed':
            detail['outcome'] = ('truncated' if isinstance(exc,EOFError) else
                'deflate-error' if isinstance(exc,zlib.error) else
                'crc-mismatch' if isinstance(exc,gzip.BadGzipFile) and 'CRC check failed' in str(exc) else
                'size-mismatch' if isinstance(exc,gzip.BadGzipFile) and 'length' in str(exc) else
                'invalid-member' if isinstance(exc,gzip.BadGzipFile) else 'decoder-error')
        # Keep malformed archive diagnostics path-free and explicitly incomplete.
        r['unexaminedArchives'] += 1
        r['archiveFailures'][kind] += 1


def inspect_tar(stream, classify=None):
    r = result('completed')
    used = 0
    with tarfile.open(fileobj=stream, mode='r|') as t:
        for i, m in enumerate(t):
            if i >= MAX_MEMBERS or used + m.size > MAX_EXPORT:
                r['limitReached'] = True
                break
            used += m.size
            if NAME.search(m.name) or (m.issym() or m.islnk()) and NAME.search(m.linkname):
                r['fileNameIndicators'] += 1
            if not m.isfile():
                continue
            with t.extractfile(m) as f:
                prefix = f.read(512)
                kind = archive_type(m.name, prefix)
                if kind == "gzip" and classify and classify(m, prefix):
                    kind = None
                if kind and m.size <= MAX_ZIP:
                    data = prefix + f.read()
                    r['fileContentIndicators'] += any(s in data for s in SYMBOLS)
                    review_archive(kind, data, r, path=m.name)
                else:
                    if kind:
                        r['unexaminedArchives'] += 1
                        r['archiveFailures']['limit'] += 1
                        r['limitReached'] = True
                    r['fileContentIndicators'] += search(f, prefix)
                r['regularFilesChecked'] += 1
    if r['limitReached'] or r['unexaminedArchives']:
        r['status'] = 'partial'
    return r


def review_image(ref, local_id, temp_dir, run=subprocess.run, inspector=inspect_tar):
    # Create without ever starting. No mounts, no network, no pulls. Inspect
    # only identity and mounts, export to an anonymous runner-local file.
    cid = None
    r = result('failed')
    def docker(*args, **kw):
        return run(['docker', *args], check=True, stderr=subprocess.PIPE, timeout=180, **kw)
    try:
        cid = docker('create', '--pull', 'never', '--network', 'none', '--read-only',
                     '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
                     '--entrypoint', '/bin/false', ref, stdout=subprocess.PIPE).stdout.decode().strip()
        if not re.fullmatch(r'[0-9a-f]{64}', cid):
            cid = None
            return r
        info = json.loads(docker('container', 'inspect', '--format',
            '{"image":{{json .Image}},"mounts":{{json .Mounts}}}', cid, stdout=subprocess.PIPE).stdout)
        if info != {'image': local_id, 'mounts': []}:
            return r
        with tempfile.TemporaryFile(dir=temp_dir) as f:
            docker('export', cid, stdout=f)
            if f.tell() > MAX_EXPORT:
                r['limitReached'] = True
                return r
            f.seek(0)
            r = inspector(f)
    except (OSError, ValueError, TypeError, UnicodeError, EOFError, tarfile.TarError, subprocess.SubprocessError):
        pass
    finally:
        if cid:
            try:
                docker('rm', cid, stdout=subprocess.PIPE)
            except (OSError, subprocess.SubprocessError):
                r['status'] = 'failed'
    return r
