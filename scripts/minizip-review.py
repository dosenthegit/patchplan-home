#!/usr/bin/env python3
"""Bounded static MiniZip indicator review; not a vulnerability exemption."""
import io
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
            'absenceProven': False, 'automaticException': False}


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


def review_zip(data, r):
    # Cumulative limits: never expand unbounded archives or extract any path.
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            members = z.infolist()
            if (len(members) + r['zipMembersChecked'] > MAX_ZIP_MEMBERS
                    or r['zipDeclaredExpandedBytes'] + sum(m.file_size for m in members) > MAX_EXPANDED):
                r['unexaminedArchives'] += 1
                r['limitReached'] = True
                return
            r['zipDeclaredExpandedBytes'] += sum(m.file_size for m in members)
            for m in members:
                if m.is_dir():
                    continue
                r['zipNameIndicators'] += bool(NAME.search(m.filename))
                with z.open(m) as f:
                    prefix = f.read(4)
                    # Nested/compressed archives are not recursively expanded.
                    if prefix.startswith(b'PK') or m.filename.lower().endswith(ARCHIVES):
                        r['unexaminedArchives'] += 1
                    r['zipContentIndicators'] += search(f, prefix)
                r['zipMembersChecked'] += 1
            r['zipArchivesChecked'] += 1
    except (OSError, ValueError, RuntimeError, NotImplementedError, EOFError, zlib.error, zipfile.BadZipFile):
        r['unexaminedArchives'] += 1


def inspect_tar(stream):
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
                prefix = f.read(4)
                is_zip = prefix.startswith(b'PK') or m.name.lower().endswith(('.zip', '.jar', '.whl', '.war', '.egg'))
                if is_zip and m.size <= MAX_ZIP:
                    data = prefix + f.read()
                    r['fileContentIndicators'] += any(s in data for s in SYMBOLS)
                    review_zip(data, r)
                else:
                    if is_zip or m.name.lower().endswith(ARCHIVES):
                        r['unexaminedArchives'] += 1
                        if is_zip:
                            r['limitReached'] = True
                    r['fileContentIndicators'] += search(f, prefix)
                r['regularFilesChecked'] += 1
    if r['limitReached'] or r['unexaminedArchives']:
        r['status'] = 'partial'
    return r


def review_image(ref, local_id, temp_dir, run=subprocess.run):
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
            r = inspect_tar(f)
    except (OSError, ValueError, TypeError, UnicodeError, EOFError, tarfile.TarError, subprocess.SubprocessError):
        pass
    finally:
        if cid:
            try:
                docker('rm', cid, stdout=subprocess.PIPE)
            except (OSError, subprocess.SubprocessError):
                r['status'] = 'failed'
    return r
