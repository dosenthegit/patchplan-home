"""Patchplan Home 3.3.0 release verification for bootstrap (pure Python, standard library only).

Used by the Linux online launcher before any byte of a downloaded package is executed, and by
tests. On an installed host the already-trusted Guard binary verifies releases instead
(guard/release.go); both implement the same rules:

* release.json is canonical JSON (sorted keys, no spaces, ASCII) with schema
  patchplan-home-release-v2, product patchplan-home, edition home, target platform-arch.
* release.sig is base64 of an Ed25519 signature over the exact release.json bytes, made by the
  key whose ID (first 16 hex of SHA-256 over the raw public key) is release.json's keyId and
  which the administrator supplied from an independent channel.
* The staged directory holds exactly the listed files plus release.json and release.sig; each
  is a regular single-link file with the listed size and SHA-256.
* The signed file list contains every file that packaging/release-contents.json requires for the
  platform (K-06): a correctly signed but incomplete package is rejected. Installed verifiers
  require this minimum set; the release gate also requires the exact set.

Ed25519 verification follows RFC 8032 section 5.1.7 (cofactorless equation [S]B = R + [k]A)
with canonical-encoding checks, as Go's crypto/ed25519 does.
"""
import base64
import hashlib
import json
import os
import re
import stat

RELEASE_SCHEMA = 'patchplan-home-release-v2'
INDEX_SCHEMA = 'patchplan-home-release-index-v1'

# K-06: the single, versioned definition of a complete Home release. Copied verbatim from
# packaging/release-contents.json (scripts/check-shared-sources.py enforces the copies).
# BEGIN RELEASE CONTENTS
RELEASE_CONTENTS_JSON = '{"edition":"home","launchers":["patchplan-home-{version}-linux-install.py","patchplan-home-{version}-windows-install.ps1"],"metadata":["INSTALL-SHA256SUMS","RELEASE-INDEX.json","RELEASE-INDEX.sig","RELEASE-STATUS","RELEASE-TRUST.txt","SHA256SUMS"],"package":"patchplan-home-{version}-{target}.zip","packageFiles":{"linux":["approval.json","check-runtime.py","configure-guard-linux.py","enroll.py","install.sh","maint-linux.py","manifest.json","patchplan-agent-{target}","patchplan-guard","patchplan-home-agent-go.openrc","patchplan-home-agent-go.service","patchplan-home-agent-go.timer","patchplan-home-maint","preflight-linux.py","recover-linux.py","release_verify.py","setup.sh","trust-linux.py","uninstall-linux.py","upgrade-linux.py"],"windows":["Configure-Guard.ps1","Install-Runner.ps1","Inventory.ps1","Maint-Windows.ps1","ReleaseVerify.ps1","Runner.ps1","Setup.ps1","Transport.ps1","Uninstall-Runner.ps1","Upgrade-Windows.ps1","Windows-Deployment.ps1","approval.json","manifest.json","patchplan-guard.exe","patchplan-windows-inventory.exe"]},"product":"patchplan-home","schema":"patchplan-home-release-contents-v1","targets":["linux-amd64","linux-arm64","windows-amd64"]}'
# END RELEASE CONTENTS
RELEASE_CONTENTS = json.loads(RELEASE_CONTENTS_JSON)

# --- Ed25519 (verification only) -----------------------------------------------------------
_P = 2 ** 255 - 19
_Q = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    A = (y1 - x1) * (y2 - x2) % _P
    B = (y1 + x1) * (y2 + x2) % _P
    C = 2 * t1 * t2 * _D % _P
    D = 2 * z1 * z2 % _P
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _P, G * H % _P, F * G % _P, E * H % _P)


def _mul(s, point):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _add(q, point)
        point = _add(point, point)
        s >>= 1
    return q


def _equal(a, b):
    x1, y1, z1, _ = a
    x2, y2, z2, _ = b
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def _recover_x(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _decompress(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, 'little')
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


_GY = 4 * pow(5, _P - 2, _P) % _P
_G = (_recover_x(_GY, 0), _GY, 1, _recover_x(_GY, 0) * _GY % _P)


def ed25519_verify(public, message, signature):
    """Return True only for a valid signature. Never raises for malformed input."""
    if not isinstance(public, bytes) or not isinstance(signature, bytes) or len(public) != 32 or len(signature) != 64:
        return False
    a = _decompress(public)
    r = _decompress(signature[:32])
    s = int.from_bytes(signature[32:], 'little')
    if a is None or r is None or s >= _Q:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), 'little') % _Q
    return _equal(_mul(s, _G), _add(r, _mul(k, a)))


# --- canonical JSON and release rules -------------------------------------------------------
class ReleaseError(ValueError):
    """code mirrors Guard's release-verify exit codes (32 manifest ... 37 staging)."""
    def __init__(self, message, code=32):
        super().__init__(message)
        self.code = code


def _require(condition, message, code=32):
    if not condition:
        raise ReleaseError(message, code)


def _unique(pairs):
    obj = {}
    folded = set()
    for key, value in pairs:
        _require(key.lower() not in folded, 'Duplicate or case-variant JSON key')
        folded.add(key.lower())
        obj[key] = value
    return obj


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def _reject_float(text):
    raise ReleaseError('Only integer numbers are allowed')


def _bounded_int(text):
    _require(re.fullmatch(r'-?(0|[1-9][0-9]{0,17})', text), 'Integer out of range')
    return int(text)


def strict_canonical(raw):
    """Parse raw strictly and require that it is already canonical."""
    _require(isinstance(raw, bytes) and 0 < len(raw) <= 262144 and all(0x20 <= c <= 0x7e for c in raw), 'Signed document must be printable ASCII on one line')
    try:
        obj = json.loads(raw.decode('ascii'), object_pairs_hook=_unique, parse_float=_reject_float,
                         parse_int=_bounded_int, parse_constant=_reject_float)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ReleaseError('Signed document is not ASCII JSON') from None
    _require(canonical(obj) == raw, 'Signed document is not canonical')
    return obj


def key_id(public):
    return hashlib.sha256(public).hexdigest()[:16]


def parse_public_key(text):
    _require(isinstance(text, str) and re.fullmatch(r'[A-Za-z0-9+/]{43}=', text.strip()), 'Trusted key must be the base64 raw 32-byte Ed25519 public key')
    public = base64.b64decode(text.strip(), validate=True)
    _require(len(public) == 32 and _decompress(public) is not None, 'Invalid Ed25519 public key')
    return public


def parse_signature(raw):
    raw = raw[:-1] if raw.endswith(b'\n') else raw
    _require(re.fullmatch(rb'[A-Za-z0-9+/]{86}==', raw), 'Invalid signature encoding')
    return base64.b64decode(raw, validate=True)


_VERSION = re.compile(r'(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})')
_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')


def version_tuple(v):
    m = _VERSION.fullmatch(v) if isinstance(v, str) else None
    _require(m, 'Invalid version')
    return tuple(int(x) for x in m.groups())


def validate_manifest(m):
    _require(isinstance(m, dict) and set(m) == {'schema', 'product', 'edition', 'platform', 'arch', 'target', 'version', 'components', 'files', 'keyId'}, 'Unexpected release fields')
    _require(m['schema'] == RELEASE_SCHEMA and m['product'] == 'patchplan-home' and m['edition'] == 'home', 'Not a Patchplan Home release')
    _require(m['platform'] in ('linux', 'windows') and m['arch'] in ('amd64', 'arm64') and m['target'] == m['platform'] + '-' + m['arch'], 'Invalid release target')
    version_tuple(m['version'])
    c = m['components']
    _require(isinstance(c, dict) and set(c) == {'agent', 'guard', 'api'} and c['api'] == 1 and type(c['api']) is int, 'Invalid components')
    version_tuple(c['agent'])
    version_tuple(c['guard'])
    _require(isinstance(m['keyId'], str) and re.fullmatch(r'[a-f0-9]{16}', m['keyId']), 'Invalid key ID')
    files = m['files']
    _require(isinstance(files, list) and 0 < len(files) <= 64, 'Invalid file list')
    seen, previous = set(), ''
    for f in files:
        _require(isinstance(f, dict) and set(f) == {'name', 'size', 'sha256'}, 'Invalid file entry')
        name = f['name']
        _require(isinstance(name, str) and _NAME.fullmatch(name) and name not in ('release.json', 'release.sig')
                 and name.lower() not in seen and name > previous, 'Invalid, duplicate or unsorted file name')
        _require(type(f['size']) is int and 0 < f['size'] <= 128 << 20, 'Invalid file size')
        _require(isinstance(f['sha256'], str) and re.fullmatch(r'[a-f0-9]{64}', f['sha256']), 'Invalid file digest')
        seen.add(name.lower())
        previous = name
    return m


def _private_dir(path):
    path = os.path.abspath(path)
    st = os.lstat(path)
    _require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and not st.st_mode & 0o077, 'Staging directory must be private', 37)
    while True:
        parent = os.path.dirname(path)
        if parent == path:
            return
        path = parent
        st = os.lstat(path)
        _require(stat.S_ISDIR(st.st_mode) and st.st_uid in (0, os.geteuid()) and not st.st_mode & 0o022,
                 'Staging directory has an unsafe parent: ' + path, 37)


def _file_ok(path, size, digest):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size != size:
            return False
        h = hashlib.sha256()
        remaining = size + 1
        while remaining:
            chunk = os.read(fd, min(1 << 20, remaining))
            if not chunk:
                break
            h.update(chunk)
            remaining -= len(chunk)
        return remaining == 1 and h.hexdigest() == digest
    finally:
        os.close(fd)


def required_package_files(target):
    """Files every signed package for target must list (K-06)."""
    _require(target in RELEASE_CONTENTS['targets'], 'Release is for another platform or architecture', 34)
    return sorted(n.replace('{target}', target) for n in RELEASE_CONTENTS['packageFiles'][target.split('-')[0]])


def expected_distributed(version):
    """Names a complete release index lists for version: every package and both launchers."""
    version_tuple(version)
    names = [RELEASE_CONTENTS['package'].replace('{version}', version).replace('{target}', t) for t in RELEASE_CONTENTS['targets']]
    names += [n.replace('{version}', version) for n in RELEASE_CONTENTS['launchers']]
    return sorted(names)


def verify_release_dir(staging, public, target, mode, installed=None, expect=None):
    """Verify a staged release. mode: install, upgrade, repair, rollback, inspect. Returns the manifest."""
    _private_dir(staging)
    with open(os.path.join(staging, 'release.json'), 'rb') as f:
        raw = f.read(262145)
    m = validate_manifest(strict_canonical(raw))
    try:
        with open(os.path.join(staging, 'release.sig'), 'rb') as f:
            signature = parse_signature(f.read(200))
    except (OSError, ReleaseError) as exc:
        raise ReleaseError('Missing or invalid release signature: ' + str(exc), 33) from None
    _require(m['keyId'] == key_id(public) and ed25519_verify(public, raw, signature), 'Release signature does not match the trusted key', 33)
    _require(m['target'] == target, 'Release is for another platform or architecture', 34)
    names = sorted(os.listdir(staging))
    _require(names == sorted([f['name'] for f in m['files']] + ['release.json', 'release.sig']), 'Staged files differ from the signed release', 35)
    for f in m['files']:
        _require(_file_ok(os.path.join(staging, f['name']), f['size'], f['sha256']), 'Staged file differs from the signed release: ' + f['name'], 35)
    missing = sorted(set(required_package_files(target)) - {f['name'] for f in m['files']})
    _require(not missing, 'Signed release lacks required files: ' + ', '.join(missing), 35)
    new = version_tuple(m['version'])
    if mode == 'install':
        _require(installed is None, 'Install mode requires no installed version')
    elif mode == 'inspect':
        pass  # local operations that install no new code (resume, uninstall): authenticity only
    elif mode in ('upgrade', 'repair', 'rollback'):
        old = version_tuple(installed)
        _require(not (mode == 'upgrade' and new <= old), 'Only a newer signed release can be installed as an upgrade', 36)
        _require(not (mode == 'repair' and new != old), 'Repair requires the installed version', 36)
        _require(not (mode == 'rollback' and (new >= old or m['version'] != expect)), 'Rollback only to the recorded previous version', 36)
    else:
        raise ReleaseError('Unknown verification mode')
    return m


def verify_index(raw, signature_raw, public, complete='minimum'):
    """Verify RELEASE-INDEX.json and return (index, entries by name).

    K-06: exact top-level fields, a valid version, a strictly sorted list without duplicates (also
    case-insensitively, for Windows), bounded sizes and digests. complete='minimum' requires every
    package and launcher of RELEASE_CONTENTS for the index version (installed tools: a later release
    may add files); complete='exact' (release gate) requires exactly that set.
    """
    index = strict_canonical(raw)
    _require(isinstance(index, dict) and set(index) == {'schema', 'product', 'edition', 'version', 'keyId', 'files'}
             and index['schema'] == INDEX_SCHEMA and index['product'] == 'patchplan-home'
             and index['edition'] == 'home' and index['keyId'] == key_id(public), 'Not a Patchplan Home release index')
    _require(ed25519_verify(public, raw, parse_signature(signature_raw)), 'Release index signature does not match the trusted key')
    version_tuple(index['version'])
    files = index['files']
    _require(isinstance(files, list) and 0 < len(files) <= 64, 'Invalid index file list')
    entries, lower, previous = {}, set(), ''
    for f in files:
        _require(isinstance(f, dict) and set(f) == {'name', 'size', 'sha256'} and isinstance(f['name'], str)
                 and _NAME.fullmatch(f['name']) and type(f['size']) is int and 0 < f['size'] <= ZIP_LIMIT
                 and isinstance(f['sha256'], str) and re.fullmatch(r'[a-f0-9]{64}', f['sha256']), 'Invalid index entry')
        _require(f['name'].lower() not in lower and f['name'] > previous, 'Duplicate or unsorted index entry: ' + f['name'])
        lower.add(f['name'].lower())
        previous = f['name']
        entries[f['name']] = f
    expected = expected_distributed(index['version'])
    if complete == 'exact':
        _require(sorted(entries) == expected, 'Release index does not list exactly the files of a complete release')
    elif complete == 'minimum':
        missing = sorted(set(expected) - set(entries))
        _require(not missing, 'Release index lacks required files: ' + ', '.join(missing))
    else:
        raise ReleaseError('Unknown index completeness mode')
    return index, entries


# --- staging ---------------------------------------------------------------------------------
ZIP_LIMIT = 256 << 20


def extract_zip(archive, staging):
    """Extract a flat release ZIP into a new private directory without following links.

    Rejects directories, links, special files, unsafe or case-duplicate names, oversized or
    lying entries. Nothing is executed; verify_release_dir decides what the files are worth.
    """
    import zipfile
    import zlib
    try:
        return _extract(zipfile, archive, staging)
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError) as exc:
        raise ReleaseError('The package is damaged or incomplete: ' + str(exc)[:120]) from None


def _extract(zipfile, archive, staging):
    os.mkdir(staging, 0o700)
    _private_dir(staging)
    with zipfile.ZipFile(archive) as z:
        infos = z.infolist()
        _require(0 < len(infos) <= 66, 'Invalid package entry count')
        names = set()
        total = 0
        for info in infos:
            mode = info.external_attr >> 16
            _require(_NAME.fullmatch(info.filename) and info.filename.lower() not in names and not info.is_dir()
                     and stat.S_IFMT(mode) in (0, stat.S_IFREG) and info.flag_bits & 0x1 == 0, 'Invalid package entry: ' + info.filename[:80])
            _require(0 <= info.file_size <= 128 << 20, 'Invalid package entry size')
            names.add(info.filename.lower())
            total += info.file_size
        _require(total <= ZIP_LIMIT, 'Package too large')
        for info in infos:
            fd = os.open(os.path.join(staging, info.filename), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                written = 0
                with z.open(info) as src:
                    while True:
                        chunk = src.read(1 << 20)
                        if not chunk:
                            break
                        written += len(chunk)
                        _require(written <= info.file_size, 'Package entry larger than declared')
                        os.write(fd, chunk)
                _require(written == info.file_size, 'Package entry shorter than declared')
                os.fsync(fd)
            finally:
                os.close(fd)
    return staging


def _cli(argv):
    """python3 -I release_verify.py verify <staging> <base64-key> <target> <mode> [installed] [expect]"""
    if len(argv) < 6 or argv[1] != 'verify':
        raise SystemExit(_cli.__doc__)
    installed = argv[6] if len(argv) > 6 else None
    expect = argv[7] if len(argv) > 7 else None
    try:
        m = verify_release_dir(argv[2], parse_public_key(argv[3]), argv[4], argv[5], installed, expect)
    except (OSError, ValueError) as exc:
        import sys
        print('Release verification failed: ' + str(exc), file=sys.stderr)
        raise SystemExit(getattr(exc, 'code', 32))
    print(json.dumps(dict(version=m['version'], target=m['target'], keyId=m['keyId']), sort_keys=True))


if __name__ == '__main__':
    import sys
    _cli(sys.argv)
