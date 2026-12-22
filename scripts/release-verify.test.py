"""Bootstrap release verifier: RFC 8032 vectors, cross-checks with Go and OpenSSL signatures,
and staged-directory attacks (P0-A). Test keys are generated per run; none is stored."""
import base64
import hashlib
import json
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
V = runpy.run_path(str(ROOT / 'packaging/release_verify.py'))
verify, ReleaseError = V['ed25519_verify'], V['ReleaseError']

# RFC 8032 section 7.1: TEST 1, 2, 3 and SHA(abc).
VECTORS = [
    ('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', '',
     'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'),
    ('3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c', '72',
     '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00'),
    ('fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025', 'af82',
     '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a'),
    ('ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf', hashlib.sha512(b'abc').hexdigest(),
     'dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704'),
]


def raises(fn, text=''):
    try:
        fn()
    except (ReleaseError, ValueError, OSError) as exc:
        assert text in str(exc), (text, str(exc))
        return
    raise AssertionError('expected rejection: ' + text)


def rfc_vectors():
    for pk, msg, sig in VECTORS:
        pk, msg, sig = bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sig)
        assert verify(pk, msg, sig)
        assert not verify(pk, msg + b'x', sig)
        bad = bytearray(sig); bad[0] ^= 1
        assert not verify(pk, msg, bytes(bad))
        # Non-canonical S (S + L) must be rejected, as Go does.
        s = int.from_bytes(sig[32:], 'little') + V['_Q']
        if s < 2 ** 256:
            assert not verify(pk, msg, sig[:32] + s.to_bytes(32, 'little'))
        assert not verify(pk[:31], msg, sig) and not verify(pk, msg, sig[:63])
    print('PASS: RFC 8032 vectors and malformed signatures')


def build_tool(work):
    go = shutil.which('go')
    if not go:
        return None
    out = work / 'release-sign'
    subprocess.run([go, 'build', '-o', str(out), '.'], cwd=ROOT / 'tools/release-sign', check=True,
                   env=dict(os.environ, GOTOOLCHAIN='local', CGO_ENABLED='0'))
    return out


def keygen(tool, work, name):
    key = work / (name + '.pem')
    kid, pub = subprocess.run([str(tool), 'keygen', str(key)], capture_output=True, text=True, check=True).stdout.split()
    return key, kid, pub


def sign(tool, key, raw):
    return subprocess.run([str(tool), 'sign', str(key)], input=raw, capture_output=True, check=True).stdout


def openssl_cross(work):
    if not shutil.which('openssl'):
        print('BLOCKED: OpenSSL cross-check (openssl missing)')
        return
    key = work / 'ossl.pem'
    subprocess.run(['openssl', 'genpkey', '-algorithm', 'ed25519', '-out', str(key)], check=True, capture_output=True)
    der = subprocess.run(['openssl', 'pkey', '-in', str(key), '-pubout', '-outform', 'DER'], check=True, capture_output=True).stdout
    pub = der[-32:]
    msg = work / 'msg'
    for data in (b'{"a":1}', b'x', os.urandom(1000)):  # OpenSSL 3.0 -rawin refuses empty input
        msg.write_bytes(data)
        sig = subprocess.run(['openssl', 'pkeyutl', '-sign', '-inkey', str(key), '-rawin', '-in', str(msg)],
                             check=True, capture_output=True).stdout
        assert len(sig) == 64 and verify(pub, data, sig) and not verify(pub, data + b'.', sig)
    print('PASS: OpenSSL Ed25519 signatures verify; altered messages do not')


def make_release(work, tool, key, kid, target='linux-amd64', version='3.2.0', files=None, name='stage'):
    if files is None:
        files = {n: b'fixture ' + n.encode() for n in V['required_package_files'](target)}
        files.update({'setup.sh': b'#!/bin/bash\necho ok\n', 'manifest.json': b'{}', 'patchplan-guard': b'\x7fELF fixture'})
    listing = [dict(name=n, size=len(b), sha256=hashlib.sha256(b).hexdigest()) for n, b in sorted(files.items())]
    platform, arch = target.split('-')
    doc = dict(schema='patchplan-home-release-v2', product='patchplan-home', edition='home', platform=platform, arch=arch,
               target=target, version=version, components=dict(agent='3.2.0', guard='3.2.0', api=1), files=listing, keyId=kid)
    raw = V['canonical'](doc)
    stage = work / name
    stage.mkdir(mode=0o700)
    for n, b in files.items():
        (stage / n).write_bytes(b)
    (stage / 'release.json').write_bytes(raw)
    (stage / 'release.sig').write_bytes(sign(tool, key, raw))
    return stage, raw


def staged_attacks(work, tool):
    key, kid, pub = keygen(tool, work, 'release')
    other, okid, opub = keygen(tool, work, 'attacker')
    public, attacker = V['parse_public_key'](pub), V['parse_public_key'](opub)
    good, raw = make_release(work, tool, key, kid)
    run = lambda stage, **kw: V['verify_release_dir'](str(stage), kw.get('public', public), kw.get('target', 'linux-amd64'),
                                                      kw.get('mode', 'install'), kw.get('installed'), kw.get('expect'))
    assert run(good)['version'] == '3.2.0'
    assert run(good, mode='upgrade', installed='3.1.11')['version'] == '3.2.0'
    assert run(good, mode='repair', installed='3.2.0')
    # Go signature verifies in the bootstrap verifier; same document via the Go tool's verify.
    subprocess.run([str(tool), 'verify', pub, str(good / 'release.json'), str(good / 'release.sig')], check=True, capture_output=True)
    print('PASS: Go-signed canonical release verifies in Python and Go')

    # A manipulated server with its own key and correct hashes is rejected before execution.
    evil, _ = make_release(work, tool, other, okid, name='evil')
    raises(lambda: run(evil), 'signature does not match')
    # Same files, attacker key ID claims to be ours.
    forged = work / 'forged'; shutil.copytree(evil, forged); os.chmod(forged, 0o700)
    doc = json.loads((forged / 'release.json').read_bytes()); doc['keyId'] = kid
    (forged / 'release.json').write_bytes(V['canonical'](doc)); (forged / 'release.sig').write_bytes(sign(tool, other, V['canonical'](dict(doc, keyId=okid))))
    raises(lambda: run(forged), 'signature does not match')
    raises(lambda: run(good, public=attacker), 'signature does not match')
    raises(lambda: run(good, target='linux-arm64'), 'another platform')
    raises(lambda: run(good, mode='upgrade', installed='3.2.0'), 'newer signed release')
    raises(lambda: run(good, mode='upgrade', installed='3.3.0'), 'newer signed release')
    raises(lambda: run(good, mode='rollback', installed='3.3.0', expect='3.1.0'), 'previous version')
    assert run(good, mode='rollback', installed='3.3.0', expect='3.2.0')
    raises(lambda: run(good, mode='install', installed='3.1.0'), 'no installed version')

    def variant(name, mutate):
        stage = work / name
        shutil.copytree(good, stage, symlinks=True)
        os.chmod(stage, 0o700)
        mutate(stage)
        return stage
    raises(lambda: run(variant('tamper', lambda s: (s / 'setup.sh').write_bytes(b'#!/bin/bash\nrm -rf /\n'))), 'differs from the signed release')
    raises(lambda: run(variant('extra', lambda s: (s / 'evil.sh').write_bytes(b'x'))), 'differ from the signed release')
    raises(lambda: run(variant('missing', lambda s: (s / 'setup.sh').unlink())), 'differ from the signed release')
    def symlink(s):
        (s / 'setup.sh').unlink(); (s / 'setup.sh').symlink_to(good / 'setup.sh')
    raises(lambda: run(variant('symlink', symlink)), '')
    def hardlink(s):
        os.link(s / 'setup.sh', work / 'outside-link')
    raises(lambda: run(variant('hardlink', hardlink)), 'differs from the signed release')
    def subdir(s):
        (s / 'setup.sh').unlink(); (s / 'setup.sh').mkdir()
    raises(lambda: run(variant('dir', subdir)), '')
    raises(lambda: run(variant('noncanon', lambda s: (s / 'release.json').write_bytes(raw.replace(b',', b', ', 1)))), 'canonical')
    raises(lambda: run(variant('dupkey', lambda s: (s / 'release.json').write_bytes(raw[:-1] + b',"keyId":"' + kid.encode() + b'"}'))), '')
    raises(lambda: run(variant('nosig', lambda s: (s / 'release.sig').unlink())), '')
    raises(lambda: run(variant('badsig', lambda s: (s / 'release.sig').write_bytes(b'AAAA\n'))), 'signature encoding')
    # Enterprise or another product is never accepted, even signed by the trusted key.
    for field, value in (('edition', 'enterprise'), ('product', 'patchplan-enterprise'), ('schema', 'patchplan-release-v1')):
        doc = json.loads(raw); doc[field] = value
        stage = variant('wrong-' + field, lambda s: None)
        new = V['canonical'](doc)
        (stage / 'release.json').write_bytes(new); (stage / 'release.sig').write_bytes(sign(tool, key, new))
        raises(lambda: run(stage), 'Not a Patchplan Home release' if field != 'schema' else '')
    # Staging must be private and its parents not writable by others.
    loose = variant('loose', lambda s: None); os.chmod(loose, 0o755)
    raises(lambda: run(loose), 'private')
    shared = Path(tempfile.mkdtemp(dir='/tmp')); os.chmod(shared, 0o700)
    stage = shared / 's'; shutil.copytree(good, stage); os.chmod(stage, 0o700)
    raises(lambda: run(stage), 'unsafe parent')
    shutil.rmtree(shared)
    print('PASS: own-key server, forged key ID, wrong key/target/edition, downgrade, tamper, extra, missing, link, directory, non-canonical, duplicate key, staging permissions')

    # ZIP extraction: flat regular files only.
    def zipped(entries, name):
        path = work / (name + '.zip')
        with zipfile.ZipFile(path, 'w') as z:
            for n, data, mode in entries:
                info = zipfile.ZipInfo(n); info.external_attr = mode << 16
                z.writestr(info, data)
        return path
    files = [(n, (good / n).read_bytes(), 0o100600) for n in sorted(os.listdir(good))]
    out = V['extract_zip'](zipped(files, 'ok'), str(work / 'x-ok'))
    whole = Path(zipped(files, 'whole')).read_bytes(); flipped = bytearray(whole); flipped[len(whole) // 3] ^= 1
    for name, data in (('flipped', bytes(flipped)), ('truncated', whole[:len(whole) // 2]), ('empty', b'')):
        (work / name).write_bytes(data)
        raises(lambda: V['extract_zip'](str(work / name), str(work / ('x-' + name))), 'damaged or incomplete')
    assert run(out)['version'] == '3.2.0'
    for name, entries in (('trav', [('../evil', b'x', 0o100600)]), ('abs', [('/etc/x', b'x', 0o100600)]),
                          ('link', files + [('lnk', b'/etc/shadow', 0o120777)]), ('dir', [('d/', b'', 0o040755)]),
                          ('case', files + [('SETUP.SH', b'x', 0o100600)]), ('nested', [('a/b', b'x', 0o100600)])):
        raises(lambda: V['extract_zip'](zipped(entries, name), str(work / ('x-' + name))), '')
    print('PASS: ZIP traversal, absolute, link, directory, case-duplicate and nested entries rejected')

    # K-06: a correctly signed package without a required file is refused (Python; Go and PS have the same rule).
    complete = {n: b'fixture ' + n.encode() for n in V['required_package_files']('linux-amd64')}
    for dropped in ('maint-linux.py', 'patchplan-guard', 'patchplan-agent-linux-amd64', 'release_verify.py'):
        stage, _ = make_release(work, tool, key, kid, files={k: v for k, v in complete.items() if k != dropped}, name='incomplete-' + dropped)
        raises(lambda: run(stage), 'lacks required files: ' + dropped)
    wrong_arch = {k.replace('linux-amd64', 'linux-arm64'): v for k, v in complete.items()}
    stage, _ = make_release(work, tool, key, kid, files=wrong_arch, name='wrong-arch-runtime')
    raises(lambda: run(stage), 'lacks required files: patchplan-agent-linux-amd64')
    win = {n: b'fixture ' + n.encode() for n in V['required_package_files']('windows-amd64')}
    stage, _ = make_release(work, tool, key, kid, target='windows-amd64', files=win, name='win-complete')
    assert run(stage, target='windows-amd64')['target'] == 'windows-amd64'
    stage, _ = make_release(work, tool, key, kid, target='windows-amd64', files={k: v for k, v in win.items() if k != 'ReleaseVerify.ps1'}, name='win-incomplete')
    raises(lambda: run(stage, target='windows-amd64'), 'lacks required files: ReleaseVerify.ps1')
    print('PASS: correctly signed but incomplete packages rejected (Linux, Windows, wrong-architecture runtime)')

    # Release index (K-06: exact fields, sorted unique entries, complete artifact set).
    names = V['expected_distributed']('3.2.0')
    entry = lambda n, size=10: dict(name=n, size=size, sha256='a' * 64)
    def idx(files, **extra):
        doc = dict(schema='patchplan-home-release-index-v1', product='patchplan-home', edition='home', version='3.2.0', keyId=kid, files=files)
        doc.update(extra)
        return V['canonical'](doc)
    index = idx([entry(n) for n in names])
    _, entries = V['verify_index'](index, sign(tool, key, index), public, complete='exact')
    assert sorted(entries) == names
    evil_index = index.replace(kid.encode(), okid.encode())
    raises(lambda: V['verify_index'](evil_index, sign(tool, other, evil_index), public), 'Not a Patchplan Home release index')
    raises(lambda: V['verify_index'](index, sign(tool, other, evil_index), public), 'signature')
    bad = {
        'incomplete': (idx([entry(n) for n in names if 'windows-amd64.zip' not in n]), 'lacks required files'),
        'incomplete-launcher': (idx([entry(n) for n in names if not n.endswith('.ps1')]), 'lacks required files'),
        'duplicate': (idx(sorted([entry(n) for n in names] + [entry(names[0])], key=lambda e: e['name'])), 'Duplicate or unsorted'),
        'case-collision': (idx(sorted([entry(n) for n in names] + [entry(names[0].upper())], key=lambda e: e['name'])), 'Duplicate or unsorted'),
        'unsorted': (idx(list(reversed([entry(n) for n in names]))), 'Duplicate or unsorted'),
        'unknown-field': (idx([entry(n) for n in names], extra=1), 'Not a Patchplan Home release index'),
        'other-edition': (idx([entry(n) for n in names], edition='enterprise'), 'Not a Patchplan Home release index'),
        'path': (idx([entry(n) for n in names] + [entry('../x')]), 'Invalid index entry'),
        'size-zero': (idx([entry(n, 0) for n in names]), 'Invalid index entry'),
        'size-huge': (idx([entry(n, (256 << 20) + 1) for n in names]), 'Invalid index entry'),
        'other-release': (idx([entry(n.replace('3.2.0', '3.1.0')) for n in names]), 'lacks required files'),
    }
    for label, (raw, message) in bad.items():
        raises(lambda: V['verify_index'](raw, sign(tool, key, raw), public), message)
    extra = idx(sorted([entry(n) for n in names] + [entry('patchplan-home-3.2.0-notes.txt')], key=lambda e: e['name']))
    V['verify_index'](extra, sign(tool, key, extra), public)                       # installed tools: a later release may add files
    raises(lambda: V['verify_index'](extra, sign(tool, key, extra), public, complete='exact'), 'exactly the files')
    dup_key = index.replace(b'"edition":"home"', b'"edition":"home","edition":"home"', 1)
    raises(lambda: V['verify_index'](dup_key, sign(tool, key, index), public), 'Duplicate or case-variant JSON key')  # the signer refuses to sign such bytes at all
    print('PASS: signed release index (exact fields, duplicates, case collisions, order, completeness, foreign release)')


def main():
    rfc_vectors()
    # Staging parents must not be writable by others (not /tmp): use the home directory.
    work = Path(tempfile.mkdtemp(prefix='pph-release-', dir=os.path.expanduser('~')))
    os.chmod(work, 0o700)
    try:
        openssl_cross(work)
        tool = build_tool(work)
        if tool is None:
            print('BLOCKED: Go toolchain missing; Go cross-checks and staging tests skipped')
            sys.exit(1)
        staged_attacks(work, tool)
    finally:
        shutil.rmtree(work)


if __name__ == '__main__':
    main()
