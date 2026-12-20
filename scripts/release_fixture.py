"""TEST FIXTURE ONLY: throwaway Ed25519 signing (RFC 8032) for Python package tests.

Keys are generated per run from os.urandom and never stored. Real releases are signed only by
tools/release-sign on the release builder. Cross-checks against Go and OpenSSL live in
scripts/release-verify.test.py, so a shared arithmetic error would be caught there.
"""
import base64
import hashlib
import io
import os
import runpy
import zipfile
from pathlib import Path

V = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'packaging/release_verify.py'))
P, Q, G = V['_P'], V['_Q'], V['_G']


def _encode(point):
    x, y, z, _ = point
    zi = pow(z, P - 2, P)
    x, y = x * zi % P, y * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, 'little')


def keypair(seed=None):
    seed = seed or os.urandom(32)
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], 'little') & ((1 << 254) - 8) | (1 << 254)
    return seed, _encode(V['_mul'](a, G))


def sign(seed, message):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], 'little') & ((1 << 254) - 8) | (1 << 254)
    public = _encode(V['_mul'](a, G))
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), 'little') % Q
    R = _encode(V['_mul'](r, G))
    k = int.from_bytes(hashlib.sha512(R + public + message).digest(), 'little') % Q
    return R + ((r + k * a) % Q).to_bytes(32, 'little')


def public_b64(seed):
    return base64.b64encode(keypair(seed)[1]).decode()


def release_zip(files, seed, target='linux-amd64', version='3.2.0'):
    public = keypair(seed)[1]
    platform, arch = target.split('-')
    doc = dict(schema='patchplan-home-release-v2', product='patchplan-home', edition='home', platform=platform, arch=arch,
               target=target, version=version, components=dict(agent='3.2.0', guard='3.2.0', api=1),
               files=[dict(name=n, size=len(b), sha256=hashlib.sha256(b).hexdigest()) for n, b in sorted(files.items())],
               keyId=V['key_id'](public))
    raw = V['canonical'](doc)
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w') as z:
        for n, b in sorted({**files, 'release.json': raw, 'release.sig': base64.b64encode(sign(seed, raw)) + b'\n'}.items()):
            info = zipfile.ZipInfo(n)
            info.external_attr = 0o100600 << 16
            z.writestr(info, b)
    return out.getvalue()
