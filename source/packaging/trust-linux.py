#!/usr/bin/python3 -I
"""Local release trust store for Patchplan Home (Linux). Root only; never contacts the server.

The store, /etc/patchplan-home-release-trust/release-keys.json, lists the Ed25519 release keys
this host accepts (schema patchplan-home-trust-v1, at most 8 keys). The server can never add or
replace a key: changes come only from

  bootstrap  the key an administrator verified out of band, during installation or the 3.2.3
             migration. It never replaces an existing store; an existing store must already
             contain the key.
  rotate     a rotation statement signed by a key that is already trusted, verified by the
             installed Guard (rotation-verify), and confirmed at this terminal.
  add-local  a key the local administrator adds after comparing it with the published trust
             sheet, confirmed at this terminal.
"""
import argparse
import json
import os
import platform
import runpy
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
V = runpy.run_path(str(HERE / 'release_verify.py'))
TRUST = Path('/etc/patchplan-home-release-trust')
STORE = TRUST / 'release-keys.json'
GUARD = Path('/usr/local/libexec/patchplan-home-guard')
SCHEMA = 'patchplan-home-trust-v1'


class TrustError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise TrustError(message)


def protected(path, directory=False, private=False):
    for i, item in enumerate((path, *path.parents)):
        st = item.lstat()
        require(st.st_uid == 0 and not st.st_mode & 0o022 and
                (stat.S_ISDIR(st.st_mode) if i or directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1),
                'Unsafe ownership, permissions or file type: ' + str(item))
        if i == 0 and private:
            require(not st.st_mode & 0o077, 'Private permissions required: ' + str(item))


def validate(store):
    require(isinstance(store, dict) and set(store) == {'schema', 'sequence', 'keys'} and store['schema'] == SCHEMA
            and type(store['sequence']) is int and 0 <= store['sequence'] < 2 ** 53, 'Invalid trust store')
    keys = store['keys']
    require(isinstance(keys, list) and 0 < len(keys) <= 8, 'Trust store needs 1 to 8 keys')
    seen = set()
    for k in keys:
        require(isinstance(k, dict) and set(k) == {'id', 'publicKey', 'source', 'added'} and
                k['source'] in ('bootstrap', 'rotation', 'local') and type(k['added']) is int and k['added'] >= 0,
                'Invalid trust store key')
        public = V['parse_public_key'](k['publicKey'])
        require(k['id'] == V['key_id'](public) and k['id'] not in seen, 'Trust store key ID mismatch or duplicate')
        seen.add(k['id'])
    return store


def load():
    """Return the store, or None if no store exists. A damaged store is an error, never a reset."""
    if not os.path.lexists(TRUST):
        return None
    protected(TRUST, directory=True, private=True)
    if not os.path.lexists(STORE):
        return None
    protected(STORE, private=True)
    raw = STORE.read_bytes()
    require(0 < len(raw) <= 16384, 'Invalid trust store size')
    return validate(json.loads(raw.decode('ascii'), object_pairs_hook=V['_unique']))


def save(store):
    validate(store)
    store['keys'].sort(key=lambda k: k['id'])
    data = json.dumps(store, sort_keys=True, separators=(',', ':')).encode()
    if not os.path.lexists(TRUST):
        TRUST.mkdir(mode=0o700)
    protected(TRUST, directory=True, private=True)
    with tempfile.NamedTemporaryFile(dir=TRUST, delete=False) as f:
        tmp = Path(f.name)
        try:
            os.fchmod(f.fileno(), 0o600)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.replace(tmp, STORE)
            fd = os.open(TRUST, os.O_DIRECTORY | os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            tmp.unlink(missing_ok=True)


def entry(public_b64, source):
    public = V['parse_public_key'](public_b64)
    return dict(id=V['key_id'](public), publicKey=public_b64.strip(), source=source, added=int(time.time() * 1000))


def bootstrap(public_b64):
    new = entry(public_b64, 'bootstrap')
    store = load()
    if store is None:
        save(dict(schema=SCHEMA, sequence=0, keys=[new]))
        print('PPH_TRUST: release key', new['id'], 'installed as the local trust root.')
        return
    require(any(k['id'] == new['id'] for k in store['keys']),
            'This host already trusts other release keys. A different key is never accepted silently: '
            'use a signed rotation or add-local after comparing the published trust sheet.')
    print('PPH_TRUST: release key', new['id'], 'is already trusted.')


def confirm(prompt, expected):
    require(os.isatty(0), 'Run this trust change interactively at a local terminal')
    require(input(prompt).strip() == expected, 'Not confirmed; trust store unchanged')


def show():
    store = load()
    require(store is not None, 'No release trust store on this host')
    print('sequence', store['sequence'])
    for k in store['keys']:
        print(k['id'], k['source'], k['publicKey'])


def rotate(statement, signature):
    store = load()
    require(store is not None, 'No release trust store on this host')
    protected(GUARD)
    result = subprocess.run([str(GUARD), 'rotation-verify', str(statement), str(signature)], capture_output=True,
                            text=True, timeout=30, env={'LC_ALL': 'C'}, cwd='/')
    require(result.returncode == 0, 'Guard rejected the rotation statement (exit %d)' % result.returncode)
    proposed = json.loads(result.stdout, object_pairs_hook=V['_unique'])
    proposed = validate(dict(schema=proposed['schema'], sequence=proposed['sequence'],
                             keys=[dict(id=k['id'], publicKey=k['publicKey'], source=k['source'], added=k['added'])
                                   for k in proposed['keys']]))
    require(proposed['sequence'] > store['sequence'], 'Rotation must increase the sequence')
    before = {k['id'] for k in store['keys']}
    after = {k['id'] for k in proposed['keys']}
    print('Rotation to sequence', proposed['sequence'], 'adds', sorted(after - before) or '-', 'removes', sorted(before - after) or '-')
    confirm('Type ROTATE %d to apply: ' % proposed['sequence'], 'ROTATE %d' % proposed['sequence'])
    save(proposed)
    print('PPH_TRUST: rotation applied.')


def add_local(public_b64):
    store = load()
    require(store is not None, 'No release trust store on this host; install with the verified launcher')
    new = entry(public_b64, 'local')
    require(all(k['id'] != new['id'] for k in store['keys']), 'Key already trusted')
    require(len(store['keys']) < 8, 'Trust store is full; remove a key with a signed rotation first')
    print('Adding release key', new['id'], '- compare it with the independently published trust sheet.')
    confirm('Type the key ID to trust it: ', new['id'])
    store['keys'].append(new)
    store['sequence'] += 1
    save(store)
    print('PPH_TRUST: local key added.')


def verify_package(directory, mode):
    """Verify an extracted package before setup runs any of its other code.

    The key comes from the local store; only on a host without a store (new installation or
    3.2.3 migration) from PATCHPLAN_HOME_TRUST_KEY, which the verified launcher sets after it
    verified the same package with its own embedded key.
    """
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    require(arch, 'Unsupported architecture')
    store = load()
    offered = os.environ.get('PATCHPLAN_HOME_TRUST_KEY', '').strip()
    raw = (Path(directory) / 'release.json').read_bytes()
    claimed = json.loads(raw).get('keyId') if raw.startswith(b'{') else None
    if store is None:
        require(offered, 'No local release trust store. Install with the verified launcher, which supplies the published release key.')
        public = V['parse_public_key'](offered)
    else:
        if offered:
            require(any(k['id'] == V['key_id'](V['parse_public_key'](offered)) for k in store['keys']),
                    'The offered release key is not trusted on this host; use a signed rotation or add-local')
        match = [k for k in store['keys'] if k['id'] == claimed]
        require(match, 'The package is not signed by a release key this host trusts')
        public = V['parse_public_key'](match[0]['publicKey'])
    installed = None
    if mode == 'upgrade':
        approval = Path('/etc/patchplan-home-agent/approval.json')
        protected(approval, private=True)
        installed = json.loads(approval.read_bytes())['Version']
    m = V['verify_release_dir'](str(directory), public, 'linux-' + arch, mode, installed)
    print('PPH_VERIFY: release %s for %s signed by %s verified.' % (m['version'], m['target'], m['keyId']))
    return public


def main(argv):
    require(os.geteuid() == 0, 'Root required')
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    sub = ap.add_subparsers(dest='command', required=True)
    sub.add_parser('show')
    b = sub.add_parser('bootstrap')
    b.add_argument('--key', required=True)
    r = sub.add_parser('rotate')
    r.add_argument('statement', type=Path)
    r.add_argument('signature', type=Path)
    a = sub.add_parser('add-local')
    a.add_argument('--key', required=True)
    vp = sub.add_parser('verify-package')
    vp.add_argument('directory', type=Path)
    vp.add_argument('mode', choices=('install', 'upgrade', 'inspect'))
    args = ap.parse_args(argv)
    if args.command == 'show':
        show()
    elif args.command == 'bootstrap':
        bootstrap(args.key)
    elif args.command == 'rotate':
        rotate(args.statement, args.signature)
    elif args.command == 'verify-package':
        verify_package(args.directory, args.mode)
    else:
        add_local(args.key)


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        raise SystemExit('Home trust: ' + str(exc))
