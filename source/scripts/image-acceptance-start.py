#!/usr/bin/env python3
"""CI only: the server container of scripts/agent-container.test.py, started from the real signed image and nothing else.

  image-acceptance-start.py IMAGE

A release tests its candidate with that container; every other CI job starts the server from source. This
runs no case, checks no signature and writes no evidence. Needs root, Docker and OpenSSL.
"""
import json, os, runpy, secrets, signal, subprocess, sys, tempfile
from pathlib import Path


def main():
    if len(sys.argv) != 2 or os.geteuid(): sys.exit(__doc__)
    image = sys.argv[1]; signal.signal(signal.SIGTERM, lambda *_: sys.exit('stopped'))
    t = runpy.run_path(str(Path(__file__).resolve().parent / 'agent-container.test.py'), run_name='shared'); out, name = t['out'], t['NAME'] + '-server'
    with tempfile.TemporaryDirectory(prefix='pph-container-') as tmp:
        work = Path(tmp); t['certificates'](work); (work / 'password').write_text(secrets.token_urlsafe(24)); (work / 'password').chmod(0o600)
        with t['server'](work, image, None, 3000):  # comes back only when /healthz answered 204 over TLS
            c, made = json.loads(out('docker', 'inspect', name))[0], json.loads(out('docker', 'image', 'inspect', image))[0]['Config']; h = c['HostConfig']
            assert (c['Config']['User'], c['Config'].get('Entrypoint'), c['Config']['Cmd']) == ('1000:1000', made.get('Entrypoint'), made['Cmd']), c['Config']
            assert out('docker', 'exec', name, 'sh', '-c', 'echo $(id -u):$(id -g)') == '1000:1000'
            assert h['ReadonlyRootfs'] and not h['Privileged'] and h['CapDrop'] == ['ALL'] and not h['CapAdd'] and h['SecurityOpt'] == ['no-new-privileges:true'], h
            assert h['Tmpfs'] == {'/tmp': 'rw,noexec,nosuid,nodev,size=32m'} and h['PortBindings'] == {'3000/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '3000'}]}, h
            assert {m['Destination']: m['RW'] for m in c['Mounts']} == {'/data': True, '/run/tls': False, '/run/secret': False}, c['Mounts']
            assert subprocess.run(['docker', 'exec', name, 'touch', '/app/probe'], capture_output=True).returncode
            db = work / 'data/patchplan-home.sqlite'; s = db.stat()
            assert db.read_bytes()[:16] == b'SQLite format 3\0' and (s.st_uid, s.st_gid) == (1000, 1000) and db.parent.stat().st_mode & 0o7027 == 0, s
        assert not out('docker', 'ps', '-aq', '--filter', 'name=^' + name + '$')
    assert not work.exists()
    print(f'PASS: {image} as the server of the acceptance test: own command, UID/GID 1000, read-only but for /data, database created, /healthz 204 over TLS, everything removed')


if __name__ == '__main__': main()
