"""scripts/home-totp.py on a terminal of its own, in a temporary directory, with a simulated docker and qrencode.

Run as root (the key belongs to the user of the container): sudo python3 -I scripts/home-totp.test.py
The simulated docker keeps one container and records every call with its arguments.
"""
import json
import os
from pathlib import Path
import pty
import re
import runpy
import select
import subprocess
import sys
import tempfile
import time
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'scripts/home-totp.py'
T = runpy.run_path(str(TOOL))
FAKE = r'''#!/usr/bin/python3
import io, json, os, sys, tarfile, time
from pathlib import Path
S = Path(%r); s = json.loads((S / 'state').read_text()); a = sys.argv[1:]
with (S / 'calls').open('a') as f: f.write(json.dumps([a, sorted(k for k in os.environ if k.startswith(('COMPOSE_', 'PATCHPLAN_')))]) + '\n')
def put(x): sys.stdout.write(x if isinstance(x, str) else json.dumps(x)); sys.exit()
w = s['config']['services']['workspace']
if a[:2] == ['compose', 'config']: sys.exit('bad configuration secret-in-compose') if s.get('invalid') else put(s['config'])
if a[:2] == ['compose', 'ps']: put('c1' if s['container'] else '')
if a[0] == 'ps': put(s.get('other', ''))
if a[0] == 'info': put(s.get('security', ['name=seccomp']))
if a[:2] == ['image', 'inspect']: put([{'Id': 'sha256:' + a[2].replace('sha256:', ''), 'Config': {'User': '1000:1000', 'Env': ['PATH=/bin']}}])
if a[:2] == ['container', 'inspect']: put([s['container']])
if a[0] == 'create': put('box')
if a[0] == 'rm': sys.exit()
if a[0] == 'cp':
    raw = json.dumps({'version': s['version']}).encode(); t = tarfile.TarInfo('package.json'); t.size = len(raw)
    with tarfile.open(fileobj=sys.stdout.buffer, mode='w|') as out: out.addfile(t, io.BytesIO(raw))
    sys.exit()
if a[0] == 'logs': put(s['log'])
if a[:2] == ['compose', 'up']:
    file = w['volumes'][-1]['source']; ok = Path(file).is_file() and not s.get('unhealthy')
    s['container'] = json.loads((S / 'made').read_text()); c = s['container']
    c['Config']['Env'] = ['PATH=/bin', *(k + '=' + v.replace('$$', '$') for k, v in w['environment'].items())]
    c['Mounts'] = [dict(Type=v['type'], Source=v['source'], Name='p_' + v['source'], Destination=v['target'], RW=not v.get('read_only')) for v in w['volumes']]
    c['State'] = dict(Running=ok, StartedAt=time.strftime('%%Y-%%m-%%dT%%H:%%M:%%S.5Z', time.gmtime()), Health={'Status': 'healthy' if ok else 'unhealthy'})
    if not s.get('ignored'): s['log'] = 'Patchplan sign-in: password and authentication code (TOTP).\n'
    (S / 'state').write_text(json.dumps(s)); sys.exit(0 if ok else 1)
sys.exit('unexpected docker ' + ' '.join(a))
'''
QR = '#!/bin/sh\nprintf "%%s\\n" "$*" >> %s/qr-arguments\nprintf "QR<"; /bin/cat; printf ">"\n'


class World:
    def __init__(self, base, configured=True, qr=True):
        self.base, self.dir, self.bin = base, base / 'project', base / 'bin'
        self.dir.mkdir(parents=True); self.bin.mkdir()
        self.key = self.dir / 'secrets/home-totp'
        (self.bin / 'docker').write_text(FAKE % str(base)); (self.bin / 'docker').chmod(0o755)
        if qr:
            (self.bin / 'qrencode').write_text(QR % base); (self.bin / 'qrencode').chmod(0o755)
        volumes = [{'type': 'volume', 'source': 'data', 'target': '/data'}, {'type': 'bind', 'source': str(self.dir / 'tls'), 'target': '/tls', 'read_only': True}]
        env = {'PATCHPLAN_ORIGIN': 'https://patch.example.org', 'PATCHPLAN_HOME_PASSWORD': 'secret-$$-password'}
        config = {'name': 'p', 'volumes': {'data': {'name': 'p_data'}}, 'networks': {'default': {'name': 'p_default'}},
                  'services': {'workspace': {'image': 'img', 'user': '1000:1000', 'environment': dict(env), 'volumes': list(volumes), 'networks': {'default': None},
                                             'ports': [{'target': 3000, 'published': '8087', 'host_ip': '192.0.2.10', 'protocol': 'tcp'}]}}}
        container = {'Id': 'c1', 'Image': 'sha256:img', 'Config': {'Env': ['PATH=/bin', 'PATCHPLAN_ORIGIN=https://patch.example.org', 'PATCHPLAN_HOME_PASSWORD=secret-$-password'], 'Labels': {}},
                     'Mounts': [dict(Type=v['type'], Source=v['source'], Name='p_' + v['source'], Destination=v['target'], RW=not v.get('read_only')) for v in volumes],
                     'HostConfig': {'PortBindings': {'3000/tcp': [{'HostIp': '192.0.2.10', 'HostPort': '8087'}]}}, 'NetworkSettings': {'Networks': {'p_default': {}}},
                     'State': {'Running': True, 'StartedAt': '2026-01-01T00:00:00.1Z', 'Health': {'Status': 'healthy'}}}
        (base / 'made').write_text(json.dumps(container))
        self.state = dict(config=config, container=container, version='3.4.0', log='Patchplan sign-in: password only.\n')
        if configured:
            self.workspace['environment'][T['SETTING']] = T['TARGET']
            self.workspace['volumes'].append({'type': 'bind', 'source': str(self.key), 'target': T['TARGET'], 'read_only': True})
        self.save()

    workspace = property(lambda self: self.state['config']['services']['workspace'])

    def save(self): (self.base / 'state').write_text(json.dumps(self.state))
    def load(self): self.state = json.loads((self.base / 'state').read_text())
    def calls(self): return [json.loads(l) for l in (self.base / 'calls').read_text().splitlines()] if (self.base / 'calls').exists() else []
    def ups(self): return [a for a, _ in self.calls() if a[:2] == ['compose', 'up']]

    def run(self, *args, answer=None, terminal=True):
        """(exit status, all that was on the terminal, the key that was shown)"""
        env = dict(PATH=str(self.bin), HOME=str(self.base), COMPOSE_FILE='of-this-shell.yaml', PATCHPLAN_ORIGIN='https://of-this-shell')
        command = [sys.executable, '-I', str(TOOL), *args]
        if not terminal:
            done = subprocess.run(command, cwd=self.dir, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True)
            return done.returncode, done.stdout + done.stderr, None
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(self.dir)
            os.execve(sys.executable, command, env)
        text, seen, key, end = '', 0, None, time.time() + 60
        while time.time() < end:
            if not select.select([fd], [], [], 1)[0]:
                continue
            try:
                block = os.read(fd, 65536)
            except OSError:
                break
            if not block:
                break
            text += block.decode()
            m = re.search(r'(Type "rotate" to go on: |Press Enter to show the QR code\. |Type "show" [^:]*: |shows now: )$', text[seen:])
            if m:
                seen = len(text)
                if m[1].startswith('shows'):
                    if shown := re.search(r'QR<(.*?)>', text, re.S):
                        key = urllib.parse.parse_qs(urllib.parse.urlsplit(shown[1]).query)['secret'][0]
                    else:
                        key = re.search(r'Key: ([A-Z2-7 ]+)', text)[1].replace(' ', '')
                    reply = answer(key) if answer else T['code'](T['parse'](key), int(time.time()) // 30)
                else:
                    reply = 'rotate' if 'rotate' in m[1] else 'show' if 'show"' in m[1] else ''
                os.write(fd, (reply + '\n').encode() if reply is not None else b'\x03')
        os.close(fd)
        return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), text, key

    def refused(self, needle, *args, **kw):
        """Nothing is written and nothing is recreated."""
        look = lambda: (self.key.read_bytes() if self.key.is_file() else None, len(self.ups()))
        before = look()
        status, text, _ = self.run(*(args or ('setup',)), **kw)
        assert status == 1 and needle in text and look() == before, (needle, status, text[-800:])
        assert 'secret-$' not in text and 'secret-in-compose' not in text, 'a setting is in the message'
        assert not self.key.parent.exists() or not [p for p in self.key.parent.iterdir() if p.name.startswith('.')], 'a part of a key was left'


def main():
    assert os.geteuid() == 0, 'run this test with sudo'
    count = 0
    with tempfile.TemporaryDirectory() as tmp:
        def world(**kw):
            nonlocal count
            count += 1
            return World(Path(tmp) / str(count), **kw)
        # RFC 6238 and the rules of the server for a key.
        assert T['code'](b'12345678901234567890', 59 // 30) == '287082' and T['code'](b'12345678901234567890', 1111111109 // 30) == '081804'
        assert T['parse']('A' * 32) is None and T['parse']('short') is None and T['parse']('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567') is not None

        # Setup, twice, then a rotation.
        w = world()
        assert w.run('status', terminal=False)[0] == 1
        status, text, key = w.run('setup')
        assert status == 0 and 'ACTIVE: the running server asks for password and code' in text, text[-800:]
        st = w.key.stat()
        assert w.key.read_text() == key + '\n' and re.fullmatch('[A-Z2-7]{32}', key) and T['parse'](key) and (st.st_uid, st.st_mode & 0o777, st.st_nlink) == (1000, 0o400, 1)
        assert w.key.parent.stat().st_mode & 0o777 == 0o700 and [p.name for p in w.key.parent.iterdir()] == ['home-totp']
        assert re.search(r'QR<otpauth://totp/Patchplan%20Home:admin%40patch\.example\.org\?secret=[A-Z2-7]{32}&issuer=Patchplan%20Home&algorithm=SHA1&digits=6&period=30>', text)
        assert text.rindex('\033[2J\033[3J') > text.index('QR<')  # the screen is cleared
        assert w.ups() == [['compose', 'up', '--detach', '--no-build', '--pull', 'never', '--no-deps', '--force-recreate', '--wait', '--wait-timeout', '180', 'workspace']]
        status, text, again = w.run('setup')
        assert status == 0 and again is None and 'Already active' in text and w.key.read_text() == key + '\n' and len(w.ups()) == 1
        status, text, _ = w.run('status', terminal=False)
        assert status == 0 and text.endswith('\nACTIVE\n') and key not in text
        w.refused('Nothing was changed', 'rotate', answer=lambda k: '000000')
        w.refused('STOPPED', 'rotate', answer=lambda k: None)  # Ctrl-C
        status, text, new = w.run('rotate')
        assert status == 0 and new != key and w.key.read_text() == new + '\n' and w.key.stat().st_mode & 0o777 == 0o400 and len(w.ups()) == 2
        # Neither key is in an argument, a file or the environment of another program; variables of the shell do not count.
        rest = (w.base / 'calls').read_text() + (w.base / 'qr-arguments').read_text()
        assert key not in rest and new not in rest and all(names == [] for _, names in w.calls())

        # With an own start procedure: the new key counts only after the next start.
        os.utime(w.key, (time.time() + 5,) * 2)
        status, text, _ = w.run('status', terminal=False)
        assert status == 1 and 'newer than the running container' in text
        w = world()
        status, text, key = w.run('setup', '--no-recreate')
        assert status == 0 and w.key.is_file() and not w.ups() and 'your own start procedure' in text
        status, text, _ = w.run('status', terminal=False)
        assert status == 1 and 'PASSWORD ONLY' in text and 'valid, private' in text  # configured, not active
        status, text, same = w.run('setup')  # an unfinished setup goes on with the same key
        assert status == 0 and same == key and len(w.ups()) == 1

        w = world(qr=False)
        status, text, key = w.run('setup')
        assert status == 0 and 'Key: ' in text and w.key.read_text() == key + '\n'
        w = world(); w.state['container'] = None; w.save()
        status, text, _ = w.run('setup')
        assert status == 0 and 'start the server in your normal way' in text and w.key.is_file() and not w.ups()
        w = world(); w.state['unhealthy'] = True; w.save()
        status, text, _ = w.run('setup')
        assert status == 1 and 'did not become healthy' in text and 'ACTIVE:' not in text

        w = world(); w.state['ignored'] = True; w.save()  # healthy, but its log speaks of the password only
        status, text, _ = w.run('setup')
        assert status == 1 and 'The container was recreated, but: not verified' in text and 'ACTIVE:' not in text
        w = world()  # another key arrives while the code is scanned: it is not overwritten
        def meanwhile(key):
            w.key.parent.mkdir(mode=0o700); w.key.write_text('OTHER'); return T['code'](T['parse'](key), int(time.time()) // 30)
        status, text, _ = w.run('setup', answer=meanwhile)
        assert status == 1 and 'already exists. Nothing was overwritten' in text and w.key.read_text() == 'OTHER' and not w.ups() and len(list(w.key.parent.iterdir())) == 1

        # Refusals before anything is written.
        world(configured=False).refused('create_host_path: false')
        w = world(configured=False); (w.dir / 'compose.totp.yaml').write_text(''); w.state['container']['Config']['Labels'] = {'com.docker.compose.project.config_files': f'{w.dir}/compose.yaml,{w.dir}/compose.home-https.yaml'}; w.save()
        w.refused('COMPOSE_FILE=compose.yaml:compose.home-https.yaml:compose.totp.yaml')
        w = world(); w.refused('interactive terminal', terminal=False); w.refused('interactive terminal', 'rotate', terminal=False); w.refused('is missing. Use setup', 'rotate')

        def case(needle, change, *args):
            w = world(); change(w); w.save(); w.refused(needle, *args)
        workspace = lambda f: lambda w: f(w.workspace)
        container = lambda f: lambda w: f(w.state['container'])
        case('is not valid', lambda w: w.state.update(invalid=True))
        case('no service "workspace"', lambda w: w.state['config'].update(services={'workspace': None}))
        case('no file of this host is mounted there', workspace(lambda s: s['volumes'].pop()))
        case('must be read-only', workspace(lambda s: s['volumes'][-1].update(read_only=False)))
        case('points into a volume', workspace(lambda s: s['volumes'][-1].update(type='volume', source='data')))
        case('must run as a numeric user that is not root', workspace(lambda s: s.update(user='0:0')))
        case('maps user IDs', lambda w: w.state.update(security=['name=userns']))
        case('another Compose project (dockhand)', lambda w: w.state.update(container=None, other='dockhand'))
        case('has no second factor', lambda w: w.state.update(version='3.3.0'))
        case('another image', container(lambda c: c.update(Image='sha256:other')))
        case('setting PATCHPLAN_HOME_PASSWORD.', container(lambda c: c['Config']['Env'].__setitem__(2, 'PATCHPLAN_HOME_PASSWORD=secret-$-other')))
        case('setting PATCHPLAN_SMTP_HOST', container(lambda c: c['Config']['Env'].append('PATCHPLAN_SMTP_HOST=x')))
        case('mount /tls', container(lambda c: c['Mounts'].pop()))
        case('mount /data', container(lambda c: c['Mounts'][0].update(Name='other_data')))
        case('published ports', container(lambda c: c['HostConfig']['PortBindings']['3000/tcp'][0].update(HostIp='')))
        case('networks', container(lambda c: c['NetworkSettings']['Networks'].update(proxy={})))

        def files(mode=0o700, content=None, link=None, file_mode=0o400, owner=1000):
            def change(w):
                w.key.parent.mkdir(); w.key.parent.chmod(mode)
                if link:
                    w.key.symlink_to(link)
                elif content is not None:
                    w.key.write_text(content); os.chown(w.key, owner, owner); w.key.chmod(file_mode)
            return change
        good = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567\n'
        case('others can write to it', files(mode=0o770))
        case('not a real directory', lambda w: w.key.parent.symlink_to(w.base))
        case('not an ordinary readable file', files(link='/etc/hostname'))
        case('no valid key', files(content='A' * 32)); case('no valid key', files(content=''))
        case('readable for others', files(content=good, file_mode=0o444))
        case('must belong to user 1000', files(content=good, owner=0))
    print(f'PASS: setup, status and rotate of the second factor in {count} simulated installations; keys only on the terminal and in the file, and nothing written or recreated after a refusal')


if __name__ == '__main__':
    main()
