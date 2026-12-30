"""scripts/home-totp.py on a terminal of its own, in a temporary directory, with a simulated docker and qrencode.

Run as root (the key belongs to the user of the container): sudo python3 -I scripts/home-totp.test.py
The simulated docker only answers questions, records every call with its arguments, and refuses to start, stop or
change anything. World.start() plays the start procedure of the owner: a real process that has the key file mounted
in a mount namespace and a root directory of its own, as in a container.
"""
import json
import os
from pathlib import Path
import pty
import re
import runpy
import select
import signal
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
if a[:2] == ['context', 'inspect']: put(s.get('host', 'unix:///var/run/docker.sock'))
if a == ['compose', '--profile', '*', 'config', '--no-env-resolution', '--format', 'json']: sys.exit('unknown flag') if s.get('old') else put(s.get('whole') or s['config'])
if a == ['compose', 'config', '--environment']: put('PASSWORD=secret-in-compose\n' + s.get('names', ''))
if a[:2] == ['compose', 'config']: sys.exit('bad configuration secret-in-compose') if s.get('invalid') else put(s['config'])
if a[:2] == ['compose', 'ps']: put('c1' if s['container'] else '')
if a[0] == 'ps': put(s.get('other', ''))
if a[0] == 'info': put(s.get('security', ['name=seccomp']))
if a[:2] == ['image', 'inspect']: sys.exit('no such image') if s.get('noimage') else put('sha256:' + a[4] + '\n') if a[2] == '--format' else put([{'Config': {'User': '1000:1000'}}])
if a[:2] == ['container', 'inspect']: put([s['container']])
if a[:5] == ['create', '--pull', 'never', '--network', 'none']: put('box')
if a == ['rm', '--volumes', 'box']: sys.exit()
if a[0] == 'cp':
    raw = json.dumps({'version': s['version']}).encode(); t = tarfile.TarInfo('package.json'); t.size = len(raw)
    with tarfile.open(fileobj=sys.stdout.buffer, mode='w|') as out: out.addfile(t, io.BytesIO(raw))
    sys.exit()
if a[0] == 'logs':  # what happens on the host while docker answers
    if s.get('during'): exec(s['during'])
    put(s['log'])
sys.exit('unexpected docker ' + ' '.join(a))
'''
QR = '#!/bin/sh\nprintf "%%s\\n" "$*" >> %s/qr-arguments\nprintf "QR<"; /bin/cat; printf ">"\n'


LABEL = 'com.docker.compose.project.'
TOTP_LOG = 'Patchplan sign-in: password and authentication code (TOTP).\n'
PROCESSES = []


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
        container = {'Id': 'c1', 'Image': 'sha256:img', 'Config': {'Env': ['PATH=/bin', 'PATCHPLAN_ORIGIN=https://patch.example.org', 'PATCHPLAN_HOME_PASSWORD=secret-$-password'], 'Labels': {LABEL + 'working_dir': str(self.dir)}},
                     'Mounts': [dict(Type=v['type'], Source=v['source'], Name='p_' + v['source'], Destination=v['target'], RW=not v.get('read_only')) for v in volumes],
                     'HostConfig': {'PortBindings': {'3000/tcp': [{'HostIp': '192.0.2.10', 'HostPort': '8087'}]}}, 'NetworkSettings': {'Networks': {'p_default': {}}},
                     'State': {'Running': True, 'StartedAt': '2026-01-01T00:00:00.1Z', 'Health': {'Status': 'healthy'}}}
        self.state = dict(config=config, container=container, version='3.4.0', log='Patchplan sign-in: password only.\n')
        if configured:
            self.workspace['environment'][T['SETTING']] = T['TARGET']
            self.workspace['volumes'].append({'type': 'bind', 'source': str(self.key), 'target': T['TARGET'], 'read_only': True})
        self.save()

    workspace = property(lambda self: self.state['config']['services']['workspace'])

    def save(self): (self.base / 'state').write_text(json.dumps(self.state))
    def load(self): self.state = json.loads((self.base / 'state').read_text())
    def calls(self): return [json.loads(l) for l in (self.base / 'calls').read_text().splitlines()] if (self.base / 'calls').exists() else []

    def start(self, log=TOTP_LOG, health='healthy', wait=2.2, mounted=None):
        """The owner recreates the workspace: what is saved now, with the file that is there now."""
        time.sleep(wait)
        root = self.base / f'root-{len(PROCESSES)}'
        inside = Path(str(root) + T['TARGET']); inside.parent.mkdir(parents=True); inside.touch()
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.unshare(os.CLONE_NEWNS)
                subprocess.run(['mount', '--make-rprivate', '/'], check=True)
                subprocess.run(['mount', '--bind', mounted or self.key, inside], check=True)
                os.chroot(root)
                os.write(w, b'1')
                while True:
                    signal.pause()
            finally:
                os._exit(1)
        os.close(w)
        PROCESSES.append(pid)
        assert os.read(r, 1) == b'1', 'the simulated container did not start'
        os.close(r)
        c = self.state['container']
        c['Config']['Env'] = ['PATH=/bin', *(k + '=' + v.replace('$$', '$') for k, v in self.workspace['environment'].items())]
        c['Mounts'] = [dict(Type=v['type'], Source=v['source'], Destination=v['target'], RW=not v.get('read_only')) for v in self.workspace['volumes']]
        now = time.time_ns()
        c['State'] = dict(Running=True, Pid=pid, Health={'Status': health}, StartedAt=time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(now // 10**9)) + f'.{now % 10**9:09d}Z')
        self.state['log'] = log
        self.save()

    def status(self, state, needle=''):
        code, text, _ = self.run('status', terminal=False)
        assert code == (0 if state == 'ACTIVE' else 1) and re.search('(^|\n)' + state + '(\n|:|$)', text) and needle in text, (state, needle, code, text)
        assert ('\nACTIVE\n' in text) == (state == 'ACTIVE'), text
        return text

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
        look = lambda: {str(p): (os.lstat(p).st_ino, os.lstat(p).st_mode, p.read_bytes() if p.is_file() else None) for p in self.dir.rglob('*')}
        before = look()
        status, text, _ = self.run(*(args or ('setup',)), **kw)
        assert status == 1 and needle in text and look() == before and 'saved' not in text.replace('saved configuration', ''), (needle, status, text[-800:])
        assert 'secret-$' not in text and 'secret-in-compose' not in text, 'a setting is in the message'
        assert not self.key.parent.exists() or not [p for p in self.key.parent.iterdir() if p.name.startswith('.')], 'a part of a key was left'
        return text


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

        # Setup saves the key; the owner starts the server; only then it is active. Then a rotation, the same way.
        w = world()
        w.status('CONFIGURED, NOT ACTIVE YET|NOT VERIFIED', 'run setup')
        status, text, key = w.run('setup')
        assert status == 0 and 'NOT ACTIVE YET' in text and 'usual start procedure' in text and T['START'] in text, text[-800:]
        st = w.key.stat()
        assert w.key.read_text() == key + '\n' and re.fullmatch('[A-Z2-7]{32}', key) and T['parse'](key) and (st.st_uid, st.st_mode & 0o777, st.st_nlink) == (1000, 0o400, 1)
        assert w.key.parent.stat().st_mode & 0o777 == 0o700 and [p.name for p in w.key.parent.iterdir()] == ['home-totp']
        assert re.search(r'QR<otpauth://totp/Patchplan%20Home:admin%40patch\.example\.org\?secret=[A-Z2-7]{32}&issuer=Patchplan%20Home&algorithm=SHA1&digits=6&period=30>', text)
        assert text.rindex('\033[2J\033[3J') > text.index('QR<')  # the screen is cleared
        w.status('CONFIGURED, NOT ACTIVE YET', 'PASSWORD ONLY')
        status, text, same = w.run('setup', '--no-recreate')  # an unfinished setup goes on with the same key
        assert status == 0 and same == key and w.key.stat().st_ino == st.st_ino and w.key.read_text() == key + '\n'
        w.start()
        assert key not in w.status('ACTIVE')
        status, text, again = w.run('setup')
        assert status == 0 and again is None and 'Already ACTIVE' in text and w.key.stat().st_ino == st.st_ino
        w.refused('No right code', 'rotate', answer=lambda k: '000000')
        w.refused('interrupted', 'rotate', answer=lambda k: None)  # Ctrl-C
        w.status('ACTIVE')
        status, text, new = w.run('rotate')
        assert status == 0 and 'NOT ACTIVE YET' in text and 'key of before' in text and new != key and w.key.read_text() == new + '\n' and w.key.stat().st_mode & 0o777 == 0o400
        w.status('CONFIGURED, NOT ACTIVE YET', 'still has the key file of before')  # really the old file, still mounted
        w.start()
        w.status('ACTIVE')

        # No false ACTIVE. The times are those of the file system and the container, to the nanosecond.
        def times(change, state, needle):
            keep = json.dumps(w.state); change(w.state['container'], w.state); w.save()
            w.status(state, needle)
            w.state = json.loads(keep); w.save()
        ns = lambda n: time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(n // 10**9)) + f'.{n % 10**9:09d}Z'
        changed = w.key.stat().st_ctime_ns
        at = lambda n: lambda c, s: c['State'].update(StartedAt=n if isinstance(n, str) else ns(n))
        times(at(changed - 8 * 10**8), 'NOT VERIFIED', 'was changed after the start')
        times(at(changed - 1), 'NOT VERIFIED', 'was changed after the start')
        times(at(changed + 10**9), 'NOT VERIFIED', 'just before it')
        times(at(time.time_ns() + 60 * 10**9), 'NOT VERIFIED', 'timedatectl')
        times(at('0001-01-01T00:00:00Z'), 'NOT VERIFIED', '')
        times(at('unknown'), 'NOT VERIFIED', 'timedatectl')
        times(lambda c, s: s.update(log='Patchplan sign-in: password only.\n'), 'NOT VERIFIED', 'does not say')
        times(lambda c, s: s.update(log=''), 'NOT VERIFIED', 'does not say')
        times(lambda c, s: s.update(log=TOTP_LOG + 'PPH_TOTP: sign-in is closed: x\n'), 'NOT VERIFIED', 'closed the sign-in')
        times(lambda c, s: c['State']['Health'].update(Status='starting'), 'NOT VERIFIED', 'starting')
        times(lambda c, s: c['State'].update(Running=False), 'CONFIGURED, NOT ACTIVE YET', 'not running')
        times(lambda c, s: c['State'].update(Pid=PROCESSES[0]), 'CONFIGURED, NOT ACTIVE YET', 'key file of before')
        times(lambda c, s: c['State'].update(Pid=2**22 + 1), 'NOT VERIFIED', 'cannot be examined')
        times(lambda c, s: c['Mounts'][-1].update(RW=True), 'NOT VERIFIED', 'writable')
        times(lambda c, s: c['Mounts'][-1].update(Source='/other'), 'CONFIGURED, NOT ACTIVE YET', 'another key file')
        times(lambda c, s: s['config']['services']['workspace']['environment'].pop(T['SETTING']), 'NOT CONFIGURED', 'WARNING: the running container has the setting')
        # Something changes while docker reads the log: the last look decides, at the file and at the container.
        state = "s['container']['State'].update(%s); (S / 'state').write_text(json.dumps(s))"
        for during, wanted, needle in (
                (f"n = {str(w.key)!r}; t = n + '.new'; f = open(t, 'w'); f.write(open(n).read()); f.close(); os.chown(t, 1000, 1000); os.chmod(t, 0o400); os.rename(t, n)", 'CONFIGURED, NOT ACTIVE YET', 'key file of before'),
                (f"os.utime({str(w.key)!r})", 'NOT VERIFIED', 'was changed after the start'), (f"os.unlink({str(w.key)!r})", 'NOT VERIFIED', 'cannot be examined'),
                (state % "Health={'Status': 'unhealthy'}", 'NOT VERIFIED', 'unhealthy'), (state % 'Paused=True', 'NOT VERIFIED', 'meanwhile'), (state % 'Pid=1', 'NOT VERIFIED', 'meanwhile'), (state % "StartedAt='2026-01-01T00:00:00Z'", 'NOT VERIFIED', 'meanwhile')):
            w.status('ACTIVE')
            content = w.key.read_text()
            times(lambda c, s: s.update(during=during), wanted, needle)
            if str(w.key) in during:  # the owner starts the server with the file that is there now
                w.key.unlink(missing_ok=True); w.key.write_text(content); os.chown(w.key, 1000, 1000); w.key.chmod(0o400)
                w.start()
        w.status('ACTIVE')
        w.key.chmod(0o600)  # written into the same file after the start: also the running container sees it
        with w.key.open('r+') as f:
            f.write('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567\n')
        w.status('NOT VERIFIED', 'was changed after the start')
        # Neither key is in an argument, and no variable of the shell reached docker. It was only asked.
        rest = (w.base / 'calls').read_text() + (w.base / 'qr-arguments').read_text()
        assert key not in rest and new not in rest and all(names == [] for _, names in w.calls())
        asked = {' '.join(a[:2]).replace('compose --profile', 'compose config') if a[0] in ('compose', 'context', 'image', 'container') else a[0] for a, _ in w.calls()}
        assert asked == {'context inspect', 'compose config', 'compose ps', 'container inspect', 'image inspect', 'info', 'create', 'cp', 'rm', 'logs'}, asked

        w = world(qr=False)
        status, text, key = w.run('setup')
        assert status == 0 and 'Key: ' in text and w.key.read_text() == key + '\n'
        w = world(); w.state['container'] = None; w.save()  # nothing was started yet
        assert w.run('setup')[0] == 0 and w.key.is_file()
        w.status('CONFIGURED, NOT ACTIVE YET', 'not running')

        def meanwhile(w, change):  # something happens while the code is scanned
            def answer(key):
                change(); w.save()
                return T['code'](T['parse'](key), int(time.time()) // 30)
            return answer
        for change, needle in ((lambda w: (w.key.parent.mkdir(mode=0o700), w.key.write_text('OTHER'), w.key.chmod(0o400), os.chown(w.key, 1000, 1000)), 'changed meanwhile'),
                               (lambda w: w.key.parent.symlink_to(w.base), 'is a link'), (lambda w: w.state.update(version='3.3.0'), 'has no second factor'),
                               (lambda w: w.workspace['volumes'][-1].update(source=str(w.dir / 'elsewhere')), 'changed meanwhile')):
            w = world()
            status, text, _ = w.run('setup', answer=meanwhile(w, lambda: change(w)))
            assert status == 1 and needle in text and 'No key was written' in text and (not w.key.exists() or w.key.read_text() == 'OTHER'), text[-600:]

        # Refusals before a key is shown: for a setup, and for a rotation (with --no-recreate) of a file that is there.
        world(configured=False).refused('create_host_path: false')
        w = world(configured=False); (w.dir / 'compose.totp.yaml').write_text(''); w.state['container']['Config']['Labels'][LABEL + 'config_files'] = f'{w.dir}/compose.yaml,{w.dir}/compose.home-https.yaml'; w.save()
        w.refused('COMPOSE_FILE=compose.yaml:compose.home-https.yaml:compose.totp.yaml')
        w = world(); w.refused('interactive terminal', terminal=False); w.refused('interactive terminal', 'rotate', terminal=False); w.refused('is missing. Use setup', 'rotate')

        good = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567\n'
        def put(path, text=good, owner=1000, mode=0o400):
            path.parent.mkdir(mode=0o700, exist_ok=True); path.write_text(text); os.chown(path, owner, owner); path.chmod(mode)
        def case(needle, change):
            for command in (('setup',), ('rotate', '--no-recreate')):
                w = world()
                if command[0] == 'rotate':
                    put(w.key)
                change(w); w.save()
                assert 'QR<' not in w.refused(needle, *command), 'refused only after the key was shown'
        workspace = lambda f: lambda w: f(w.workspace)
        container = lambda f: lambda w: f(w.state['container'])
        case('talks to another machine', lambda w: w.state.update(host='ssh://root@other'))
        case('is not valid', lambda w: w.state.update(invalid=True))
        case('no service "workspace"', lambda w: w.state['config'].update(services={'workspace': None}))
        case('exactly one mount', workspace(lambda s: s['volumes'].pop()))
        case('must be read-only', workspace(lambda s: s['volumes'][-1].update(read_only=False)))
        case('not a volume', workspace(lambda s: s['volumes'][-1].update(type='volume', source='data')))
        case('must run as a numeric user that is not root', workspace(lambda s: s.update(user='0:0')))
        case('maps user IDs', lambda w: w.state.update(security=['name=userns']))
        case('another Compose project (dockhand)', lambda w: w.state.update(container=None, other='dockhand'))
        case('was started in /elsewhere, not here', container(lambda c: c['Config']['Labels'].update({LABEL + 'working_dir': '/elsewhere'})))
        case('has no second factor', lambda w: w.state.update(version='3.3.0'))
        case('has no second factor', lambda w: w.state.update(version='3.3.0', container=None))
        case('is not on this host', lambda w: w.state.update(noimage=True, container=None))
        case('another image', container(lambda c: c.update(Image='sha256:other')))

        # One file, one purpose: the password, the TLS key or .env can never become the key, under whatever name.
        def alias(how):
            def change(w):
                password = w.dir / 'secrets/home-password'
                put(password, 'the password of the administrator\n')
                w.key.unlink(missing_ok=True)
                how(w, password)
            return change
        bind = lambda source, target='/run/secrets/patchplan_home_password': {'type': 'bind', 'source': str(source), 'target': target, 'read_only': True}
        def link(w, password): os.link(password, w.key)
        case('is not for the key alone', alias(lambda w, p: (w.workspace['volumes'][-1].update(source=str(p)), w.workspace['volumes'].insert(0, bind(p)))))
        case('is not for the key alone', alias(lambda w, p: (link(w, p), w.workspace['volumes'].insert(0, bind(p)))))
        case('not an ordinary file of its own', alias(link))
        case('is not for the key alone', alias(lambda w, p: (w.workspace['volumes'][-1].update(source=str(p)), w.state['config'].update(secrets={'pw': {'file': str(p)}}), w.workspace.update(secrets=[{'source': 'pw'}]))))
        case('is not for the key alone', alias(lambda w, p: (w.workspace['volumes'][-1].update(source=str(p)), w.state['config'].update(secrets={'defined only': {'file': str(p)}}))))
        case('is not for the key alone', alias(lambda w, p: (w.workspace['volumes'][-1].update(source=str(p)), w.state['config']['services'].update(smtp={'volumes': [bind(p)]}))))
        case('is not for the key alone', alias(lambda w, p: (w.workspace['volumes'][-1].update(source=str(p)), w.state['container']['Mounts'].append(dict(Type='bind', Source=str(p), Destination='/x', RW=False)))))
        case('is not for the key alone', workspace(lambda s: s['volumes'].insert(0, bind(Path(s['volumes'][-1]['source']).parent, '/run/secrets'))))
        case('is not for the key alone', lambda w: w.state['config']['volumes']['data'].update(driver_opts={'type': 'none', 'o': 'bind', 'device': str(w.dir)}))
        case('exactly one mount', workspace(lambda s: s['volumes'].append(dict(s['volumes'][-1], source='/other'))))
        case('PATCHPLAN_HOME_PASSWORD_FILE uses the same file', workspace(lambda s: s['environment'].update(PATCHPLAN_HOME_PASSWORD_FILE='/var' + T['TARGET'])))
        case('plain absolute path', workspace(lambda s: s['environment'].update({T['SETTING']: '/run/secrets/../secrets/patchplan_home_totp'})))
        case('exactly one mount', workspace(lambda s: s['volumes'][-1].update(source=str(Path(s['volumes'][-1]['source']).parent), target='/run/secrets')))
        # The configuration was changed, but the running container still reads its password there, under the target of the key.
        def still(name, extra=()):
            def how(w, p):
                w.workspace['volumes'][-1].update(source=str(p))
                w.state['container']['Mounts'].append(dict(Type='bind', Source=str(p), Destination=T['TARGET'], RW=False))
                w.state['container']['Config']['Env'] += [name + '=' + T['TARGET'], *extra]
            return alias(how)
        case('is not for the key alone', still('PATCHPLAN_HOME_PASSWORD_FILE'))
        case('is not for the key alone', still('PATCHPLAN_HOME_PASSWORD_FILE', [T['SETTING'] + '=' + T['TARGET']]))
        case('is not for the key alone', still('PATCHPLAN_SMTP_PASSWORD_FILE', [T['SETTING'] + '=/somewhere/else']))
        # Env files and Compose files under any name; also those of a service that is switched off.
        def named(change, content='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'):
            def how(w):
                p = w.dir / 'secrets/settings'; put(p, content); w.workspace['volumes'][-1].update(source=str(p)); change(w, p)
            return how
        case('is not for the key alone', named(lambda w, p: w.workspace.update(env_file=[{'path': str(p)}])))
        case('is not for the key alone', named(lambda w, p: w.state.update(whole=dict(w.state['config'], services=dict(w.state['config']['services'], smtp={'env_file': [{'path': str(p)}]})))))
        case('is not for the key alone', named(lambda w, p: w.state.update(whole=dict(w.state['config'], services=dict(w.state['config']['services'], smtp={'secrets': [{'source': 'x'}]}), secrets={'x': {'file': str(p)}}))))
        case('is not for the key alone', named(lambda w, p: w.state.update(whole=dict(w.state['config'], services=dict(w.state['config']['services'], smtp={'volumes': [bind(p)]})))))
        case('is not for the key alone', named(lambda w, p: w.state.update(names='COMPOSE_FILE=compose.yaml:secrets/settings\n')))
        case('is not for the key alone', named(lambda w, p: w.state['container']['Config']['Labels'].update({LABEL + 'config_files': f'{w.dir}/compose.yaml,{p}'})))
        for content in ('PATCHPLAN_A=1\n', 'services:\n', '-----BEGIN PRIVATE KEY-----\n'):
            case('something else than a key', named(lambda w, p: None, content))
        case('cannot tell which env files', lambda w: w.state.update(old=True))
        def dotenv(w):
            put(w.dir / '.env', 'PATCHPLAN_ORIGIN=x\n'); w.workspace['volumes'][-1].update(source=str(w.dir / '.env'))
        case('is not for the key alone', dotenv)
        # The same key file as a Compose secret, as compose.totp.yaml writes it.
        w = world(); w.workspace['volumes'].pop(); w.workspace['secrets'] = [{'source': 'patchplan_home_totp', 'target': T['TARGET']}]
        w.state['config']['secrets'] = {'patchplan_home_totp': {'file': str(w.key)}}; w.save()
        assert w.run('setup')[0] == 0 and w.key.is_file()

        def file(change):
            def do(w):
                w.key.parent.mkdir(mode=0o700, exist_ok=True); w.key.unlink(missing_ok=True); change(w)
            return do
        case('Others can change', file(lambda w: (put(w.key), w.key.parent.chmod(0o770))))
        case('Others can change', file(lambda w: (put(w.key), w.dir.chmod(0o777))))
        case('belongs to somebody else', file(lambda w: (put(w.key), os.chown(w.key.parent, 4321, 4321))))
        def linked(w): w.key.parent.rmdir(); w.key.parent.symlink_to(w.base)
        case('is a link or not a directory', file(linked))
        case('not an ordinary readable file', file(lambda w: w.key.symlink_to('/etc/hostname')))
        case('not an ordinary file of its own', file(lambda w: w.key.mkdir()))
        case('not an ordinary file of its own', file(lambda w: os.mkfifo(w.key)))
        case('not an ordinary file of its own', file(lambda w: put(w.key, 'A' * 5000)))
        case('must belong to user 1000', file(lambda w: put(w.key, mode=0o444)))
        case('must belong to user 1000', file(lambda w: put(w.key, owner=0)))
        # Also between the last check and the writing: a file that appears stays, and one that changed is not replaced.
        w = world(); put(w.key)
        for replace, needle in ((None, 'already exists'), ((0, 0, 0, 0, 0), 'was changed meanwhile')):
            try:
                T['publish'](w.key, 1000, 'NEW', replace)
                raise AssertionError('it was overwritten')
            except T['Stop'] as e:
                assert needle in str(e) and w.key.read_text() == good and len(list(w.key.parent.iterdir())) == 1 and not T['SAVED']
        # A dedicated file without a valid key: setup leaves it, rotate replaces it.
        for text in ('', 'A' * 32):
            w = world(); put(w.key, text)
            w.refused('no valid key')
            w.status('NOT VERIFIED', 'no valid key')
            status, _, key = w.run('rotate')
            assert status == 0 and w.key.read_text() == key + '\n'
        case('is missing', lambda w: w.workspace['volumes'][-1].update(source=str(w.dir / 'a/b/home-totp')))
    print(f'PASS: setup, status and rotate of the second factor in {count} simulated installations; keys only on the terminal and in a file of their own; nothing written after a refusal, nothing ever started, and ACTIVE only for the file that the running process has')


if __name__ == '__main__':
    try:
        main()
    finally:
        for process in PROCESSES:
            os.kill(process, signal.SIGKILL)
