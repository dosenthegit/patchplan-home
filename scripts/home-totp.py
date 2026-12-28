#!/usr/bin/env python3
"""Two-factor sign-in of Patchplan Home, on the Docker host, in the directory of the Compose project:

  sudo python3 home-totp.py setup     make a key, show it as a QR code, recreate the workspace container
  sudo python3 home-totp.py status    is it configured, and does the running server ask for a code?
  sudo python3 home-totp.py rotate    a new key: lost phone, or the key may be known

With --no-recreate, setup and rotate leave the start to you (a systemd unit or a management UI owns the project).

The key is shown on this terminal only, never in a file, an argument, a log or the output of status. Nothing is
changed before the phone has shown a right code. No Compose file and no .env is ever edited, and nothing is
recreated unless the new container equals the running one but for this setting. Needs Docker Compose and
Python 3; the QR code needs the optional program qrencode. See docs/MAINTENANCE.md, "Two-factor sign-in".
"""
import base64
import calendar
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import secrets
import stat
import struct
import subprocess
import sys
import tarfile
import time
import urllib.parse

SETTING = 'PATCHPLAN_HOME_TOTP_FILE'
TARGET = '/run/secrets/patchplan_home_totp'
YAML = f'''services:
  workspace:
    environment:
      {SETTING}: {TARGET}
    volumes:
      - type: bind
        source: ./secrets/home-totp
        target: {TARGET}
        read_only: true
        bind:
          create_host_path: false'''


class Stop(Exception):
    pass


def need(ok, message):
    if not ok:
        raise Stop(message)


# --- Docker. Only what is saved in the project counts: variables of this shell would be gone at the next start. ----
ENV = {k: v for k, v in os.environ.items() if not k.startswith(('COMPOSE_', 'PATCHPLAN_'))}


def docker(*args, problem, show=False):
    try:
        done = subprocess.run(['docker', *args], env=ENV, stdin=subprocess.DEVNULL, stdout=None if show else subprocess.PIPE, stderr=None if show else subprocess.PIPE)
    except OSError:
        raise Stop('docker cannot be started') from None
    need(done.returncode == 0, problem)  # the output may contain settings: it is not repeated
    return done.stdout


def inspect(kind, name):
    return json.loads(docker(kind, 'inspect', name, problem=f'docker cannot inspect the {kind}'))[0]


class Project:
    """The saved Compose configuration of this directory, and the workspace container that exists now."""

    def __init__(self):
        raw = docker('compose', 'config', '--format', 'json', problem='The Compose configuration of this directory is not valid. Run this in the project directory; "docker compose config --quiet" shows the reason')
        self.config = json.loads(raw)
        self.service = (self.config.get('services') or {}).get('workspace')
        need(self.service, 'This Compose project has no service "workspace"')
        self.env = {k: str(v).replace('$$', '$') for k, v in (self.service.get('environment') or {}).items() if v is not None}
        ids = docker('compose', 'ps', '--all', '--quiet', 'workspace', problem='The containers of the project cannot be listed').decode().split()
        need(len(ids) <= 1, 'There is more than one workspace container')
        self.container = inspect('container', ids[0]) if ids else None
        if not ids:
            other = docker('ps', '--filter', 'label=com.docker.compose.service=workspace', '--format', '{{.Label "com.docker.compose.project"}}', problem='docker ps failed').decode().split()
            need(not other, f'A workspace runs in another Compose project ({", ".join(other)}), not in {self.config.get("name")}. Save its name as COMPOSE_PROJECT_NAME in .env, or start this project first')
        info = docker('info', '--format', '{{json .SecurityOptions}}', problem='docker info failed').decode()
        need('userns' not in info and 'rootless' not in info, 'This Docker maps user IDs. Create the key file by hand, for the mapped user')

    def mounts(self):
        """{path in the container: (host path or volume name, read-only)}"""
        found = {}
        for v in self.service.get('volumes') or []:
            if v.get('type') in ('bind', 'volume'):
                source = v.get('source') or ''
                if v['type'] == 'volume':
                    source = ((self.config.get('volumes') or {}).get(source) or {}).get('name') or source
                found[v['target']] = (source, v.get('read_only') is True)
        for kind, folder in (('secrets', '/run/secrets/'), ('configs', '/')):
            for s in self.service.get(kind) or []:
                target = s.get('target') or s['source']
                file = ((self.config.get(kind) or {}).get(s['source']) or {}).get('file')
                if file:
                    found[target if target.startswith('/') else folder + target] = (file, True)
        return found

    def key_file(self):
        """The file on this host that the server will read, or None when nothing is configured."""
        path = self.env.get(SETTING)
        if path is None:
            return None
        need(path.startswith('/'), SETTING + ' must be an absolute path in the container')
        for target, (source, read_only) in sorted(self.mounts().items(), key=lambda x: -len(x[0])):
            if path == target or path.startswith(target.rstrip('/') + '/'):
                need(source.startswith('/'), SETTING + ' points into a volume. Mount a file of this host, read-only')
                need(read_only, f'The mount of {target} must be read-only')
                return Path(source + path[len(target.rstrip('/')):])
        raise Stop(f'{SETTING} is set to {path}, but no file of this host is mounted there')

    def uid(self):
        user = self.service.get('user') or (inspect('image', self.service['image'])['Config'].get('User') or '')
        number = str(user).split(':')[0]
        need(number.isdigit() and int(number) > 0, 'The workspace must run as a numeric user that is not root')
        return int(number)

    def version(self):
        """From the files of the image: a container whose key file is lost cannot be read. Nothing is started."""
        box = docker('create', '--network', 'none', self.container['Image'], problem='The image cannot be read').decode().strip()
        try:
            raw = docker('cp', box + ':/app/package.json', '-', problem='The version of the server cannot be read')
        finally:
            docker('rm', box, problem='The temporary container cannot be removed')
        with tarfile.open(fileobj=io.BytesIO(raw)) as t:
            return json.loads(t.extractfile('package.json').read())['version']

    def differences(self, first):
        """What a new container would change, beside the second factor when it is added now. Names only, no values."""
        c, bad = self.container, []
        mine = lambda d, key: {k: v for k, v in d.items() if not (first and k == key)}
        path = self.env.get(SETTING)
        if inspect('image', self.service['image'])['Id'] != c['Image']:
            bad.append('another image')
        now = dict(x.split('=', 1) for x in c['Config'].get('Env') or [])
        base = dict(x.split('=', 1) for x in inspect('image', c['Image'])['Config'].get('Env') or [])
        want = {**base, **self.env}
        now, want = mine(now, SETTING), mine(want, SETTING)
        bad += ['setting ' + k for k in sorted({*now, *want}) if now.get(k) != want.get(k)]
        have = {m['Destination']: (m.get('Name') if m['Type'] == 'volume' else m['Source'], not m['RW']) for m in c['Mounts'] if m['Type'] in ('bind', 'volume')}
        have, wanted = mine(have, path), mine(self.mounts(), path)
        bad += ['mount ' + k for k in sorted({*have, *wanted}) if have.get(k) != wanted.get(k)]
        ports = lambda rows: sorted((str(port), str(host or ''), str(ip or '').replace('0.0.0.0', '').replace('::', '')) for port, host, ip in rows)
        if ports((f"{p['target']}/{p.get('protocol', 'tcp')}", p.get('published'), p.get('host_ip')) for p in self.service.get('ports') or []) != \
                ports((port, b.get('HostPort'), b.get('HostIp')) for port, bs in (c['HostConfig'].get('PortBindings') or {}).items() for b in bs or []):
            bad.append('published ports')
        if not self.service.get('network_mode'):
            networks = {((self.config.get('networks') or {}).get(n) or {}).get('name') or n for n in self.service.get('networks') or ['default']}
            if networks != set(c['NetworkSettings']['Networks']):
                bad.append('networks')
        return bad

    def check_container(self, first):
        """Before anything is written: the container may be recreated without any other change."""
        if not self.container:
            return
        version = self.version()
        need(re.fullmatch(r'\d+\.\d+\.\d+', version) and tuple(map(int, version.split('.'))) >= (3, 4, 0), f'Server {version} has no second factor and would ignore the setting. Upgrade to 3.4.0 or later first')
        bad = self.differences(first)
        need(not bad, 'The running container was started with something else than what is saved here: ' + ', '.join(bad) + '. Nothing was changed. Save the settings and files of the real start in .env and the Compose files (or start the server normally once), then try again')

    def recreate(self):
        # One container, the image that is here. No build, no pull, no other service.
        docker('compose', 'up', '--detach', '--no-build', '--pull', 'never', '--no-deps', '--force-recreate', '--wait', '--wait-timeout', '180', 'workspace', show=True,
               problem='The workspace did not become healthy. "docker compose logs workspace" shows the reason; the server never starts with the password alone')

    def activity(self, file):
        """(active, what is known about the running server)"""
        c = self.container
        if not c or not c['State'].get('Running'):
            return False, 'the workspace is not running'
        env = dict(x.split('=', 1) for x in c['Config'].get('Env') or [])
        if SETTING not in env:
            return False, 'the running container was started without it: PASSWORD ONLY'
        mount = [m for m in c['Mounts'] if env[SETTING] == m['Destination'] or env[SETTING].startswith(m['Destination'].rstrip('/') + '/')]
        if not mount or any(m['RW'] for m in mount) or not any(m['Source'] + env[SETTING][len(m['Destination'].rstrip('/')):] == str(file) for m in mount):
            return False, 'the running container uses another file or a writable mount'
        started = c['State']['StartedAt']
        whole = re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z', started)
        if file.stat().st_mtime > calendar.timegm(time.strptime(whole[1], '%Y-%m-%dT%H:%M:%S')) + 1:
            return False, 'the key file is newer than the running container, which still uses the key before'
        done = subprocess.run(['docker', 'logs', '--since', started, c['Id']], env=ENV, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if b'PPH_TOTP: sign-in is closed' in done.stdout:
            return False, 'the server has closed the sign-in, see PPH_TOTP in its log'
        if b'Patchplan sign-in: password and authentication code (TOTP).' not in done.stdout:
            return False, 'not verified: the log of the running container does not say that it asks for a code'
        health = (c['State'].get('Health') or {}).get('Status', 'unknown')
        return health == 'healthy', f'the running server asks for password and code; container {health}'


# --- The key ------------------------------------------------------------------------------------------------------
def code(key, step):
    mac = hmac.new(key, struct.pack('>Q', step), hashlib.sha1).digest()
    return '%06d' % ((struct.unpack('>I', mac[mac[19] & 15:][:4])[0] & 0x7fffffff) % 10**6)


def parse(text):
    """The same rule as the server (home-login.mjs, totpSecret)."""
    value = re.sub(r'\s+', '', text).rstrip('=').upper()
    if not re.fullmatch(r'[A-Z2-7]{32,128}', value) or len(value) % 8 in (1, 3, 6):
        return None
    key = base64.b32decode(value + '=' * (-len(value) % 8))
    return key if len(set(key)) >= 8 else None


def folder(path, owner, create=False):
    """An open descriptor of the directory of the key; every later step uses it."""
    parent = path.parent
    if create and not parent.exists() and not parent.is_symlink():
        parent.mkdir(mode=0o700)
        st = parent.parent.stat()
        os.chown(parent, st.st_uid, st.st_gid)
    try:
        fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        raise Stop(f'{parent} is missing or not a real directory') from None
    st = os.fstat(fd)
    need(st.st_uid in (0, owner, parent.parent.stat().st_uid) and not st.st_mode & 0o022, f'{parent} belongs to somebody else or others can write to it. Correct that first (chmod go-w)')
    return fd


def examine(path, owner):
    """(exists, problem). Reads the key only to judge it."""
    try:
        d = folder(path, owner)
    except Stop as e:
        return False, str(e)
    try:
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=d)
        except FileNotFoundError:
            return False, 'missing'
        except OSError:
            return True, 'not an ordinary readable file'
        with os.fdopen(fd) as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > 4096:
                return True, 'not an ordinary file'
            if st.st_mode & 0o077:
                return True, 'readable for others: chmod 400'
            if st.st_uid != owner or not st.st_mode & 0o400:
                return True, f'not readable for the server: it must belong to user {owner} with mode 400'
            return True, None if parse(f.read()) else 'no valid key'
    except UnicodeDecodeError:
        return True, 'no valid key'
    finally:
        os.close(d)


def publish(path, owner, text, replace):
    """Complete and durable, or not at all. A new key never overwrites a file; a rotation replaces it at once."""
    d, name = folder(path, owner, create=True), f'.{path.name}.{secrets.token_hex(6)}'
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=d)
        try:
            with os.fdopen(fd, 'w') as f:
                f.write(text + '\n')
                f.flush()
                os.fchown(f.fileno(), owner, owner)
                os.fchmod(f.fileno(), 0o400)
                os.fsync(f.fileno())
            if replace:
                os.rename(name, path.name, src_dir_fd=d, dst_dir_fd=d)
            else:
                os.link(name, path.name, src_dir_fd=d, dst_dir_fd=d)
        finally:
            try:
                os.unlink(name, dir_fd=d)
            except FileNotFoundError:
                pass
        os.fsync(d)
    except FileExistsError:
        raise Stop(f'{path} already exists. Nothing was overwritten') from None
    finally:
        os.close(d)


# --- The terminal -------------------------------------------------------------------------------------------------
def enroll(text, env):
    """Shows the key on the terminal itself, so that no redirection keeps it, and wants a right code back."""
    key = parse(text)
    host = urllib.parse.urlsplit(env.get('PATCHPLAN_ORIGIN', '')).hostname or 'home'
    issuer, account = 'Patchplan Home', env.get('PATCHPLAN_HOME_USERNAME', 'admin') + '@' + host
    uri = 'otpauth://totp/' + urllib.parse.quote(f'{issuer}:{account}', safe=':') + '?' + urllib.parse.urlencode(
        dict(secret=text, issuer=issuer, algorithm='SHA1', digits=6, period=30), quote_via=urllib.parse.quote)
    with open('/dev/tty', 'w') as out, open('/dev/tty') as answers:
        def ask(question):
            print(question, end='', flush=True, file=out)
            line = answers.readline()
            need(line, 'No answer')
            return line.strip()
        try:
            print('\nWhoever sees the next screen can copy the second factor. Use a private terminal that is not recorded.', file=out)
            try:
                qr = subprocess.run(['qrencode', '-t', 'ANSIUTF8', '-o', '-'], input=uri.encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                picture = qr.stdout.decode() if qr.returncode == 0 else ''
            except OSError:
                picture = ''
            if picture:
                ask('Press Enter to show the QR code. ')
                print('\n' + picture + '\nScan it with an authenticator application.', file=out)
            else:
                need(ask('The program qrencode is not installed (sudo apt install qrencode). Type "show" to see the key as text instead: ') == 'show', 'Stopped. Nothing was changed')
                print('\nKey: ' + ' '.join(text[i:i + 4] for i in range(0, len(text), 4)) + '\nTime based, SHA-1, 6 digits, 30 seconds.', file=out)
            for _ in range(5):
                given = re.sub(r'\s+', '', ask('Type the code that the phone shows now: '))
                step = int(time.time()) // 30
                if any(hmac.compare_digest(code(key, step + n), given) for n in (-1, 0, 1) if given.isascii()):
                    return
                print('That is not right. Compare the clocks of phone and host (timedatectl), then type the next code.', file=out)
            raise Stop('No right code. Nothing was changed')
        finally:
            print('\033[2J\033[3J\033[H', end='', flush=True, file=out)  # screen and scrollback


# --- The three commands -------------------------------------------------------------------------------------------
def not_configured(project):
    here, files = Path.cwd(), []
    if project.container:
        label = (project.container['Config'].get('Labels') or {}).get('com.docker.compose.project.config_files', '')
        files = [os.path.relpath(f, here) for f in label.split(',') if f]
    print('Two-factor sign-in is not configured. Do this once, then run setup again:\n')
    if (here / 'compose.totp.yaml').is_file():
        chosen = [f for f in files or ['compose.yaml'] if f != 'compose.totp.yaml']
        print('Save the selection of Compose files in .env, so that every later start uses it too:\n\n  COMPOSE_FILE=' + ':'.join([*chosen, 'compose.totp.yaml']))
        if not files:
            print('\n(Name every file that you really use, in the same order.)')
    else:
        print('Add these lines to the service "workspace" in your Compose file (under the lists that are already there):\n')
        print(YAML)
    print('\nNothing was changed.')
    return 1


def finish(file, recreate):
    project = Project()  # read again: the real file is there now
    need(project.key_file() == file, 'The configuration changed meanwhile')
    exists, problem = examine(file, project.uid())
    need(exists and not problem, f'{file}: {problem}')
    if not project.container:
        print(f'The key is in {file}. There is no container yet: start the server in your normal way, then run status.')
        return 0
    if not recreate:
        print(f'The key is in {file}. Recreate the workspace with your own start procedure now, then run status.')
        return 0
    project.check_container(first=SETTING not in dict(x.split('=', 1) for x in project.container['Config'].get('Env') or []))
    project.recreate()
    active, text = Project().activity(file)
    need(active, 'The container was recreated, but: ' + text)
    print('ACTIVE: ' + text + '.\nEverybody is signed out. Wait one minute, then sign in with password and code.')
    return 0


def main(argv):
    recreate = '--no-recreate' not in argv
    argv = [a for a in argv if a != '--no-recreate']
    if len(argv) != 1 or argv[0] not in ('setup', 'status', 'rotate') or not recreate and argv[0] == 'status':
        print(__doc__)
        return 2
    command = argv[0]
    need(os.geteuid() == 0, 'Run this with sudo: the key belongs to the user of the container')
    need(command == 'status' or sys.stdin.isatty() and sys.stdout.isatty(), 'This needs an interactive terminal: the key is shown only there. Nothing was changed')
    os.umask(0o077)
    project = Project()
    file = project.key_file()
    if command == 'status':
        if not file:
            print('Configured: no (password only)')
            if project.container and SETTING in dict(x.split('=', 1) for x in project.container['Config'].get('Env') or []):
                print('WARNING: the running container has it, the saved configuration has not. The next recreate would remove the second factor.')
            return 1
        _, problem = examine(file, project.uid())
        active, text = project.activity(file) if not problem else (False, 'not examined')
        print(f'Configured: yes, {SETTING} in the saved Compose configuration\nKey file:   {file}: {problem or "valid, private, readable for the server"}\nServer:     {text}\n{"ACTIVE" if active else "NOT ACTIVE OR NOT VERIFIED"}')
        return 0 if active else 1
    if not file:
        return not_configured(project)
    owner, (exists, problem) = project.uid(), examine(file, project.uid())
    first = SETTING not in dict(x.split('=', 1) for x in (project.container or {'Config': {}})['Config'].get('Env') or [])
    if recreate:
        project.check_container(first)
    if command == 'setup':
        if exists:
            need(not problem, f'{file}: {problem}. It is not overwritten; correct it, or make a new key with rotate')
            if project.activity(file)[0]:
                print('Already active; nothing to do. For a new key or a new phone use rotate.')
                return 0
            text = re.sub(r'\s+', '', file.read_text()).rstrip('=').upper()  # an earlier setup was not finished
        else:
            need(problem == 'missing' or not file.parent.exists(), problem)
            text = base64.b32encode(secrets.token_bytes(20)).decode()
    else:
        need(exists, f'{file} is missing. Use setup')
        print('The present key stops working, and everybody is signed out. The old entry in the authenticator is useless afterwards.')
        need(input('Type "rotate" to go on: ').strip() == 'rotate', 'Stopped. Nothing was changed')
        text = base64.b32encode(secrets.token_bytes(20)).decode()
    enroll(text, project.env)
    if command == 'rotate' or not exists:
        publish(file, owner, text, replace=command == 'rotate')
    return finish(file, recreate)


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except Stop as e:
        sys.exit('STOPPED: ' + str(e) + '.')
    except (KeyboardInterrupt, EOFError):
        sys.exit('\nSTOPPED. If no code was accepted, nothing was changed; otherwise run status.')
    except (OSError, ValueError, KeyError, TypeError) as e:
        sys.exit('STOPPED: unexpected ' + type(e).__name__ + '. Run status.')  # no details: they could hold a setting
