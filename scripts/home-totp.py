#!/usr/bin/env python3
"""Two-factor sign-in of Patchplan Home, on the Docker host, in the directory of the Compose project:

  sudo python3 home-totp.py setup     make a key, show it as a QR code, save it when the phone has it
  sudo python3 home-totp.py rotate    a new key: lost phone, or the key may be known
  sudo python3 home-totp.py status    does the running server really use the key that is saved here?

The tool never starts, stops or recreates the server and never edits a Compose file, .env or another service.
After setup and rotate you recreate the workspace with your usual start procedure; status then tells whether the
key is ACTIVE. (--no-recreate is accepted and changes nothing: it has become the only way.)

The key is shown on this terminal only, never in an argument, a log or the output of status. Nothing is written
before the phone has shown a right code. Needs Docker Compose and Python 3; the QR code needs the optional
program qrencode. See docs/MAINTENANCE.md, "Two-factor sign-in".
"""
import base64
import calendar
import collections
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import posixpath
import re
import secrets
import signal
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
START = 'docker compose up -d --no-build --pull never --no-deps --force-recreate workspace'


class Stop(Exception):
    pass


def need(ok, message):
    if not ok:
        raise Stop(message)


# --- Docker. Only what is saved in the project counts: variables of this shell would be gone at the next start. ----
ENV = {**{k: v for k, v in os.environ.items() if not k.startswith(('COMPOSE_', 'PATCHPLAN_'))}, 'PWD': os.getcwd()}


def docker(*args, problem):
    try:
        done = subprocess.run(['docker', *args], env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError:
        raise Stop('docker cannot be started') from None
    need(done.returncode == 0, problem)  # the output may contain settings: it is not repeated
    return done.stdout


def inspect(kind, name):
    return json.loads(docker(kind, 'inspect', name, problem=f'docker cannot inspect the {kind}'))[0]


class Project:
    """The saved Compose configuration of this directory, and the workspace container that exists now."""

    def __init__(self):
        host = docker('context', 'inspect', '--format', '{{.Endpoints.docker.Host}}', problem='The Docker context cannot be read').decode().strip()
        need(host.startswith('unix://'), 'docker talks to another machine. Run this on the Docker host itself')
        raw = docker('compose', 'config', '--format', 'json', problem='The Compose configuration of this directory is not valid. Run this in the project directory; "docker compose config --quiet" shows the reason')
        self.config = json.loads(raw)
        self.service = (self.config.get('services') or {}).get('workspace')
        need(self.service, 'This Compose project has no service "workspace"')
        # Once more, with the services that are switched off and with the names of the env files instead of their content.
        old = 'This Docker Compose cannot tell which env files the project uses, so the place of the key cannot be checked. Update Docker Compose, or make the key by hand'
        self.whole = json.loads(docker('compose', '--profile', '*', 'config', '--no-env-resolution', '--format', 'json', problem=old))
        self.names = dict(x.split('=', 1) for x in docker('compose', 'config', '--environment', problem=old).decode().splitlines() if re.match('COMPOSE_[A-Z_]+=', x))
        self.env = {k: str(v).replace('$$', '$') for k, v in (self.service.get('environment') or {}).items() if v is not None}
        ids = docker('compose', 'ps', '--all', '--quiet', 'workspace', problem='The containers of the project cannot be listed').decode().split()
        need(len(ids) <= 1, 'There is more than one workspace container')
        self.container = inspect('container', ids[0]) if ids else None
        self.labels = (self.container or {'Config': {}})['Config'].get('Labels') or {}
        if ids:
            place = self.labels.get('com.docker.compose.project.working_dir') or 'an unknown directory'
            need(os.path.realpath(place) == os.getcwd(), f'The workspace of this project was started in {place}, not here. Run this there')
        else:
            other = docker('ps', '--all', '--filter', 'label=com.docker.compose.service=workspace', '--format', '{{.Label "com.docker.compose.project"}}', problem='docker ps failed').decode().split()
            need(not other, f'There is a workspace in another Compose project ({", ".join(other)}), not in {self.config.get("name")}. Save its name as COMPOSE_PROJECT_NAME in .env, or start this project first')
        info = docker('info', '--format', '{{json .SecurityOptions}}', problem='docker info failed').decode()
        need('userns' not in info and 'rootless' not in info, 'This Docker maps user IDs. Create the key file by hand, for the mapped user')

    def running_env(self):
        return dict(x.split('=', 1) for x in (self.container or {'Config': {}})['Config'].get('Env') or [])

    @staticmethod
    def target(kind, x):
        target = x.get('target') or x['source']
        return target if target.startswith('/') else ('/run/secrets/' if kind == 'secrets' else '/') + target

    def mounts(self, service):
        """[(path in the container, path on this host or None, read-only)]"""
        found = []
        for v in service.get('volumes') or []:
            source = v.get('source')
            if v.get('type') != 'bind':  # a volume may also be made of a directory of the host
                source = (((self.whole.get('volumes') or {}).get(source) or {}).get('driver_opts') or {}).get('device')
            found.append((v.get('target') or '', source, v.get('type') == 'bind' and v.get('read_only') is True))
        for kind in ('secrets', 'configs'):
            for x in service.get(kind) or []:
                file = ((self.whole.get(kind) or {}).get(x['source']) or {}).get('file')
                found.append((self.target(kind, x), file, bool(file)))
        return found

    def key_file(self):
        """The file on this host that is mounted for the key and for nothing else, or None: not configured."""
        path = self.env.get(SETTING)
        if path is None:
            return None
        plain = lambda p: re.sub('^/var/run/', '/run/', posixpath.normpath(p))
        need(path.startswith('/') and plain(path) == path, SETTING + ' must be a plain absolute path in the container')
        rows = [m for s in self.whole['services'].values() for m in self.mounts(s or {})]
        own = [m for m in self.mounts(self.service) if plain(m[0]) == path]
        need(len(own) == 1, f'{SETTING} is {path}: exactly one mount must have that target, the key file itself, not its directory' + OWN_FILE)
        need(own[0][1] and own[0][1].startswith('/'), f'{path} must be a file of this host, not a volume' + OWN_FILE)
        need(own[0][2], f'The mount of {path} must be read-only')
        also = [k for k, v in self.env.items() if k != SETTING and v.startswith('/') and plain(v) == path]
        need(not also, f'{", ".join(also)} uses the same file {path} in the container' + OWN_FILE)
        file = Path(own[0][1])
        # Everything else of this project that is on the host: rotate must never replace it, and the key must not show there.
        rows.remove(own[0])
        others = [m[1] for m in rows]
        used = {x['source'] for x in self.service.get('secrets') or [] if plain(self.target('secrets', x)) == path}
        others += [d.get('file') for kind in ('secrets', 'configs') for n, d in (self.whole.get(kind) or {}).items() if not (kind == 'secrets' and n in used)]
        # The running container may still use that same target, and so the file, for something else than the key.
        uses = {k for k, v in self.running_env().items() if v.startswith('/') and plain(v) == path}
        others += [m.get('Source') for m in (self.container or {}).get('Mounts') or [] if plain(m['Destination']) != path or uses != {SETTING}]
        others += self.configuration_files()
        for label in ('config_files', 'environment_file'):
            others += self.labels.get('com.docker.compose.project.' + label, '').split(',')
        others += [str(x) for x in Path.cwd().iterdir() if x.name.startswith('.env') or re.fullmatch(r'(docker-)?compose.*\.ya?ml', x.name)]
        for other in filter(None, others):
            need(not shared(file, other), f'{file} is not for the key alone: {other} is the same file or contains it, in the saved configuration or in the running container' + OWN_FILE)
        return file

    def configuration_files(self):
        """Env files and Compose files, as Compose itself names them, also of services that are switched off."""
        found = [f['path'] if isinstance(f, dict) else f for s in self.whole['services'].values() for f in (s or {}).get('env_file') or []]
        return found + self.names.get('COMPOSE_FILE', '').split(self.names.get('COMPOSE_PATH_SEPARATOR') or ':') + self.names.get('COMPOSE_ENV_FILES', '').split(',')

    def uid(self):
        user = self.service.get('user') or (inspect('image', self.service['image'])['Config'].get('User') or '')
        number = str(user).split(':')[0]
        need(number.isdigit() and int(number) > 0, 'The workspace must run as a numeric user that is not root')
        return int(number)

    def check_image(self):
        """The image of the next start is here, is the one that runs now, and has a second factor. Nothing is
        pulled, built or started; the version is read from the files of the image."""
        name = self.service.get('image')
        need(name, 'The service "workspace" names no image')
        image = docker('image', 'inspect', '--format', '{{.Id}}', name, problem=f'The image {name} is not on this host. Load it in your normal way first').decode().strip()
        need(not self.container or self.container['Image'] == image, 'The saved configuration names another image than the running container. Finish that change first, with your normal start')
        box = docker('create', '--pull', 'never', '--network', 'none', image, problem='The image cannot be read').decode().strip()
        try:
            raw = docker('cp', box + ':/app/package.json', '-', problem='The version of the server cannot be read')
        finally:
            docker('rm', '--volumes', box, problem='The temporary container cannot be removed')
        with tarfile.open(fileobj=io.BytesIO(raw)) as t:
            version = str(json.loads(t.extractfile('package.json').read())['version'])
        need(re.fullmatch(r'\d+\.\d+\.\d+', version) and tuple(map(int, version.split('.'))) >= (3, 4, 0), f'Server {version} has no second factor and would ignore the setting. Upgrade to 3.4.0 or later first')

    def activity(self, file):
        """(ACTIVE, PENDING or UNVERIFIED; why). ACTIVE needs every proof; the server reads the key only at its start."""
        c, path = self.container, self.env[SETTING]
        if not running(c):
            return PENDING, 'the workspace is not running'
        env = self.running_env()
        if SETTING not in env:
            return PENDING, 'the running container was started without the setting: PASSWORD ONLY'
        mount = [m for m in c['Mounts'] if m['Destination'] == path]
        if env[SETTING] != path or len(mount) != 1 or os.path.realpath(mount[0]['Source']) != str(file):
            return PENDING, 'the running container was started with another key file'
        if mount[0]['Type'] != 'bind' or mount[0]['RW']:
            return UNVERIFIED, 'the key file is writable for the running container'
        problem = file_problem(c, path, file)
        if problem:
            return problem
        try:
            done = subprocess.run(['docker', 'logs', '--since', c['State']['StartedAt'], c['Id']], env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        except OSError:
            return UNVERIFIED, 'the log of the container cannot be read'
        if b'PPH_TOTP: sign-in is closed' in done.stdout or b'PPH_TOTP: the clock is' in done.stdout:
            return UNVERIFIED, 'the server has closed the sign-in, see PPH_TOTP in its log'
        if done.returncode or b'Patchplan sign-in: password and authentication code (TOTP).' not in done.stdout or b'Patchplan sign-in: password only.' in done.stdout:
            return UNVERIFIED, 'the log since the start of the container does not say that the server asks for a code'
        # Docker took its time: the container once more, and then, last of all, the file once more.
        c = inspect('container', c['Id'])
        if not running(c) or any(c['State'].get(k) != self.container['State'].get(k) for k in ('StartedAt', 'Pid')):
            return UNVERIFIED, 'the container was stopped or started again meanwhile'
        health = (c['State'].get('Health') or {}).get('Status', 'unknown')
        if health != 'healthy':
            return UNVERIFIED, f'the health of the container is: {health}'
        return file_problem(c, path, file) or (ACTIVE, 'the running server was started with this key file and asks for password and code')


def running(c):
    return bool(c and c['State'].get('Running') and not c['State'].get('Restarting') and not c['State'].get('Paused'))


def file_problem(c, path, file):
    """None when the process has this very file mounted and it is older than the start; else (state, why)."""
    # What the process has mounted, not what the path would mean now: a replaced file keeps the old one mounted.
    try:
        fd = walk(f'/proc/{int(c["State"]["Pid"])}/root', path)
        try:
            seen = os.fstat(fd)
        finally:
            os.close(fd)
        now = os.lstat(file)
    except (OSError, ValueError, KeyError):
        return UNVERIFIED, 'the file that the running container has mounted cannot be examined from here'
    if (seen.st_dev, seen.st_ino) != (now.st_dev, now.st_ino):
        return PENDING, 'the running container still has the key file of before'
    started = nanoseconds(c['State'].get('StartedAt'))
    if not started or max(started, now.st_mtime_ns, now.st_ctime_ns) > time.time_ns():
        return UNVERIFIED, 'the times of the container and the key file are not clear. Check the clock of the host (timedatectl)'
    # Docker notes the start a little after the process began, and file times are a little coarse: no close calls.
    if max(now.st_mtime_ns, now.st_ctime_ns) > started - 2 * 10**9:
        return UNVERIFIED, 'the key file was changed after the start of the container or just before it'
    return None


ACTIVE, PENDING, UNVERIFIED = 'ACTIVE', 'CONFIGURED, NOT ACTIVE YET', 'NOT VERIFIED'
OWN_FILE = '. Give the key a file of its own, mounted alone and read-only, for example ./secrets/home-totp (docs/MAINTENANCE.md)'


def nanoseconds(stamp):
    m = re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z', str(stamp))
    return m and calendar.timegm(time.strptime(m[1], '%Y-%m-%dT%H:%M:%S')) * 10**9 + int((m[2] or '0').ljust(9, '0'))


def shared(file, other):
    """The key file is the other file, under any name, or lies in the other directory."""
    real, there = Path(os.path.realpath(file)), Path(os.path.realpath(other))
    if real == there or there in real.parents:
        return True
    try:
        st = there.stat()
    except OSError:
        return False
    for p in (real, *real.parents):
        try:
            if os.path.samestat(p.stat(), st):
                return True
        except OSError:
            pass
    return False


def walk(root, path):
    """An open descriptor of root + path, without following a link below root."""
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        parts = Path(path).parts[1:]
        for i, name in enumerate(parts):
            last = i == len(parts) - 1
            new = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | (os.O_NONBLOCK if last else os.O_DIRECTORY), dir_fd=fd)
            os.close(fd)
            fd = new
        return fd
    except BaseException:
        os.close(fd)
        raise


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
    """An open descriptor of the directory of the key, or None when only that directory is missing. Every directory
    from / on is a real one, and nobody but root, the server's user and the owner of the project can change it."""
    trusted = (0, owner, os.stat('.').st_uid)
    fd, done = os.open('/', os.O_RDONLY | os.O_DIRECTORY), Path('/')
    try:
        for name in path.parent.parts[1:]:
            if create and done / name == path.parent:
                try:
                    os.mkdir(name, 0o700, dir_fd=fd)
                    os.chown(name, os.fstat(fd).st_uid, os.fstat(fd).st_gid, dir_fd=fd, follow_symlinks=False)
                except FileExistsError:
                    pass
            done /= name
            try:
                new = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                need(done == path.parent, f'{done} is missing')
                os.close(fd)
                return None
            except OSError:
                raise Stop(f'{done} is a link or not a directory. Use a real path') from None
            os.close(fd)
            fd = new
            st = os.fstat(fd)
            need(st.st_uid in trusted, f'{done} belongs to somebody else')
            need(not st.st_mode & 0o022 or st.st_mode & stat.S_ISVTX and done != path.parent, f'Others can change {done}. Correct that first: sudo chmod go-w {done}')
        return fd
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


# state: missing, valid, invalid (an ordinary private file without a valid key: rotate may replace it), unsafe
Found = collections.namedtuple('Found', 'state problem text identity', defaults=(None, None, None))


def examine(path, owner):
    """Reads the key only to judge it, and to show it again in an unfinished setup."""
    try:
        d = folder(path, owner)
    except Stop as e:
        return Found('unsafe', str(e))
    if d is None:
        return Found('missing', 'missing')
    try:
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=d)
        except FileNotFoundError:
            return Found('missing', 'missing')
        except OSError:
            return Found('unsafe', 'not an ordinary readable file')
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > 4096:
                return Found('unsafe', 'not an ordinary file of its own')
            if st.st_uid != owner or st.st_mode & 0o7777 not in (0o400, 0o600):
                return Found('unsafe', f'it must belong to user {owner} with mode 400, as the server needs it: sudo chown {owner}:{owner} and sudo chmod 400')
            text = os.read(fd, 4097).decode('ascii', 'replace')
            identity = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
            if parse(text):
                return Found('valid', None, text, identity)
            # A damaged or empty key may be replaced. A setting, a certificate or a Compose file is no damaged key.
            if not re.fullmatch(r'[A-Za-z0-9\s]*=*\s*', text):
                return Found('unsafe', 'it holds something else than a key. If it really is a damaged key, move it away yourself and use setup')
            return Found('invalid', 'no valid key', None, identity)
        finally:
            os.close(fd)
    finally:
        os.close(d)


SAVED = []  # what has really been written, for every message after that
SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


def publish(path, owner, text, replace):
    """Complete and durable, or not at all. A new key never overwrites a file; a rotation replaces at once exactly
    the file that was examined ("replace" is its identity)."""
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
            need(not replace or examine(path, owner).identity == replace, f'{path} was changed meanwhile and is not replaced')
            signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)  # an interruption never leaves the last message wrong
            try:
                (os.rename if replace else os.link)(name, path.name, src_dir_fd=d, dst_dir_fd=d)
                SAVED.append(path)
            finally:
                signal.pthread_sigmask(signal.SIG_UNBLOCK, SIGNALS)
        except FileExistsError:
            raise Stop(f'{path} already exists and is not overwritten') from None
        finally:
            try:
                os.unlink(name, dir_fd=d)
            except FileNotFoundError:
                pass
        os.fsync(d)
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
                need(ask('The program qrencode is not installed (sudo apt install qrencode). Type "show" to see the key as text instead: ') == 'show', 'The key was not shown')
                print('\nKey: ' + ' '.join(text[i:i + 4] for i in range(0, len(text), 4)) + '\nTime based, SHA-1, 6 digits, 30 seconds.', file=out)
            for _ in range(5):
                given = re.sub(r'\s+', '', ask('Type the code that the phone shows now: '))
                step = int(time.time()) // 30
                if any(hmac.compare_digest(code(key, step + n), given) for n in (-1, 0, 1) if given.isascii()):
                    return
                print('That is not right. Compare the clocks of phone and host (timedatectl), then type the next code.', file=out)
            raise Stop('No right code')
        finally:
            print('\033[2J\033[3J\033[H', end='', flush=True, file=out)  # screen and scrollback


# --- The three commands -------------------------------------------------------------------------------------------
def not_configured(project):
    here = Path.cwd()
    files = [os.path.relpath(f, here) for f in project.labels.get('com.docker.compose.project.config_files', '').split(',') if f]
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


def prepare():
    """Everything that must be right before a key is shown, and again before it is written."""
    project = Project()
    file = project.key_file()
    if not file:
        return project, None, None, None
    owner = project.uid()
    found = examine(file, owner)
    need(found.state != 'unsafe', f'{file}: {found.problem}')
    project.check_image()
    return project, file, owner, found


def next_steps(file, old=False):
    return f'''The key is saved in {file}. It is NOT ACTIVE YET: the server reads it only when it starts.{"""
The running server may still accept the key of before. If that one may be known, go on at once.""" if old else ""}

1. Recreate the workspace with your usual start procedure (systemd unit, Dockhand or other UI), with the same
   files and project. Only if you normally start it with Compose in this directory:
   {START}
2. sudo python3 home-totp.py status      must say ACTIVE
3. Wait one minute after the start, then sign in with password and code.'''


def status():
    project = Project()
    file = project.key_file()
    if not file:
        print('NOT CONFIGURED: the saved Compose configuration has password only')
        if SETTING in project.running_env():
            print('WARNING: the running container has the setting. The next recreate would remove the second factor.')
        return 1
    found = examine(file, project.uid())
    state, text = project.activity(file) if found.state == 'valid' else (UNVERIFIED, 'not examined')
    print(f'Key file: {file}: {found.problem or "valid, private, used for nothing else"}\nServer:   {text}\n{state}')
    if state != ACTIVE:
        print('No key file: run setup.' if found.state == 'missing' else 'Once the key file is right, recreate the workspace with your usual start procedure, then ask again.')
    return 0 if state == ACTIVE else 1


def main(argv):
    argv = [a for a in argv if a != '--no-recreate']
    if len(argv) != 1 or argv[0] not in ('setup', 'status', 'rotate'):
        print(__doc__)
        return 2
    command = argv[0]
    need(os.geteuid() == 0, 'Run this with sudo: the key belongs to the user of the container')
    need(command == 'status' or sys.stdin.isatty() and sys.stdout.isatty(), 'This needs an interactive terminal: the key is shown only there')
    os.umask(0o077)
    if command == 'status':
        return status()
    project, file, owner, found = prepare()
    if not file:
        return not_configured(project)
    text = base64.b32encode(secrets.token_bytes(20)).decode()
    if command == 'setup':
        need(found.state != 'invalid', f'{file}: {found.problem}. Setup does not overwrite it; make a new key with rotate')
        if found.state == 'valid':
            if project.activity(file)[0] == ACTIVE:
                print('Already ACTIVE; nothing to do. For a new key or a new phone use rotate.')
                return 0
            print('There is a key already, not active or not verified. It stays; scan it now if the phone does not have it.')
            text = re.sub(r'\s+', '', found.text).rstrip('=').upper()
    else:
        need(found.state != 'missing', f'{file} is missing. Use setup')
        print(f'This replaces the key in {file}. From the next start only the new one counts, and everybody is signed out.')
        need(input('Type "rotate" to go on: ').strip() == 'rotate', 'Not confirmed')
    enroll(text, project.env)
    # Time has passed: everything again, and the same file as before.
    _, now, uid, present = prepare()
    need((now, uid, present and present.state, present and present.identity) == (file, owner, found.state, found.identity), 'The configuration or the key file changed meanwhile')
    if command == 'rotate' or found.state == 'missing':
        publish(file, owner, text, replace=found.identity)
    print(next_steps(file, old=command == 'rotate'))
    return 0


def interrupted(*_):
    raise KeyboardInterrupt


if __name__ == '__main__':
    for number in SIGNALS:
        signal.signal(number, interrupted)
    try:
        sys.exit(main(sys.argv[1:]))
    except Stop as e:
        problem = str(e) + '.'
    except (KeyboardInterrupt, EOFError):
        problem = 'interrupted.'
    except (OSError, ValueError, KeyError, TypeError) as e:
        problem = 'unexpected ' + type(e).__name__ + '.'  # no details: they could hold a setting
    sys.exit('\nSTOPPED: ' + problem + ('\n' + next_steps(SAVED[0], old=True) if SAVED else '' if 'status' in sys.argv else ' No key was written.'))
