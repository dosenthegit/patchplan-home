#!/usr/bin/python3 -I
"""Patchplan Home local maintenance (Linux), installed as /usr/local/sbin/patchplan-home-maint.

Runs only as root on the host. Repair, uninstall, hold handling and status work offline: they
need no server and no valid agent token, and they never download code. Upgrade downloads data
only (the signed release index and the package ZIP), verifies the index with the locally
trusted keys and the package with the installed Guard against the local trust store, and only
then runs the verified package's own upgrade step. The server can distribute releases but can
never establish trust, raise local permissions or change trusted keys.

  patchplan-home-maint [--confirm WORD] COMMAND ...
  patchplan-home-maint status
  patchplan-home-maint repair                 (also rolls back an interrupted upgrade)
  patchplan-home-maint rollback               (to the locally verified previous release)
  patchplan-home-maint uninstall [--full]
  patchplan-home-maint upgrade (--zip FILE | --download)
  patchplan-home-maint verify --zip FILE
  patchplan-home-maint hold-status
  patchplan-home-maint release-hold CODE [--package-state-repaired]
  patchplan-home-maint trust show|rotate STATEMENT SIG|add-local --key KEY
"""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import platform
import re
import runpy
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib import error, parse, request

HERE = Path(__file__).resolve().parent
MAINT = Path('/usr/local/lib/patchplan-home-maint')
CONFIG = Path('/etc/patchplan-home-agent')
STATE = Path('/var/lib/patchplan-home-agent')
WORK = Path('/var/lib/patchplan-home-maint')
GUARD = Path('/usr/local/libexec/patchplan-home-guard')
SETUP_LOCK = Path('/run/patchplan-home-setup.lock')
RUNTIME = Path('/usr/local/lib/patchplan-home-agent-go/patchplan-agent')
BUNDLE = ('maint-linux.py', 'release_verify.py', 'trust-linux.py', 'configure-guard-linux.py',
          'uninstall-linux.py', 'recover-linux.py', 'upgrade-linux.py')
WRAPPER = ('patchplan-home-maint', Path('/usr/local/sbin/patchplan-home-maint'))
LIMIT = 256 << 20
ENV = {'LC_ALL': 'C', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/root'}


class MaintError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise MaintError(message)


def protected(path, directory=False, private=False):
    path = Path(path)
    for i, item in enumerate((path, *path.parents)):
        st = item.lstat()
        require(st.st_uid == 0 and not st.st_mode & 0o022 and
                (stat.S_ISDIR(st.st_mode) if i or directory else stat.S_ISREG(st.st_mode)),
                'Unsafe ownership, permissions or file type: ' + str(item))
        if i == 0 and private:
            require(not st.st_mode & 0o077, 'Private permissions required: ' + str(item))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path, limit=1 << 20, private=False):
    protected(path, private=private)
    with open(path, 'rb') as f:
        data = f.read(limit + 1)
    require(0 < len(data) <= limit, 'Invalid file size: ' + str(path))
    return data


def target():
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    require(arch, 'Unsupported architecture')
    return 'linux-' + arch


def installed_manifest():
    """Return the locally approved manifest and its exact original bytes."""
    protected(CONFIG, directory=True, private=True)
    raw = read(CONFIG / 'manifest.json', 65536, private=True)
    approval = json.loads(read(CONFIG / 'approval.json', 8192, private=True))
    manifest = json.loads(raw)
    require(sha(raw) == approval.get('ManifestSHA256') and manifest.get('schema') == 'patchplan-release-v1' and
            manifest.get('profile') == 'home' and manifest.get('target') == target() and
            manifest.get('version') == approval.get('Version'), 'Installed manifest approval mismatch; local review required')
    return manifest, raw


def installed():
    return installed_manifest()[0]


@contextlib.contextmanager
def deployment_lock():
    """Share the setup.sh lock for the entire local deployment transaction."""
    protected(SETUP_LOCK.parent, directory=True)
    fd = os.open(SETUP_LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, 'r+b') as handle:
        info = os.fstat(handle.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                'Unsafe Home setup lock')
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise MaintError('Another Home setup is running.') from None
        yield handle.fileno()


def verify_bundle(manifest):
    """The maintenance tool checks its own installed files before it acts."""
    for name in BUNDLE:
        path = MAINT / name
        require(sha(read(path)) == manifest['files'].get(name), 'Installed maintenance file differs from the approved release: ' + name)
    name, path = WRAPPER
    require(sha(read(path)) == manifest['files'].get(name), 'Installed maintenance command differs from the approved release')


def private_copy(manifest, stack):
    """Copy the verified bundle into a private directory, so removal can delete the original."""
    WORK.mkdir(mode=0o700, exist_ok=True)
    protected(WORK, directory=True, private=True)
    tmp = Path(tempfile.mkdtemp(prefix='bundle-', dir=WORK))
    stack.callback(shutil.rmtree, tmp, True)
    # recover-linux.py requires the original manifest bytes, not reconstructed JSON.
    # Re-check the installed approval before copying any file. The staging directory
    # contains neither the agent credential nor any private signing material.
    current, raw = installed_manifest()
    require(current == manifest, 'Installed manifest changed; local review required')
    def copy_bytes(name, data):
        fd = os.open(tmp / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
    copy_bytes('manifest.json', raw)
    for name in BUNDLE:
        data = read(MAINT / name)
        require(sha(data) == manifest['files'].get(name), 'Maintenance file changed: ' + name)
        copy_bytes(name, data)
    return tmp


def py(script, *args, stdin=None, lock_fd=None):
    return subprocess.run([sys.executable, '-I', str(script), *args], env=ENV, cwd='/', input=stdin, text=True,
                          pass_fds=() if lock_fd is None else (lock_fd,)).returncode


CONFIRMATION = None  # --confirm WORD: the same explicit local consent, for non-interactive root use


def confirm(prompt, expected):
    if CONFIRMATION is not None:
        require(CONFIRMATION == expected, 'Confirmation does not match "%s"; no changes made' % expected)
        return
    require(os.isatty(0), 'Run interactively at a local terminal, or pass --confirm "%s"' % expected)
    require(input(prompt).strip() == expected, 'Not confirmed; no changes made')


def init_system():
    cfg = json.loads(read(CONFIG / 'runner.json', 65536, private=True))
    require(cfg.get('init') in ('systemd', 'openrc'), 'Unsupported installed service manager')
    return cfg


def activate(cfg):
    if cfg['init'] == 'systemd':
        for args in (('daemon-reload',), ('enable', '--now', 'patchplan-home-agent-go.timer'),
                     ('is-active', '--quiet', 'patchplan-home-agent-go.timer')):
            require(subprocess.run(['systemctl', *args], env=ENV, cwd='/', timeout=60).returncode == 0,
                    'Service activation could not be verified: systemctl ' + ' '.join(args))
    else:
        subprocess.run(['rc-update', 'add', 'patchplan-home-agent-go', 'default'], env=ENV, cwd='/', timeout=60, check=True)
        if subprocess.run(['rc-service', 'patchplan-home-agent-go', 'status'], env=ENV, cwd='/', timeout=60,
                          capture_output=True).returncode != 0:
            subprocess.run(['rc-service', 'patchplan-home-agent-go', 'start'], env=ENV, cwd='/', timeout=60, check=True)


@contextlib.contextmanager
def paused_scheduler(cfg):
    """No new agent cycle starts during a repair; a running one finishes first (state lock).

    OpenRC runs one process, which is never stopped while it may hold a package operation. The
    schedule is restored if the repair stops; activate() starts it after a completed repair."""
    timer = 'patchplan-home-agent-go.timer'
    systemctl = lambda *args: subprocess.run(['systemctl', *args], env=ENV, cwd='/', timeout=60, capture_output=True).returncode == 0
    paused = cfg['init'] == 'systemd' and systemctl('is-active', '--quiet', timer) and systemctl('stop', timer)
    try:
        yield
    except BaseException:
        if paused:
            systemctl('start', timer)
        raise


# --- commands --------------------------------------------------------------------------------
def cmd_status(_):
    if os.path.lexists(STATE / 'upgrade.json'):
        print('INTERRUPTED UPGRADE: the agent claims no jobs. Run: patchplan-home-maint repair')
    manifest = installed()
    print('Installed Home package release', manifest['version'], 'for', manifest['target'])
    try:
        verify_bundle(manifest)
        print('Maintenance tool: verified against the installed manifest')
    except (MaintError, OSError, KeyError) as exc:
        print('Maintenance tool: NOT VERIFIED -', exc)
    cfg = init_system()
    print('Local profile:', cfg.get('profile'), '| service manager:', cfg['init'])
    if os.path.lexists(GUARD):
        protected(GUARD)
        out = subprocess.run([str(GUARD), 'version'], capture_output=True, text=True, timeout=10, env=ENV, cwd='/')
        print('Guard:', out.stdout.strip() or 'version unknown (exit %d)' % out.returncode)
    py(MAINT / 'trust-linux.py', 'show')
    py(MAINT / 'upgrade-linux.py', '--rollback-state')
    if os.path.lexists(RUNTIME):
        protected(RUNTIME)
        subprocess.run([str(RUNTIME), '--hold-status'], env=ENV, cwd='/', timeout=30)
        subprocess.run([str(RUNTIME), '--maintenance-check'], env=ENV, cwd='/', timeout=60)


def cmd_repair(_):
    """Offline: re-verify installed files and policy, then reactivate. Never downloads."""
    with deployment_lock() as lock_fd:
        cfg = init_system()
        with paused_scheduler(cfg):
            if os.path.lexists(STATE / 'upgrade.json'):
                # H-11: an upgrade was interrupted. Restore its flushed backup before anything else.
                with contextlib.ExitStack() as stack:
                    copy = private_copy_unverified(stack)
                    require(py(copy / 'upgrade-linux.py', '--recover', lock_fd=lock_fd) == 0, 'The interrupted upgrade could not be rolled back; see the message above.')
            manifest = installed()
            verify_bundle(manifest)
            # Finish an interrupted archive of the previous release, if there is one.
            require(py(MAINT / 'upgrade-linux.py', '--recover', lock_fd=lock_fd) == 0, 'Repair stopped; see the message above.')
            require(py(MAINT / 'configure-guard-linux.py', '--resume', lock_fd=lock_fd) == 0,
                    'Repair stopped at local verification. Credentials, policy, journal and hold were left unchanged.')
            activate(cfg)
        print('Home repair completed offline. Verify the next contact in Patchplan.')


def private_copy_unverified(stack):
    """During an interrupted upgrade the installed files may belong to either release; the
    recovery code itself only restores files whose SHA-256 the backup recorded."""
    WORK.mkdir(mode=0o700, exist_ok=True)
    protected(WORK, directory=True, private=True)
    tmp = Path(tempfile.mkdtemp(prefix='bundle-', dir=WORK))
    stack.callback(shutil.rmtree, tmp, True)
    for name in ('upgrade-linux.py', 'configure-guard-linux.py'):
        source = MAINT / name if os.path.lexists(MAINT / name) else HERE / name
        data = read(source)
        fd = os.open(tmp / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
    return tmp


def cmd_rollback(_):
    """Offline: restore the previous release that the last upgrade kept, after verifying it."""
    with deployment_lock() as lock_fd:
        no_interrupted_upgrade()
        manifest = installed()
        verify_bundle(manifest)
        confirm('Type ROLLBACK to restore the previous locally verified release: ', 'ROLLBACK')
        with contextlib.ExitStack() as stack:
            copy = private_copy(manifest, stack)
            require(py(copy / 'upgrade-linux.py', '--rollback', lock_fd=lock_fd) == 0, 'Rollback stopped; see the message above.')
        activate(init_system())
        print('Rollback completed. Verify the next contact in Patchplan.')


def cmd_uninstall(args):
    """Offline removal from a verified private copy of the installed tools."""
    with deployment_lock() as lock_fd:
        no_interrupted_upgrade()
        manifest = installed()
        verify_bundle(manifest)
        if args.full:
            confirm('Type FULL to remove the agent and retire its release pins: ', 'FULL')
        else:
            confirm('Type REMOVE to remove the agent runtime and its credentials: ', 'REMOVE')
        with contextlib.ExitStack() as stack:
            copy = private_copy(manifest, stack)
            removal_args = ('--confirm', '--full') if args.full else ('--confirm',)
            require(py(copy / 'uninstall-linux.py', *removal_args, lock_fd=lock_fd) == 0, 'Removal stopped; see the message above.')
            if args.full:
                require(py(copy / 'recover-linux.py', '--retire', lock_fd=lock_fd) == 0,
                        'Runtime removed but pins were not retired; use Full removal from a matching verified package after local review.')
    print('Home agent removed locally. In Patchplan confirm the removal or retire the host.')


def guard_verify(stage, mode, current):
    protected(GUARD)
    r = subprocess.run([str(GUARD), 'release-verify', str(stage), mode, current], capture_output=True, text=True,
                       timeout=120, env=ENV, cwd='/')
    meanings = {31: 'no valid local release trust store', 32: 'invalid release manifest', 33: 'signature not from a locally trusted key',
                34: 'release is for another platform', 35: 'files differ from the signed release', 36: 'not newer than the installed release',
                37: 'unsafe staging directory', 30: 'usage'}
    require(r.returncode == 0, 'Release rejected by the installed Guard: ' + meanings.get(r.returncode, 'exit %d' % r.returncode) +
            '. Nothing was executed.')
    return json.loads(r.stdout.strip())


def stage_zip(data, stack):
    WORK.mkdir(mode=0o700, exist_ok=True)
    protected(WORK, directory=True, private=True)
    holder = Path(tempfile.mkdtemp(prefix='stage-', dir=WORK))
    stack.callback(shutil.rmtree, holder, True)
    archive = holder / 'package.zip'
    fd = os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    V = runpy.run_path(str(MAINT / 'release_verify.py'))
    return Path(V['extract_zip'](str(archive), str(holder / 'release')))


def local_zip(path):
    st = os.stat(path)
    require(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= LIMIT, 'Package must be a regular file up to 256 MiB')
    with open(path, 'rb') as f:
        return f.read(LIMIT + 1)


def opener():
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    class NoRedirect(request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    return request.build_opener(NoRedirect, request.ProxyHandler({}), request.HTTPSHandler(context=context))


def fetch(url, token=None, limit=LIMIT):
    headers = {'Authorization': 'Bearer ' + token} if token else {}
    try:
        with opener().open(request.Request(url, headers=headers), timeout=60) as response:
            require(response.status == 200, 'Unexpected download response')
            data = response.read(limit + 1)
    except error.HTTPError as e:
        raise MaintError('Download refused (HTTP %d)' % e.code) from None
    require(0 < len(data) <= limit, 'Download size out of range')
    return data


def download():
    """Fetch the signed index and package as data. Trust comes from the local store only."""
    cfg = init_system()
    u = parse.urlsplit(cfg.get('url', ''))
    require(u.scheme == 'https' and u.hostname and not u.username and not u.password and u.path in ('', '/') and
            not u.query and not u.fragment and re.fullmatch(r'[a-f0-9]{64}', cfg.get('token', '')), 'Invalid installed server origin')
    origin = cfg['url'].rstrip('/')
    index_raw = fetch(origin + '/install/release-index.json', limit=262144)
    index_sig = fetch(origin + '/install/release-index.sig', limit=256)
    V = runpy.run_path(str(MAINT / 'release_verify.py'))
    keys = json.loads(read(Path('/etc/patchplan-home-release-trust/release-keys.json'), 16384, private=True))['keys']
    claimed = json.loads(index_raw).get('keyId')
    match = [k for k in keys if k['id'] == claimed]
    require(match, 'The server offers a release signed by a key this host does not trust. Nothing was downloaded.')
    index, entries = V['verify_index'](index_raw, index_sig, V['parse_public_key'](match[0]['publicKey']))
    name = 'patchplan-home-%s-%s.zip' % (index['version'], target())
    require(name in entries, 'The signed index has no package for this host')
    data = fetch(origin + '/install/package/linux/' + name, token=cfg['token'])
    require(len(data) == entries[name]['size'] and sha(data) == entries[name]['sha256'], 'Downloaded package differs from the signed index')
    return data


def cmd_verify(args):
    manifest = installed()
    verify_bundle(manifest)
    with contextlib.ExitStack() as stack:
        stage = stage_zip(local_zip(args.zip), stack)
        current = manifest['version']
        for mode in ('upgrade', 'repair'):
            r = subprocess.run([str(GUARD), 'release-verify', str(stage), mode, current], capture_output=True, text=True, timeout=120, env=ENV, cwd='/')
            if r.returncode == 0:
                print('Verified for', mode + ':', r.stdout.strip())
                return
        guard_verify(stage, 'upgrade', current)


def no_interrupted_upgrade():
    require(not os.path.lexists(STATE / 'upgrade.json'), 'An interrupted upgrade needs local recovery first: patchplan-home-maint repair')


def cmd_upgrade(args):
    no_interrupted_upgrade()
    manifest = installed()
    verify_bundle(manifest)
    data = local_zip(args.zip) if args.zip else download()
    with contextlib.ExitStack() as stack:
        stage = stage_zip(data, stack)
        info = guard_verify(stage, 'upgrade', manifest['version'])
        print('Verified release %s for %s, signed by trusted key %s.' % (info['version'], info['target'], info['keyId']))
        confirm('Type UPGRADE to install release %s: ' % info['version'], 'UPGRADE')
        # Verified package code only; the staged setup re-checks every file against its manifest.
        code = subprocess.run(['/bin/bash', str(stage / 'setup.sh'), '--upgrade'], env=ENV, cwd='/', timeout=3600).returncode
        require(code == 0, 'Upgrade stopped; the previous release was restored or the message above names the local step.')


def cmd_hold(args):
    protected(RUNTIME)
    argv = [str(RUNTIME), '--hold-status'] if args.command == 'hold-status' else \
        [str(RUNTIME), '--release-hold', args.code] + (['--package-state-repaired'] if args.package_state_repaired else [])
    if args.command == 'release-hold':
        confirm('Type RELEASE %s to lift the local mutation hold: ' % args.code, 'RELEASE ' + args.code)
    raise SystemExit(subprocess.run(argv, env=ENV, cwd='/', timeout=120).returncode)


def cmd_trust(args):
    manifest = installed()
    verify_bundle(manifest)
    extra = {'show': [], 'rotate': [str(args.statement or ''), str(args.signature or '')], 'add-local': ['--key', args.key or '']}[args.action]
    raise SystemExit(py(MAINT / 'trust-linux.py', args.action, *extra))


# Local interactive adapter: only fixed existing commands, never shell interpretation,
# never a supplied confirmation word, never an enrollment credential.
MENU_COMMANDS = {
    '1': ('status',), '2': ('repair',), '3': ('upgrade', '--download'),
    '4': ('verify', '--zip'), '5': ('upgrade', '--zip'), '6': ('rollback',),
    '7': ('hold-status',), '8': ('uninstall',), '9': ('uninstall', '--full'),
}
MENU_MUTATIONS = {'repair', 'upgrade', 'rollback', 'uninstall'}


def menu_arguments(choice, ask=input):
    command = MENU_COMMANDS.get(choice)
    if command and command[-1] == '--zip':
        path = ask('Absolute path to signed ZIP (Enter to cancel): ').strip()
        if not path or not Path(path).is_absolute():
            return None
        return (*command, path)
    return command


def cmd_menu(args):
    require(args.confirm is None and sys.stdin.isatty() and sys.stdout.isatty(),
            'Menu requires an interactive local terminal and does not accept --confirm')
    no_interrupted_upgrade()
    while True:
        manifest = installed()
        verify_bundle(manifest)
        cfg = init_system()
        print('\nPatchplan Home | Linux | installed package ' + manifest['version'])
        print('Local profile:', cfg.get('profile') if cfg.get('profile') in ('inventory', 'managed', 'restricted') else 'unknown')
        for flag, label in (('allowPatch', 'Selected patches'), ('allowPatchAll', 'All patches'), ('allowReboot', 'Restart')):
            value = cfg.get(flag)
            print(label + ':', 'Allowed' if value is True else 'Blocked' if value is False else 'Unknown')
        print('1  Status and diagnostics    2  Repair (offline)')
        print('3  Upgrade from server       4  Verify local ZIP')
        print('5  Upgrade from local ZIP    6  Rollback (offline)')
        print('7  Local hold status         8  Uninstall (retain Guard history)')
        print('9  Full removal              H  Enrollment, permissions and logs')
        print('0  Exit')
        try:
            choice = input('Select: ').strip().lower()
            if choice in ('0', ''):
                return
            if choice == 'h':
                print('Remove locally first, then obtain a fresh enrollment code and use the independently verified installer.')
                print('Choose permissions on this host. CLEAN/RECOVER remain in the signed installer.')
                print('Logs: journalctl -u patchplan-home-agent-go.service (systemd); rc-service patchplan-home-agent-go status (OpenRC).')
                print('For hold release or trust rotation use the existing explicit CLI commands: patchplan-home-maint --help.')
                continue
            command = menu_arguments(choice)
        except (EOFError, KeyboardInterrupt):
            print('\nCancelled.')
            return
        if not command:
            print('Unknown choice or cancelled path.')
            continue
        # The installed wrapper starts a fresh verified tool for each operation.
        result = subprocess.run([str(WRAPPER[1]), *command], env=ENV, cwd='/', check=False)
        if result.returncode:
            print('Operation did not complete (exit %d). See local output above.' % result.returncode)
        if command[0] in MENU_MUTATIONS:
            print('Open the menu again if the agent remains installed.')
            if result.returncode:
                raise SystemExit(result.returncode)
            return


def main(argv):
    require(os.geteuid() == 0, 'Run as root on the host')
    os.umask(0o077)
    ap = argparse.ArgumentParser(prog='patchplan-home-maint', description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    ap.add_argument('--confirm', metavar='WORD', help='non-interactive confirmation, e.g. REMOVE, FULL, UPGRADE or "RELEASE CODE"')
    sub = ap.add_subparsers(dest='command', required=True)
    sub.add_parser('status')
    sub.add_parser('menu', help='interactive local maintenance menu')
    sub.add_parser('repair')
    sub.add_parser('rollback')
    u = sub.add_parser('uninstall')
    u.add_argument('--full', action='store_true')
    g = sub.add_parser('upgrade')
    src = g.add_mutually_exclusive_group(required=True)
    src.add_argument('--zip', type=Path)
    src.add_argument('--download', action='store_true')
    v = sub.add_parser('verify')
    v.add_argument('--zip', type=Path, required=True)
    sub.add_parser('hold-status')
    h = sub.add_parser('release-hold')
    h.add_argument('code')
    h.add_argument('--package-state-repaired', action='store_true')
    t = sub.add_parser('trust')
    t.add_argument('action', choices=('show', 'rotate', 'add-local'))
    t.add_argument('statement', nargs='?', type=Path)
    t.add_argument('signature', nargs='?', type=Path)
    t.add_argument('--key')
    args = ap.parse_args(argv)
    global CONFIRMATION
    CONFIRMATION = args.confirm
    if args.command == 'release-hold':
        require(re.fullmatch(r'[A-Z_]{1,60}', args.code), 'Invalid hold code')
    if args.command == 'trust':
        require((args.action == 'rotate') == bool(args.statement and args.signature) and (args.action == 'add-local') == bool(args.key),
                'trust rotate needs STATEMENT SIG; trust add-local needs --key')
    {'menu': cmd_menu, 'status': cmd_status, 'repair': cmd_repair, 'rollback': cmd_rollback, 'uninstall': cmd_uninstall, 'upgrade': cmd_upgrade, 'verify': cmd_verify,
     'hold-status': cmd_hold, 'release-hold': cmd_hold, 'trust': cmd_trust}[args.command](args)


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        raise SystemExit('patchplan-home-maint: ' + str(exc))
