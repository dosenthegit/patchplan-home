"""Patchplan Home build-specific Linux launcher (3.3.0).

Before running this file, compare its SHA-256 with the release trust sheet that the release
owner publishes outside the Home server. The launcher embeds the release public key and an
Ed25519 verifier, so the SHA-256 comparison is the only trust decision: the Home server can
distribute packages but cannot make this launcher accept them. Every package is verified
(signature, edition, platform, architecture, version and every file) before any of its code
runs. Unsigned development builds cannot be installed.

  python3 -I launcher.py https://server          interactive install, migration or maintenance
  python3 -I launcher.py --verify-zip FILE       offline: verify and extract a package, run nothing
"""
import argparse
import base64
import getpass
import hashlib
import json
import os
import platform
import re
import shutil
import ssl
import stat
import subprocess
import tempfile
import zipfile
from pathlib import Path
from urllib import error, parse, request

VERSION = '@@VERSION@@'
PINS = json.loads('@@LINUX_PINS@@')
RELEASE_PUBLIC_KEY = '@@RELEASE_PUBLIC_KEY@@'
VERIFIER = {'__name__': 'patchplan_release_verify'}
exec(compile(base64.b64decode('@@RELEASE_VERIFY_B64@@'), 'release_verify.py', 'exec'), VERIFIER)
CONFIG = Path('/etc/patchplan-home-agent/runner.json')
APPROVAL = Path('/etc/patchplan-home-agent/approval.json')
MAINT = Path('/usr/local/sbin/patchplan-home-maint')
UPGRADE_MARKER = Path('/var/lib/patchplan-home-agent/upgrade.json')
LIMIT = 64 * 1024 * 1024


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def secure_path(path, directory=False):
    for i, item in enumerate((path, *path.parents)):
        st = item.lstat()
        if st.st_uid or st.st_mode & 0o022 or not (stat.S_ISDIR(st.st_mode) if i or directory else stat.S_ISREG(st.st_mode)):
            raise ValueError('Unsafe local path: ' + str(item))


def origin(value):
    u = parse.urlsplit(value)
    if u.scheme != 'https' or not u.hostname or u.username is not None or u.password is not None or u.path not in ('', '/') or u.query or u.fragment:
        raise ValueError('Use the exact HTTPS server origin.')
    return value.rstrip('/')


def trusted_key():
    if not RELEASE_PUBLIC_KEY:
        raise ValueError('This is an UNSIGNED DEVELOPMENT build. It cannot be installed: no release key is embedded.')
    public = VERIFIER['parse_public_key'](RELEASE_PUBLIC_KEY)
    return public, VERIFIER['key_id'](public)


def host_target():
    target = 'linux-' + {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine(), 'unsupported')
    if target not in PINS:
        raise ValueError('Unsupported architecture')
    return target


def download(server, target, token):
    name = f'patchplan-home-{VERSION}-{target}.zip'
    req = request.Request(server + '/install/package/linux/' + name, headers={'Authorization': 'Bearer ' + token})
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    opener = request.build_opener(NoRedirect, request.ProxyHandler({}), request.HTTPSHandler(context=context))
    try:
        with opener.open(req, timeout=60) as response:
            if response.status != 200:
                raise ValueError('Unexpected download response')
            payload = response.read(LIMIT + 1)
    except error.HTTPError as e:
        raise ValueError('Agent download denied (HTTP ' + str(e.code) + '). Check registration code, channel, server and build.') from None
    if len(payload) > LIMIT or not payload or hashlib.sha256(payload).hexdigest() != PINS[target]:
        raise ValueError('Agent ZIP differs from the build. No code executed.')
    return payload


def stage(payload, folder, target, mode, installed=None):
    """Extract into a new private directory and verify everything before any code runs."""
    archive = folder / 'package.zip'
    fd = os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(payload)
    directory = Path(VERIFIER['extract_zip'](str(archive), str(folder / 'package')))
    archive.unlink()
    public, _ = trusted_key()
    manifest = VERIFIER['verify_release_dir'](str(directory), public, target, mode, installed)
    print(f"Verified Patchplan Home release {manifest['version']} for {manifest['target']} (key {manifest['keyId']}).")
    return directory


def run_setup(directory, arguments, stdin):
    env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'HOME': '/root', 'PATCHPLAN_HOME_TRUST_KEY': RELEASE_PUBLIC_KEY}
    subprocess.run(['bash', str(directory / 'setup.sh'), *arguments], input=stdin, text=True, check=True, env=env, cwd=str(directory))


def approve_key(purpose):
    _, kid = trusted_key()
    print(f'Release key ID: {kid}')
    print('Compare it with the independently published release trust sheet. It becomes the local release trust root.')
    if input(f'Type the key ID to {purpose}: ').strip() != kid:
        raise ValueError('Release key not approved. No changes made.')


def maintained_host():
    """3.3.0+ host: only local tools. Nothing is downloaded and nothing from the server runs."""
    secure_path(MAINT)
    print('This host has the local Home maintenance tool. Use it directly; it works offline:')
    print('  sudo patchplan-home-maint repair')
    print('  sudo patchplan-home-maint uninstall        (or --full)')
    print('  sudo patchplan-home-maint upgrade --download')
    print('  sudo patchplan-home-maint status')
    print('1) Upgrade now with the local tool  0) Exit')
    if input('Select: ').strip() == '1':
        subprocess.run([str(MAINT), 'upgrade', '--download'], check=True)


def legacy_host(server, target):
    """Host installed before 3.3.0: verified migration (or verified removal) only."""
    secure_path(CONFIG)
    if CONFIG.stat().st_mode & 0o077:
        raise ValueError('Unsafe local credentials')
    config = json.loads(CONFIG.read_bytes())
    if origin(config['url']) != server:
        raise ValueError('The locally configured server differs from this command.')
    token = config['token']
    if not re.fullmatch(r'[a-f0-9]{64}', token):
        raise ValueError('Invalid installed token')
    secure_path(APPROVAL)
    installed = json.loads(APPROVAL.read_bytes())['Version']
    print(f'Home agent release {installed} without the local maintenance tool (installed before 3.3.0).')
    print('1) Migrate: verified upgrade to ' + VERSION + ', installs the offline maintenance tool and the release trust store')
    print('2) Uninstall with the verified ' + VERSION + ' package  0) Cancel')
    choice = input('Select local operation: ').strip()
    if choice not in ('1', '2'):
        return
    approve_key('approve the migration' if choice == '1' else 'approve this package')
    if choice == '1' and input(f'Type UPGRADE to approve release {VERSION}: ') != 'UPGRADE':
        return
    # After an interrupted migration the approval may already name the new release. The package is
    # verified completely; its setup restores the backup first and then checks the version order.
    interrupted = os.path.lexists(UPGRADE_MARKER)
    if interrupted:
        if choice != '1':
            raise ValueError('An earlier migration was interrupted. Choose 1 to restore it and migrate, then remove the agent locally.')
        print('An earlier migration was interrupted. Setup first restores the recorded backup, then migrates.')
    operation, stdin = '--upgrade', None
    if choice == '2':
        removal = input('Type REMOVE to uninstall or FULL to also retire active pins: ')
        if removal not in ('REMOVE', 'FULL'):
            return
        operation, stdin = ('--full-remove', 'FULL\n') if removal == 'FULL' else ('--uninstall', None)
    with tempfile.TemporaryDirectory(prefix='patchplan-home-', dir='/root') as tmp:
        directory = stage(download(server, target, token), Path(tmp), target,
                          'upgrade' if choice == '1' and not interrupted else 'inspect',
                          installed if choice == '1' and not interrupted else None)
        run_setup(directory, [operation], stdin)


def new_host(server, target):
    recovery = None
    if any(os.path.lexists(p) for p in (CONFIG.parent, Path('/etc/patchplan-home-agent.retired'), Path('/etc/patchplan-home-guard'), Path('/var/lib/patchplan-home-agent'))):
        print('Retained Home state. Recover preserves previous permissions. Clean reinstall applies new local permissions and retains replay history.')
        action = input('Type RECOVER or CLEAN, or press Enter to cancel: ')
        if action not in ('RECOVER', 'CLEAN'):
            return
        recovery = '--' + action.lower()
    print('Choose local permissions: 1) Inventory only  2) Managed (selected patches)  3) Full (bulk updates and reboot)')
    choice = input('Select [1]: ').strip() or '1'
    if choice not in ('1', '2', '3'):
        raise ValueError('Invalid selection')
    profile = {'1': 'inventory', '2': 'managed', '3': 'full'}[choice]
    if profile != 'inventory' and input(f'Type {profile} to confirm local rights: ') != profile:
        return
    approve_key('trust it')
    token = getpass.getpass('One-time enrollment code: ').strip()
    if not re.fullmatch(r'home-[a-f0-9]{64}', token):
        raise ValueError('Invalid enrollment code')
    with tempfile.TemporaryDirectory(prefix='patchplan-home-', dir='/root') as tmp:
        directory = stage(download(server, target, token), Path(tmp), target, 'inspect' if recovery else 'install')
        # The confirmed local profile and code are delivered through stdin, never argv/env.
        commands = (profile + '\n' if profile != 'inventory' else '') + token + '\n'
        arguments = [server, profile]
        if recovery:
            arguments.insert(0, recovery)
            commands = recovery + ' ' + profile + '\n' + token + '\n'
        run_setup(directory, arguments, commands)


def verify_offline(path, target):
    """Air-gapped use: verify a package ZIP and leave the verified directory for manual setup."""
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= LIMIT:
        raise ValueError('Package must be a regular file up to 64 MiB')
    payload = Path(path).read_bytes()
    folder = Path(tempfile.mkdtemp(prefix='patchplan-home-verified-', dir='/root'))
    try:
        directory = stage(payload, folder, target, 'inspect')
    except BaseException:
        shutil.rmtree(folder, ignore_errors=True)
        raise
    print('Verified package extracted to', directory)
    print(f'Run setup from there with: PATCHPLAN_HOME_TRUST_KEY={RELEASE_PUBLIC_KEY} bash {directory}/setup.sh ...')


def main():
    if os.geteuid() != 0:
        raise ValueError('Run the launcher locally as root.')
    os.umask(0o077)
    secure_path(Path('/root'), True)
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    p.add_argument('server', nargs='?', type=origin)
    p.add_argument('--verify-zip')
    args = p.parse_args()
    trusted_key()
    target = host_target()
    if args.verify_zip:
        if args.server:
            raise ValueError('Use either a server origin or --verify-zip')
        verify_offline(args.verify_zip, target)
        return
    if not args.server:
        raise ValueError('Server origin required')
    if not os.isatty(0):
        raise ValueError('Run the installation command locally as root in an interactive terminal.')
    if os.path.lexists(MAINT):
        maintained_host()
    elif os.path.lexists(CONFIG):
        legacy_host(args.server, target)
    else:
        new_host(args.server, target)
    print('Home local operation finished.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError, zipfile.BadZipFile) as exc:
        # Never echo HTTP response bodies or credentials.
        raise SystemExit('Home setup stopped: ' + str(exc))
