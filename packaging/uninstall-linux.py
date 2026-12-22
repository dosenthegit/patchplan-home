#!/usr/bin/python3 -I
"""Remove the local Patchplan Go agent, never the OS package manager or independent trust."""
import argparse
import contextlib
import fcntl
import http.client
import ssl
from urllib.parse import urlsplit
import json
import os
import re
import shutil
import stat
import subprocess
import time
from pathlib import Path

C = Path('/etc/patchplan-home-agent')
S = Path('/var/lib/patchplan-home-agent')
RUNTIME = Path('/usr/local/lib/patchplan-home-agent-go')
UNITS = Path('/etc/systemd/system')
MAINT = Path('/usr/local/lib/patchplan-home-maint')
TIMERS = ('patchplan-home-agent-go.timer', 'patchplan-home-local.timer')
SERVICES = ('patchplan-home-agent-go.service', 'patchplan-home-local.service', 'patchplan-home-activate.service')


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def exists(path):
    return os.path.lexists(path)


def protected(path, directory=False):
    for i, item in enumerate((path, *path.parents)):
        st = item.lstat()
        require(st.st_uid == 0 and not st.st_mode & 0o022 and
                (stat.S_ISDIR(st.st_mode) if i or directory else stat.S_ISREG(st.st_mode)),
                'Unsafe ownership, permissions or file type: ' + str(item))


def run(*args):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE, timeout=60).stdout


def remove_file(path):
    if exists(path):
        protected(path)
        path.unlink()


def lock_file(stack, path):
    if not exists(path.parent):
        return
    protected(path.parent, directory=True)
    handle = stack.enter_context(os.fdopen(os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), 'r+b'))
    protected(path)
    # A scheduled agent cycle holds the lock briefly: wait for it, never interrupt it.
    deadline = time.monotonic() + 180
    while True:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            require(time.monotonic() < deadline, 'The agent is still running a cycle or a package operation. '
                    'Never kill it; run the same command again when it is idle.')
            time.sleep(0.5)


def runtime_version(binary):
    if not exists(binary):
        return None
    protected(binary)
    out = subprocess.run([str(binary), '--version'], capture_output=True, text=True, timeout=10, env={'LC_ALL': 'C'}, cwd='/')
    m = re.fullmatch(r'Patchplan Go agent (\d+)\.(\d+)\.(\d+)\n?', out.stdout)
    return tuple(int(x) for x in m.groups()) if out.returncode == 0 and m else None


def journal_gate():
    """Called with the agent state lock held. H-05: removal works offline.

    Only a package or restart operation that may still be running blocks removal; nothing is
    killed. An idle journal (stale reservation, interrupted job, undelivered result) is kept
    as evidence under a new name in the retained state directory, together with the executor
    result and active-job marker. A local mutation hold stays in place and also binds a later
    reinstallation until it is released locally.
    """
    require(not exists(S/'upgrade.json'), 'An interrupted upgrade needs local recovery first: patchplan-home-maint repair (or bash setup.sh --resume from a verified package)')
    require(not exists(S/'go-migration.pending'), 'Pending migration journal: local review required before removal')
    # The agent's own rules also find an executor that runs without a journal.
    binary = RUNTIME/'patchplan-agent'
    if not exists(binary):
        require(not exists(S/'pending.json'), 'Pending maintenance journal without an agent runtime: local review required before removal')
        return
    version = runtime_version(binary)
    require(version is not None, 'Cannot identify the installed agent runtime; local review required before removal')
    if version < (3, 2, 0):
        # Agents from before 3.3.0 have no maintenance check. Removal is their only supported step.
        require(not exists(S/'pending.json'), 'Pending maintenance journal of an agent before 3.3.0: finish or review the job on the host before removal')
        return
    r = subprocess.run([str(binary), '--maintenance-check', '--lock-held'], capture_output=True, text=True, timeout=60,
                       env={'LC_ALL': 'C', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}, cwd='/')
    try:
        info = json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        info = {}
    require(r.returncode != 3, 'A package or restart operation may still be running (%s). Wait until it finishes; never kill it.' % info.get('reason', 'active'))
    require(r.returncode == 0, 'The local job journal is unreadable; local review required before removal')
    if not exists(S/'pending.json'):
        return
    stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())
    for name in ('pending.json', 'executor-result.json', 'active-job.json'):
        source = S/name
        if exists(source):
            protected(source)
            target = S/('retained-%s-%s' % (stamp, name))
            require(not exists(target), 'Retained journal name already exists')
            source.rename(target)
            print('Job evidence retained:', target)
    print('The job remains open on the server until an administrator reviews it there.')


def systemd_units():
    result = run('systemctl','list-unit-files','--no-legend','--no-pager')
    return {line.split()[0] for line in result.splitlines() if line.strip()}


def removal_credentials():
    path = C/'runner.json'
    if not exists(path):
        return None
    protected(path)
    try:
        require(not path.stat().st_mode & 0o077 and path.stat().st_size <= 65536, 'Unsafe credential file')
        cfg = json.loads(path.read_text())
        u = urlsplit(cfg.get('url', ''))
        token = cfg.get('token', '')
        if (u.scheme == 'https' and u.hostname and not u.username and not u.password
                and u.path in ('', '/') and not u.query and not u.fragment
                and isinstance(token, str) and re.fullmatch(r'[a-f0-9]{64}', token)):
            return u.hostname, u.port or 443, token
    except (ValueError, TypeError, AttributeError, OSError, RuntimeError):
        pass
    return None


def report_uninstalled(credentials):
    if credentials is None:
        return False
    host, port, token = credentials
    connection = None
    try:
        # Direct HTTPS only, validated certificates; no redirect or credential on argv.
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        connection = http.client.HTTPSConnection(host, port, timeout=5, context=context)
        connection.request('POST', '/api/runner/uninstall', b'{"channel":"linux"}',
                           {'Content-Type':'application/json', 'Authorization':'Bearer '+token})
        response = connection.getresponse()
        if response.status != 200:
            return False
        data = json.loads(response.read(1024))
        return isinstance(data, dict) and set(data) == {'ok'} and data['ok'] is True
    except (OSError, ValueError, http.client.HTTPException):
        return False
    finally:
        if connection is not None:
            connection.close()


def uninstall(full=False):
    require(not exists(S/'upgrade.json'), 'An interrupted upgrade needs local recovery first: patchplan-home-maint repair (or bash setup.sh --resume from a verified package)')
    if full:
        # Shared preflight for installed maintenance and independently verified ZIP setup.
        # Neither path may destroy the runtime if an archive conflict is already known.
        for path in (C, S, Path('/etc/patchplan-home-guard'), Path('/usr/local/libexec/patchplan-home-guard')):
            require(not (exists(path) and exists(path.with_name(path.name + '.retired'))),
                    'Conflicting Home recovery paths; local review required: ' + str(path))
    openrc = bool(shutil.which('rc-service') and shutil.which('rc-update') and exists(Path('/etc/init.d/patchplan-home-agent-go')))
    systemd = exists(Path('/run/systemd/system'))
    require(openrc or systemd or not (exists(RUNTIME) or exists(C/'runner.json')), 'Cannot safely identify the active service manager')
    for directory in (C, S, RUNTIME):
        if exists(directory):
            protected(directory, directory=True)
    if systemd:
        units = systemd_units()
        for name in TIMERS:
            if name in units:
                run('systemctl','disable','--now',name)
        for name in SERVICES:
            state = run('systemctl','show',name,'--property=ActiveState','--value').strip() if name in units else 'inactive'
            require(state in ('inactive','failed'), name + ' is busy; timers remain disabled; retry after maintenance')
    # Match the native controller's lock order. Never abort an active package transaction.
    with contextlib.ExitStack() as stack:
        lock_file(stack,C/'native.lock')
        lock_file(stack,S/'lock')
        journal_gate()
        credentials = removal_credentials()
        if openrc:
            # The loop is idle while its job lock is held by this process.
            if 'patchplan-home-agent-go' in run('rc-update','show','default'):
                run('rc-update','del','patchplan-home-agent-go','default')
            state=subprocess.run(['rc-service','patchplan-home-agent-go','status'],capture_output=True,text=True,timeout=60)
            if state.returncode==0:run('rc-service','patchplan-home-agent-go','stop')
            elif 'stopped' not in state.stdout.lower():raise RuntimeError('Cannot confirm OpenRC agent is stopped')
        if systemd:
            for name in (*TIMERS,*SERVICES):
                if name in units:
                    run('systemctl','disable',name) if name in TIMERS else None
                    # Failed state is local to these units only.
                    subprocess.run(['systemctl','reset-failed',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=False)
                remove_file(UNITS/name)
            dropin=UNITS/'patchplan-home-agent-go.service.d'
            remove_file(dropin/'native.conf')
            if exists(dropin):
                protected(dropin,directory=True)
                if not any(dropin.iterdir()):dropin.rmdir()
            run('systemctl','daemon-reload')
            remove_file(Path('/var/lib/systemd/timers/stamp-patchplan-home-agent-go.timer'))
        for p in (Path('/etc/init.d/patchplan-home-agent-go'),Path('/etc/periodic/15min/patchplan-home'),
                  Path('/usr/local/sbin/patchplan-home-agent'),Path('/usr/local/sbin/patchplan-home-configure-guard'),
                  Path('/usr/local/sbin/patchplan-home-maint'),
                  C/'runner.json',C/'native.json',C/'native-last.json',S/'release-check.request'):
            remove_file(p)
        if exists(RUNTIME):
            protected(RUNTIME,directory=True)
            # Only the dedicated runtime directory, not /usr/local/lib itself.
            require(shutil.rmtree.avoids_symlink_attacks,'Safe directory removal unavailable')
            shutil.rmtree(RUNTIME)
        if exists(MAINT):
            # The local maintenance tool runs from a verified private copy during removal.
            protected(MAINT,directory=True)
            require(shutil.rmtree.avoids_symlink_attacks,'Safe directory removal unavailable')
            shutil.rmtree(MAINT)
        marker=S/'owns-scan-account'
        if exists(marker):
            protected(marker)
            import pwd
            try:
                pwd.getpwnam('patchplan-home-scan')
            except KeyError:
                pass
            else:
                run('userdel','patchplan-home-scan')
            marker.unlink()
    require(not exists(RUNTIME) and not exists(C/'runner.json') and not exists(C/'native.json'), 'Runtime remains')
    print('Local runtime removed. Independent Guard, release trust store, approved release pins and diagnostics retained.')
    print('Home runtime removed. Retain protected Guard state.')
    if report_uninstalled(credentials):
        print('PPH_UNINSTALLED: server acknowledged local removal; old agent credential revoked.')
    else:
        print('PPH_UNINSTALL_UNCONFIRMED: local removal succeeded; server acknowledgement unavailable. Review the agent in Patchplan.')


if __name__ == '__main__':
    ap=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    ap.add_argument('--confirm',action='store_true',help='Explicitly remove the local agent runtime and credentials')
    ap.add_argument('--full',action='store_true',help='Preflight retirement conflicts before full removal')
    args=ap.parse_args()
    if not args.confirm:ap.error('Use --confirm to uninstall; no changes made')
    try:
        require(os.geteuid()==0,'Root required')
        os.umask(0o077)
        os.environ.clear()
        os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin',HOME='/root',LC_ALL='C')
        uninstall(args.full)
    except (OSError, RuntimeError, subprocess.SubprocessError) as e:
        raise SystemExit('Removal incomplete: '+str(e))
