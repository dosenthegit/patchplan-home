#!/usr/bin/python3 -I
"""Independent local Guard provisioning; never fetches server policy or code."""
import argparse
import base64
import binascii
import fcntl
import hashlib
import json
import os
import platform
import re
import stat
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

CONFIG = Path('/etc/patchplan-home-agent')
STATE = Path('/var/lib/patchplan-home-agent')
BASE = Path('/etc/patchplan-home-guard')
GUARD = Path('/usr/local/libexec/patchplan-home-guard')
RUNTIME = Path('/usr/local/lib/patchplan-home-agent-go/patchplan-agent')
MAINT = Path('/usr/local/lib/patchplan-home-maint')
MAINT_FILES = ('maint-linux.py', 'release_verify.py', 'trust-linux.py', 'configure-guard-linux.py',
               'uninstall-linux.py', 'recover-linux.py', 'upgrade-linux.py')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def protected(path, directory=False, private=False):
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts, 'Absolute protected path required')
    for i, item in enumerate((path, *path.parents)):
        info = item.lstat()
        require(info.st_uid == 0 and not info.st_mode & 0o022 and
                (stat.S_ISDIR(info.st_mode) if i or directory else stat.S_ISREG(info.st_mode)),
                'Unsafe ownership, permissions or file type: ' + str(item))
        if i == 0 and private:
            require(not info.st_mode & 0o077, 'Private permissions required: ' + str(item))


def read(path, limit=8192):
    protected(path, private=True)
    with path.open('rb') as f:
        data = f.read(limit + 1)
    require(0 < len(data) <= limit, 'Invalid protected file size')
    return data


def lock_state(handle, wait=180):
    """Take the agent state lock. A scheduled cycle holds it briefly: wait for it, never interrupt it."""
    deadline = time.monotonic() + wait
    waiting = False
    while True:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            require(time.monotonic() < deadline, 'The agent is still running a cycle or a package operation. '
                    'Never kill it; run the same command again when it is idle.')
        if not waiting:
            print('Waiting for the running agent cycle to finish.', flush=True)
            waiting = True
        time.sleep(0.5)


def runtime_version():
    """Installed runtime version; never invokes a flag an older runtime does not know."""
    protected(RUNTIME)
    out = subprocess.run([str(RUNTIME), '--version'], capture_output=True, text=True, timeout=10, env={'LC_ALL': 'C'}, cwd='/')
    m = re.fullmatch(r'Patchplan Go agent (\d+)\.(\d+)\.(\d+)\n?', out.stdout)
    require(out.returncode == 0 and m, 'Cannot identify the installed agent runtime')
    return tuple(int(x) for x in m.groups())


def recovery_phase(state):
    """Called with the agent state lock held, so no new job can be claimed meanwhile.

    3.3.0 (H-04): a stale reservation, an interrupted job, a saved result or a local hold never
    blocks local repair or upgrade. Only a package or restart operation that may still be running
    stops the tool, and nothing is killed. The installed runtime (3.2.0+) applies its own journal
    and activity rules (--maintenance-check); journal, hold and result files are preserved.
    """
    require(not os.path.lexists(state/'go-migration.pending'), 'Pending migration requires local review')
    if runtime_version() >= (3, 2, 0):
        r = subprocess.run([str(RUNTIME), '--maintenance-check', '--lock-held'], capture_output=True, text=True,
                           timeout=60, env={'LC_ALL': 'C', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}, cwd='/')
        try:
            info = json.loads(r.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            info = {}
        require(isinstance(info, dict), 'Invalid maintenance check output')
        if r.returncode == 3:
            raise ValueError('A package or restart operation of job %s may still be running (%s). Wait until it finishes; '
                             'never kill it. No changes made.' % (info.get('job', '?'), info.get('reason', 'active')))
        require(r.returncode != 5, 'The local job journal or hold is unreadable; local administrator review required. Nothing was removed.')
        require(r.returncode == 0, 'Maintenance check failed (exit %d)' % r.returncode)
        if info.get('hold'):
            print('PPH_RECOVERY: local mutation hold', info['hold'], 'preserved; release it locally with patchplan-home-maint release-hold.')
        phase = info.get('journal')
        if phase in (None, 'none'):
            return None
        print('PPH_RECOVERY: Linux job', info.get('job'), 'phase', phase, 'preserved for the next agent run.')
        return phase
    path=state/'pending.json'
    if not os.path.lexists(path):
        return None
    def unique(pairs):
        obj={}
        for key,value in pairs:
            require(key not in obj and (key==key.lower() or key=='packageOutput'), 'Invalid or duplicate journal key')
            obj[key]=value
        return obj
    raw=read(path,2*1024*1024)
    require(path.lstat().st_nlink==1, 'Linked journal needs local review')
    entry=json.loads(raw.decode('utf-8'),object_pairs_hook=unique)
    require(isinstance(entry,dict) and isinstance(entry.get('job'),dict),'Invalid Linux journal')
    job=entry['job']; phase=entry.get('phase'); ident=entry.get('id')
    require(isinstance(ident,str) and re.fullmatch(r'[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}',ident)
            and job.get('id')==ident and job.get('action') in ('linux','reboot'),'Journal ID or channel mismatch')
    require(phase in ('result','executing','reboot'),'Unresolved reservation or unknown journal phase')
    result=entry.get('result',{})
    require(isinstance(result,dict),'Invalid journal result')
    for obj,strings,integers in ((entry,('boot',),('started',)),(job,('reservation',),('deadline',)),(result,('message','state','code','installed','packageOutput'),())):
        for key in strings:
            require(key not in obj or type(obj[key]) is str,'Invalid journal string')
        for key in integers:
            require(key not in obj or (type(obj[key]) is int and 0<=obj[key]<2**63),'Invalid journal timestamp')
    require('reboot' not in result or type(result['reboot']) is bool,'Invalid restart flag')
    for key in ('packages','excluded'):
        values=job.get(key)
        require(values is None or (type(values) is list and all(type(v) is str for v in values)), 'Invalid package array')
    if phase=='result':
        require(result.get('state') in ('action','unknown','failed','installed','noop','verified')
                and isinstance(result.get('message'),str) and result['message']
                and (result['state']!='verified' or job['action']=='reboot'),'Invalid saved maintenance result')
    if phase=='reboot':
        require(job['action']=='reboot' and isinstance(entry.get('boot'),str) and entry['boot']
                and type(entry.get('started')) is int and entry['started']>0,'Missing reboot evidence')
    print('PPH_RECOVERY: Linux job',ident,'phase',phase,'preserved for the next agent run.')
    return phase


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.replace(tmp, path)
            fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            tmp.unlink(missing_ok=True)


def verify_manifest(raw, approval, installed_hash, arch):
    manifest = json.loads(raw)
    require(arch in ('amd64', 'arm64'), 'Unsupported architecture')
    target = 'linux-' + arch
    require(hashlib.sha256(raw).hexdigest() == approval.get('ManifestSHA256') and
            manifest.get('schema') == 'patchplan-release-v1' and manifest.get('profile') == 'home' and
            manifest.get('target') == target and manifest.get('version') == approval.get('Version'),
            'Independent manifest approval mismatch')
    require(manifest.get('files', {}).get('patchplan-agent-' + target) == installed_hash,
            'Installed agent differs from the approved release')
    return approval['ManifestSHA256']


def local_policy(config, pin, start, end, key='', old=None):
    profile = config.get('profile')
    require(profile in ('managed', 'restricted'), 'Inventory does not need Guard; enroll with a maintenance profile locally')
    flags = {k: config.get(k, False) for k in ('allowPatch', 'allowPatchAll', 'allowReboot')}
    require(all(type(v) is bool for v in flags.values()) and (not flags['allowPatchAll'] or flags['allowPatch']), 'Invalid local permissions')
    if old is not None:
        # A release refresh is never an opportunity to increase local permissions.
        require(old.get('channel') == 'linux' and old.get('profile') == profile and
                all(type(old.get(k)) is bool and (not old[k] or flags[k]) for k in flags),
                'Existing Guard policy differs from local agent policy; independent administrator review required')
        start, end, key = old.get('startUTC'), old.get('endUTC'), old.get('approvalKey', '')
        device = str(uuid.UUID(old['device']))
        flags = {k: old[k] for k in flags}
    else:
        device = str(uuid.uuid4())
    require(type(start) is int and type(end) is int and 0 <= start < end <= 1440, 'Specify an explicit UTC maintenance window (0..1440, no wrap)')
    require((profile == 'managed' and not key) or (profile == 'restricted' and isinstance(key, str) and
            len(base64.b64decode(key, validate=True)) == 32), 'Restricted requires an independent raw Ed25519 public key (base64)')
    result = dict(profile=profile, device=device, channel='linux', startUTC=start, endUTC=end,
                  manifestSHA256=pin, **flags)
    if key:
        result['approvalKey'] = key
    return result


def check_guard(profile):
    for operation in ('integrity', profile):
        subprocess.run([str(GUARD), 'linux', operation], check=True,
                       env={'LC_ALL':'C'}, cwd='/', timeout=10)


def validate_installed(config, manifest):
    # Resume is deliberately version-independent: it verifies exactly what was
    # originally installed, including 3.0.1. It never replaces runtime files.
    from urllib.parse import urlsplit
    url = urlsplit(config['url'])
    require(url.scheme == 'https' and url.hostname and not url.username and not url.password
            and url.path in ('','/') and not url.query and not url.fragment
            and config.get('allowHttp') is False and re.fullmatch(r'[a-f0-9]{64}',config.get('token','')),
            'Invalid installed Home credentials or origin')
    init = config.get('init')
    require(init in ('systemd','openrc'), 'Unsupported installed service manager')
    files = {'check-runtime.py': CONFIG/'check-runtime.py'}
    if init == 'systemd':
        for name in ('patchplan-home-agent-go.service','patchplan-home-agent-go.timer'):
            files[name] = Path('/etc/systemd/system')/name
    else:
        files['patchplan-home-agent-go.openrc'] = Path('/etc/init.d/patchplan-home-agent-go')
    if 'maint-linux.py' in manifest['files']:
        # 3.3.0+: the offline maintenance tool is part of the approved installation.
        for name in MAINT_FILES:
            files[name] = MAINT/name
        files['patchplan-home-maint'] = Path('/usr/local/sbin/patchplan-home-maint')
    for name, path in files.items():
        protected(path)
        require(hashlib.sha256(path.read_bytes()).hexdigest() == manifest['files'].get(name),
                'Installed Home file differs from approved release: '+name)


def main():
    require(os.geteuid() == 0, 'Root required')
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    ap.add_argument('--manifest', type=Path, default=CONFIG/'manifest.json', help='Protected installed Home manifest')
    ap.add_argument('--resume', action='store_true', help='Finish an existing local setup without enrollment or permission changes')
    ap.add_argument('--refresh', action='store_true', help='Repin only; preserve existing policy, key, device and replay state')
    ap.add_argument('--start-utc', type=int)
    ap.add_argument('--end-utc', type=int)
    ap.add_argument('--approval-key', default='', help='Raw public key, never a private signing key')
    args = ap.parse_args()
    require(not args.refresh or (args.start_utc is None and args.end_utc is None and not args.approval_key), 'Refresh accepts no new permissions')
    require(not args.resume or (not args.refresh and args.start_utc is None and args.end_utc is None
            and not args.approval_key and args.manifest == CONFIG/'manifest.json'),
            'Resume uses the installed manifest and existing local permissions only')
    for path in (CONFIG, STATE):
        protected(path, directory=True, private=True)
    protected(GUARD)
    protected(RUNTIME)
    with os.fdopen(os.open(STATE/'lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), 'r+b') as lock:
        protected(STATE/'lock', private=True)
        lock_state(lock)
        pending=recovery_phase(STATE)
        require(not pending or args.resume, 'Resolve pending maintenance before policy changes')
        config = json.loads(read(CONFIG/'runner.json', 65536))
        approval = json.loads(read(CONFIG/'approval.json'))
        raw = read(args.manifest)
        arch = {'x86_64':'amd64', 'aarch64':'arm64'}.get(platform.machine())
        pin = verify_manifest(raw, approval, hashlib.sha256(RUNTIME.read_bytes()).hexdigest(), arch)
        manifest = json.loads(raw)
        require(hashlib.sha256(GUARD.read_bytes()).hexdigest() == manifest['files'].get('patchplan-guard'),
                'Installed Guard differs from the approved Home release')
        if args.resume:
            validate_installed(config, manifest)
            if config.get('profile') == 'inventory':
                require(not any(config.get(k) is not False for k in ('allowPatch','allowPatchAll','allowReboot')),
                        'Inventory has invalid maintenance flags')
                require(not os.path.lexists(BASE), 'Existing Guard policy needs local administrator review')
                print('Local Inventory runtime integrity passed')
                return
        if pending: require(os.path.lexists(BASE/'linux.json'), 'Missing Guard policy during recovery')
        if args.resume and not os.path.lexists(BASE):
            require(config.get('profile') == 'managed', 'Missing restricted policy must be provisioned locally')
            # Validate config before creating any Guard state.
            local_policy(config, pin, 0, 1440)
        BASE.mkdir(mode=0o700, exist_ok=True)
        protected(BASE, directory=True, private=True)
        policy_path = BASE/'linux.json'
        manifest_path = BASE/'linux.manifest.json'
        replay = BASE/'linux'
        exists = os.path.lexists(policy_path)
        if args.resume and exists:
            old = json.loads(read(policy_path))
            protected(replay, directory=True, private=True)
            require(read(manifest_path) == raw and old.get('manifestSHA256') == pin,
                    'Existing Guard pin differs from installed release; administrator review required')
            require(local_policy(config, pin, None, None, old=old) == old,
                    'Existing Guard policy requires local administrator review')
            check_guard(config['profile'])
            print('Existing Guard integrity passed; configured profile:', config['profile'])
            return
        if args.resume:
            require(config.get('profile') == 'managed',
                    'Missing restricted policy must be independently provisioned with its approval key')
            args.start_utc, args.end_utc = 0, 1440
        require(args.refresh == exists, 'Use --refresh for an existing policy; initial setup must not replace it')
        if args.refresh:
            old = json.loads(read(policy_path))
            protected(replay, directory=True, private=True)
        else:
            old = None
            require(not os.path.lexists(manifest_path) and not os.path.lexists(replay), 'Existing trust state needs independent administrator review; do not reset replay markers')
        policy = local_policy(config, pin, args.start_utc, args.end_utc, args.approval_key, old)
        # Roll back only files created during a fresh attempt. Never reset existing replay
        # records or overwrite an existing policy on resume.
        if args.refresh:
            atomic(manifest_path, raw)
            atomic(policy_path, json.dumps(policy, separators=(',', ':')).encode())
            check_guard(policy['profile'])
        else:
            replay.mkdir(mode=0o700)
            try:
                atomic(manifest_path, raw)
                atomic(policy_path, json.dumps(policy, separators=(',', ':')).encode())
                check_guard(policy['profile'])
            except (OSError, ValueError, subprocess.SubprocessError):
                if not any(replay.iterdir()):
                    policy_path.unlink(missing_ok=True)
                    manifest_path.unlink(missing_ok=True)
                    replay.rmdir()
                    if not any(BASE.iterdir()):
                        BASE.rmdir()
                raise
        print('Local Guard integrity passed; configured profile:', policy['profile'])


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, binascii.Error, subprocess.SubprocessError) as e:
        raise SystemExit('Guard configuration failed: ' + str(e))
