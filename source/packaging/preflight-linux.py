"""Validate a locally extracted, independently verified Home release before enrollment."""
import hashlib
import json
import platform
import stat
import sys
from pathlib import Path

def protected(path, directory=False):
    for i, item in enumerate((path, *path.parents)):
        st = item.lstat()
        if st.st_uid != 0 or st.st_mode & 0o022 or not (
            stat.S_ISDIR(st.st_mode) if i or directory else stat.S_ISREG(st.st_mode)
        ):
            raise ValueError(f'Unsafe ownership, permissions or file type: {item}')

def checksum(path):
    protected(path)
    return hashlib.sha256(path.read_bytes()).hexdigest()

def validate_package(directory, target):
    protected(directory, directory=True)
    manifest = directory/'manifest.json'
    approval = directory/'approval.json'
    pin = checksum(manifest)
    protected(approval)
    m = json.loads(manifest.read_bytes())
    a = json.loads(approval.read_bytes())
    if (m.get('profile') != 'home' or m.get('schema') != 'patchplan-release-v1'
            or m.get('target') != target or m.get('version') != a.get('Version')
            or pin != a.get('ManifestSHA256')):
        raise ValueError('Home package manifest or approval mismatch')
    required = {'setup.sh', 'install.sh', 'enroll.py', 'preflight-linux.py',
                'check-runtime.py', 'configure-guard-linux.py', 'uninstall-linux.py', 'upgrade-linux.py','recover-linux.py',
                'maint-linux.py', 'release_verify.py', 'trust-linux.py', 'patchplan-home-maint',
                'patchplan-guard', 'patchplan-agent-'+target,
                'patchplan-home-agent-go.service', 'patchplan-home-agent-go.timer',
                'patchplan-home-agent-go.openrc'}
    if set(m['files']) != required:
        raise ValueError('Incomplete or unexpected Home package')
    for name in sorted(required):
        if checksum(directory/name) != m['files'][name]:
            raise ValueError(f'Home package hash mismatch: {name}')

if __name__ == '__main__':
    try:
        arch = {'x86_64':'amd64', 'aarch64':'arm64'}.get(platform.machine())
        if not arch:
            raise ValueError('Unsupported machine architecture')
        validate_package(Path(sys.argv[1]), 'linux-'+arch)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise SystemExit('Home setup preflight failed: '+str(exc)+
                         '. Verify the ZIP and extract under /root in a new private directory.')
