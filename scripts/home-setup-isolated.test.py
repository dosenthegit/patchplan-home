"""Linux setup integration with real filesystem permissions, in a disposable chroot.

Run on Linux: unshare -Ur python3 scripts/home-setup-isolated.test.py
Enrollment, the Go binary, Guard executable and service manager are fixtures.
No host services or credentials are touched.
"""
import hashlib
import errno
import fcntl
import pty
import select
import time
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile
import sys
import zipfile

SOURCE = Path(__file__).resolve().parents[1]
RELEASE = json.loads((SOURCE/'package.json').read_text())['agentVersion']


def next_fixture_version(version):
    """Return a strictly newer test-only package version in the signed-release grammar."""
    if not isinstance(version, str) or not re.fullmatch(r'(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})', version):
        raise ValueError('Invalid fixture version')
    parts = [int(p) for p in version.split('.')]
    for index in (2, 1, 0):
        if parts[index] < 99999:
            parts[index] += 1
            return '.'.join(map(str, parts))
        parts[index] = 0
    raise ValueError('No newer representable fixture version')


def sha(b): return hashlib.sha256(b).hexdigest()

def write(root, name, data, mode=0o600):
    p = root/name.lstrip('/')
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data.encode() if isinstance(data,str) else data)
    p.chmod(mode)
    return p

def copy_binary(root, binary):
    dest = root/str(binary).lstrip('/')
    dest.parent.mkdir(parents=True,exist_ok=True)
    shutil.copy2(binary,dest)
    result = subprocess.run(['ldd',str(binary)],capture_output=True,text=True)
    for lib in re.findall(r'(/[^\s]+)\s+\(',result.stdout):
        destination=root/lib.lstrip('/')
        destination.parent.mkdir(parents=True,exist_ok=True)
        if not destination.exists():shutil.copy2(lib,destination)

def run_suite(work):
    root=work/'root'
    root.mkdir(mode=0o700)
    for name in ('root','tmp','run','etc/systemd/system','usr/bin','usr/local/libexec','dev','bin'):
        (root/name).mkdir(parents=True,exist_ok=True)
    (root/'tmp').chmod(0o1777)
    (root/'root').chmod(0o700)
    write(root,'dev/null','',0o666)
    for binary in ('bash','dirname','uname','flock','install','mktemp','grep','mv','rm','touch','python3'):
        executable=Path('/usr/bin')/binary if (Path('/usr/bin')/binary).exists() else Path(shutil.which(binary))
        copy_binary(root,executable)
        # Standard paths expected by Linux setup.
        if binary=='bash' and not (root/'bin/bash').exists():
            shutil.copy2(executable,root/'bin/bash')
        if binary=='bash' and not os.path.lexists(root/'bin/sh'):
            (root/'bin/sh').symlink_to('bash')
        if binary=='python3' and not (root/'usr/bin/python3').exists():
            shutil.copy2(executable,root/'usr/bin/python3')
    # Python needs the system standard library inside the chroot.
    # Copy the standard library of the interpreter that runs inside the chroot (/usr/bin/python3),
    # which may differ from the interpreter running this test.
    chroot_python=str(root/'usr/bin/python3')
    stdlib=Path(subprocess.run([shutil.which('python3') if not Path('/usr/bin/python3').exists() else '/usr/bin/python3','-I','-c',
                                'import sysconfig;print(sysconfig.get_path("stdlib"))'],capture_output=True,text=True,check=True).stdout.strip())
    shutil.copytree(stdlib, root/str(stdlib).lstrip('/'), dirs_exist_ok=True,ignore=shutil.ignore_patterns('site-packages','dist-packages','__pycache__'))
    # Extension modules (zlib, _ssl, ...) load further shared libraries at import time.
    for module in (stdlib/'lib-dynload').glob('*.so'):
        copy_binary(root,module)
    # Libraries outside the default search path (for example /usr/local/lib) need the loader cache.
    if Path('/etc/ld.so.cache').exists():shutil.copy2('/etc/ld.so.cache',root/'etc/ld.so.cache')
    for binary in ('getent','useradd','userdel'):
        write(root,'usr/bin/'+binary,'#!/bin/bash\nexit 0\n',0o755)
    write(root,'usr/bin/systemctl','''#!/bin/bash
case "$*" in
 'enable --now patchplan-home-agent-go.timer') echo active > /activated;;
 'is-active --quiet patchplan-home-agent-go.timer') [[ -f /activated ]];;
 'stop patchplan-home-agent-go.timer') rm -f /activated;;
 'start patchplan-home-agent-go.timer') echo active > /activated;;
 'show patchplan-home-agent-go.service --property=ActiveState --value') echo inactive;;
 'list-unit-files --no-legend --no-pager') echo patchplan-home-agent-go.timer; echo patchplan-home-agent-go.service;;
 'disable --now patchplan-home-agent-go.timer') rm -f /activated;;
 'disable patchplan-home-agent-go.timer'|'reset-failed patchplan-home-agent-go.timer'|'reset-failed patchplan-home-agent-go.service') :;;
 daemon-reload) :;;
 *) exit 1;;
esac
''',0o755)
    source=work/'source'
    shutil.copytree(SOURCE,source,ignore=shutil.ignore_patterns('.git','dist','__pycache__'))
    # Replace transport for this test release before hashes are computed.
    (source/'agents/linux/enroll.py').write_text('''from pathlib import Path
def validate_server_url(url, allow_http=False): return url
def api(config, endpoint, data):
    if Path('/reject-enrollment').exists(): raise ValueError('HTTP 401 fixture')
    Path('/enrolled').write_text('yes')
    return {'channel':'linux','token':'b'*64}
''')
    binaries=work/'binaries'; binaries.mkdir()
    arch={'x86_64':'amd64','aarch64':'arm64'}[os.uname().machine]
    # Fixture Guard: release-verify is emulated with the bootstrap verifier against the local
    # trust store (the real Guard implementation is unit-tested in guard/, including parity).
    fixture_guard=(b'#!/bin/bash\n[[ $1 == release-verify || $1 == version || ! -e /fail-guard ]] || exit 1\n'
                   b'case "$1" in\n version) echo "Patchplan Home Guard 3.3.0";;\n'
                   b' release-verify) key=$(python3 -I -c \'import json;print(json.load(open("/etc/patchplan-home-release-trust/release-keys.json"))["keys"][0]["publicKey"])\') || exit 31\n'
                   b'  exec python3 -I /usr/local/lib/patchplan-home-maint/release_verify.py verify "$2" "$key" linux-'+arch.encode()+b' "$3" "$4";;\nesac\n')
    # Fixture runtime with the local maintenance check (agent rules are unit-tested in Go).
    fixture_agent=(b'#!/bin/bash\ncase "$1" in\n --maintenance-check)\n'
                   b'  if [[ -e /mutation-active ]]; then echo \'{"journal":"executing","job":"x","mutationActive":true,"reason":"fixture"}\'; exit 3; fi\n'
                   b'  p=/var/lib/patchplan-home-agent/pending.json\n'
                   b'  if [[ -e $p ]]; then grep -q \'"id"\' "$p" || { echo \'{"error":"invalid job journal"}\'; exit 5; }; echo \'{"journal":"claiming","job":"x","mutationActive":false}\'; exit 0; fi\n'
                   b'  echo \'{"journal":"none","mutationActive":false}\';;\n'
                   b' --hold-status) echo "No local mutation hold.";;\n'
                   b' *) echo "Patchplan Go agent 3.3.0";;\nesac\n')
    for machine in ('amd64','arm64'):
        (binaries/('patchplan-agent-linux-'+machine)).write_bytes(fixture_agent)
        (binaries/('guard-linux-'+machine)).write_bytes(fixture_guard)
    (binaries/'guard-windows-amd64').write_bytes(b'fixture')
    (binaries/'patchplan-windows-inventory.exe').write_bytes(b'fixture')
    out=work/'packages'
    # Throwaway fixture release keys: the owner's, and one for a server that signs its own build.
    node=shutil.which('node')
    if not node:raise SystemExit('BLOCKED: node is required for the fixture release signer')
    signer=work/'release-sign'
    signer.write_text('#!/bin/sh\nexec "%s" "%s" "$@"\n'%(node,SOURCE/'scripts/test-release-signer.mjs'));signer.chmod(0o700)
    def release_key(name):
        kid,pub=subprocess.run([str(signer),'keygen',str(work/name)],capture_output=True,text=True,check=True).stdout.split()
        return {'PATCHPLAN_RELEASE_KEY':str(work/name),'PATCHPLAN_RELEASE_PUBKEY':pub,'PATCHPLAN_RELEASE_SIGN_TOOL':str(signer)}
    owner,attacker=release_key('owner.pem'),release_key('attacker.pem')
    build=runpy.run_path(str(SOURCE/'packaging/build.py'))['package']
    def signed_build(src,dest,keys):
        saved={k:os.environ.get(k) for k in keys}
        os.environ.update(keys)
        try:build(src,binaries,dest)
        finally:
            for k,v in saved.items():
                if v is None:os.environ.pop(k)
                else:os.environ[k]=v
    signed_build(source,out,owner)
    trust_key=owner['PATCHPLAN_RELEASE_PUBKEY']
    archive=out/f'patchplan-home-{RELEASE}-linux-{arch}.zip'
    for path in ('root/package','tmp/package'):
        (root/path).mkdir(mode=0o700)
        with zipfile.ZipFile(archive) as z:
            for n in z.namelist():write(root,path+'/'+n,z.read(n))
    def call(path, *args, data='', ok=True):
        result=subprocess.run(['/usr/sbin/chroot',str(root),'/bin/bash',path+'/setup.sh',*args],
                              input=data,text=True,capture_output=True,timeout=60,env=dict(os.environ,LC_ALL="C",PATCHPLAN_HOME_TRUST_KEY=trust_key))
        if (result.returncode==0)!=ok:
            raise AssertionError(f'Unexpected return {result.returncode}: {result.stdout}\n{result.stderr}')
        return result.stdout+result.stderr
    token='home-'+'a'*64+'\n'
    install=('https://home.test','full')
    config=root/'etc/patchplan-home-agent'
    guard=root/'etc/patchplan-home-guard'
    state=root/'var/lib/patchplan-home-agent'
    # Original failure reproduced before registration: /tmp is rejected.
    assert 'Unsafe installer directory: /tmp' in call('/tmp/package',*install,data='full\n'+token,ok=False)
    assert not config.exists() and not state.exists() and not (root/'enrolled').exists()
    # Modified package fails before enrollment, with no side effects.
    target=root/'root/package/enroll.py'; original=target.read_bytes()
    target.write_bytes(original+b'\n# tampered')
    assert 'differs from the signed release: enroll.py' in call('/root/package',*install,data='full\n'+token,ok=False)
    assert not config.exists()
    target.write_bytes(original)
    # Network/credential denial must still leave no deployment state.
    write(root,'reject-enrollment','yes')
    assert 'HTTP 401 fixture' in call('/root/package',*install,data='full\n'+token,ok=False)
    assert not config.exists() and not state.exists() and not guard.exists()
    (root/'reject-enrollment').unlink()
    # Enroll succeeds, simulated Guard fails. Installer never activates the service.
    write(root,'fail-guard','yes')
    assert 'activation stopped' in call('/root/package',*install,data='full\n'+token,ok=False)
    assert config.exists() and state.exists() and not guard.exists() and not (root/'activated').exists()
    initial=(config/'runner.json').read_bytes()
    (root/'fail-guard').unlink()
    # Recover without token, preserving installed credentials and permissions.
    assert 'Home setup completed' in call('/root/package','--resume')
    policy=(guard/'linux.json').read_bytes()
    values=json.loads(policy)
    assert values['profile']=='managed' and values['allowPatchAll'] and values['allowReboot']
    assert (config/'runner.json').read_bytes()==initial and (root/'activated').exists()
    # Repeated resume must NOT regenerate device identity or replay history.
    (guard/'linux/used-test').mkdir()
    assert 'Existing Guard integrity passed' in call('/root/package','--resume')
    assert (guard/'linux.json').read_bytes()==policy and (guard/'linux/used-test').is_dir()
    # A changed guard, service file or approval cannot be activated via resume.
    (root/'activated').unlink()
    for path in (root/'usr/local/libexec/patchplan-home-guard',
                 root/'etc/systemd/system/patchplan-home-agent-go.timer',
                 config/'manifest.json'):
        original=path.read_bytes();path.write_bytes(original+b'x')
        assert 'activation stopped' in call('/root/package','--resume',ok=False)
        assert not (root/'activated').exists()
        assert (guard/'linux.json').read_bytes()==policy
        path.write_bytes(original)
    # Verify a clean complete Inventory setup and explicit compatibility with
    # the previous installed Home manifest, without contacting any real host.
    for path in (config, state, guard, root/'usr/local/lib/patchplan-home-agent-go'):
        shutil.rmtree(path)
    (root/'usr/local/libexec/patchplan-home-guard').unlink()
    for path in (root/'etc/systemd/system').iterdir():path.unlink()
    assert 'Local Inventory runtime integrity passed' in call('/root/package','https://home.test','inventory',data=token)
    assert (root/'activated').exists() and not guard.exists()
    for path in (config, state, root/'usr/local/lib/patchplan-home-agent-go'):
        shutil.rmtree(path)
    (root/'usr/local/libexec/patchplan-home-guard').unlink()
    (root/'activated').unlink()
    for path in (root/'etc/systemd/system').iterdir():path.unlink()
    write(root,'fail-guard','yes')
    call('/root/package',*install,data='full\n'+token,ok=False)
    (root/'fail-guard').unlink()
    old_config=(config/'runner.json').read_bytes()
    assert 'Home setup completed' in call('/root/package','--resume')
    # An installation from before 3.3.0 (no local maintenance tool, older agent) is refused by the
    # new package without a single changed file. Its documented exit is a verified local removal.
    def snapshot():
        return {str(f.relative_to(root)):f.read_bytes() for top in ('etc','usr/local','var') for f in (root/top).rglob('*') if f.is_file() and not f.is_symlink()}
    for top in ('etc','usr/local','var'):shutil.copytree(root/top,work/'saved'/top,symlinks=True)
    runtime=root/'usr/local/lib/patchplan-home-agent-go/patchplan-agent'
    runtime.write_bytes(b'#!/bin/bash\necho "Patchplan Go agent 3.1.9"\n')
    shutil.rmtree(root/'usr/local/lib/patchplan-home-maint'); (root/'usr/local/sbin/patchplan-home-maint').unlink()
    old=json.loads((config/'manifest.json').read_bytes())
    old['version']='3.1.11'
    old['files']={n:h for n,h in old['files'].items() if not n.startswith('patchplan-home-maint') and n not in ('maint-linux.py','release_verify.py','trust-linux.py')}
    old['files']['patchplan-agent-linux-'+arch]=sha(runtime.read_bytes())
    raw=json.dumps(old).encode()
    (config/'manifest.json').write_bytes(raw)
    (config/'approval.json').write_text(json.dumps(dict(Version='3.1.11',ManifestSHA256=sha(raw))))
    policy=json.loads((guard/'linux.json').read_bytes())
    (guard/'linux.json').write_text(json.dumps(dict(policy,manifestSHA256=sha(raw)))); (guard/'linux.manifest.json').write_bytes(raw)
    before=snapshot()
    for operation in ('--upgrade','--resume'):
        out=call('/root/package',operation,ok=False)
        assert 'before 3.3.0' in out or 'older than 3.3.0' in out,out
        assert 'Nothing was changed' in out and {k:v for k,v in snapshot().items() if 'release-trust' not in k}=={k:v for k,v in before.items() if 'release-trust' not in k}
    write(root,'var/lib/patchplan-home-agent/pending.json','{"id":"x"}')
    (root/'run/systemd/system').mkdir(parents=True,exist_ok=True)
    assert 'before 3.3.0' in call('/root/package','--uninstall',ok=False) and (config/'runner.json').exists()
    (state/'pending.json').unlink()
    shutil.rmtree(root/'run/systemd')
    print('PASS: an installation from before 3.3.0 is refused unchanged; an unfinished old job also blocks its removal')
    for top in ('etc','usr/local','var'):
        shutil.rmtree(root/top); shutil.copytree(work/'saved'/top,root/top,symlinks=True)
    assert 'Home setup completed' in call('/root/package','--resume')

    # Signed upgrade to a newer lab release of the supported generation, then the local rollback.
    later=work/'source-later'; shutil.copytree(source,later)
    info=json.loads((later/'package.json').read_text()); UPGRADE=info['agentVersion']=next_fixture_version(RELEASE); (later/'package.json').write_text(json.dumps(info))
    signed_build(later,work/'later',owner)
    (root/'root/upgrade').mkdir(mode=0o700)
    with zipfile.ZipFile(work/'later'/f'patchplan-home-{UPGRADE}-linux-{arch}.zip') as z:
        for n in z.namelist():write(root,'root/upgrade/'+n,z.read(n))
    previous_manifest=(config/'manifest.json').read_bytes()
    old_policy=(guard/'linux.json').read_bytes()
    (guard/'linux/used-test').mkdir()
    old_agent=(root/'usr/local/lib/patchplan-home-agent-go/patchplan-agent').read_bytes()
    journal=state/'pending.json'
    ident='12345678-1234-1234-1234-123456789012'
    saved=dict(id=ident,job=dict(id=ident,action='linux'),phase='result',result=dict(state='action',message='denied',code='GUARD_JSON_INVALID'))
    # The installed runtime judges its own journal (rules are unit-tested in Go): unreadable or
    # possibly running work blocks the upgrade and leaves the journal and schedule untouched.
    for content,active in (('{}',False),(json.dumps(saved),True)):
        write(root,'var/lib/patchplan-home-agent/pending.json',content)
        if active:write(root,'mutation-active','yes')
        call('/root/upgrade','--upgrade',ok=False)
        assert journal.read_text()==content and (root/'activated').exists()
        assert (config/'manifest.json').read_bytes()==previous_manifest
        (root/'mutation-active').unlink(missing_ok=True)
    original=json.dumps(saved).encode()
    journal.write_bytes(original)
    write(root,'fail-guard','yes')
    call('/root/upgrade','--upgrade',ok=False)
    assert journal.read_bytes()==original
    assert (config/'manifest.json').read_bytes()==previous_manifest
    assert (config/'runner.json').read_bytes()==old_config
    assert (guard/'linux.json').read_bytes()==old_policy
    assert (root/'usr/local/lib/patchplan-home-agent-go/patchplan-agent').read_bytes()==old_agent
    assert (root/'activated').exists() and (guard/'linux/used-test').is_dir()
    (root/'fail-guard').unlink()
    assert 'Home setup completed' in call('/root/upgrade','--upgrade')
    assert json.loads((config/'manifest.json').read_bytes())['version']==UPGRADE
    # The upgrade keeps the offline maintenance tool and the trust store.
    assert (root/'usr/local/sbin/patchplan-home-maint').is_file() and (root/'usr/local/lib/patchplan-home-maint/maint-linux.py').is_file()
    assert (root/'etc/patchplan-home-release-trust/release-keys.json').is_file()
    assert journal.read_bytes()==original and (root/'activated').exists()
    journal.unlink() # simulate agent acknowledgement in this fixture only
    new_policy=json.loads((guard/'linux.json').read_bytes())
    assert new_policy.pop('manifestSHA256')==sha((config/'manifest.json').read_bytes())
    before=json.loads(old_policy);before.pop('manifestSHA256')
    assert new_policy==before and (config/'runner.json').read_bytes()==old_config
    assert (root/'activated').exists() and (guard/'linux/used-test').is_dir()
    assert 'Only a newer signed release' in call('/root/upgrade','--upgrade',ok=False)
    rolled=subprocess.run(['/usr/sbin/chroot',str(root),'/usr/local/sbin/patchplan-home-maint','--confirm','ROLLBACK','rollback'],
                          stdin=subprocess.DEVNULL,text=True,capture_output=True,timeout=120,env={'LC_ALL':'C','PATH':'/usr/sbin:/usr/bin:/sbin:/bin'})
    assert rolled.returncode==0, rolled.stdout+rolled.stderr
    assert (config/'manifest.json').read_bytes()==previous_manifest and (guard/'linux.json').read_bytes()==old_policy
    assert (config/'runner.json').read_bytes()==old_config and (guard/'linux/used-test').is_dir()
    print('PASS: signed upgrade within the 3.3 generation: failed upgrade restored, policy, token, replay state and job result preserved, same version refused, rollback to the exact previous release')
    # Reject a symlink even when contents match the package.
    path=root/'root/package/enroll.py'; path.rename(path.with_suffix('.copy'))
    path.symlink_to('enroll.copy')
    assert 'differ from the signed release' in call('/root/package','--resume',ok=False)
    path.unlink();path.with_suffix('.copy').rename(path)
    (root/'run/systemd/system').mkdir(parents=True)
    protected_policy=(guard/'linux.json').read_bytes()
    write(root,'var/lib/patchplan-home-agent/pending.json','{}')
    assert 'journal is unreadable' in call('/root/package','--uninstall',ok=False)
    assert (config/'runner.json').read_bytes()==old_config
    (state/'pending.json').unlink()
    assert 'Local runtime removed' in call('/root/package','--uninstall')
    assert not (config/'runner.json').exists()
    assert not (root/'usr/local/lib/patchplan-home-agent-go').exists()
    assert not (root/'activated').exists()
    assert not (root/'etc/systemd/system/patchplan-home-agent-go.timer').exists()
    assert (guard/'linux.json').read_bytes()==protected_policy
    print('PASS: unreadable job journal blocks uninstall; removal preserves Guard and removes agent credentials')
    (guard/'linux/used-retained').mkdir()
    recover=('--recover','https://home.test','full')
    data='--recover full\n'+token
    write(root,'reject-enrollment','yes')
    assert '401' in call('/root/package',*recover,data=data,ok=False)
    assert (guard/'linux.json').read_bytes()==protected_policy and not (config/'runner.json').exists()
    (root/'reject-enrollment').unlink()
    exe=root/'usr/local/libexec/patchplan-home-guard'
    original=exe.read_bytes();exe.write_bytes(original+b'x')
    assert 'Retained runtime changed' in call('/root/package',*recover,data=data,ok=False)
    exe.write_bytes(original)
    assert 'previous profile' in call('/root/package','--recover','https://home.test','managed',data='--recover managed\n'+token,ok=False)
    assert 'Home setup completed' in call('/root/package',*recover,data=data)
    assert json.loads((guard/'linux.json').read_bytes())==json.loads(protected_policy)
    assert (guard/'linux/used-retained').is_dir()
    assert 'pins retired' in call('/root/package','--full-remove',data='FULL\n')
    assert not config.exists() and not guard.exists()
    assert 'Home setup completed' in call('/root/package','--clean','https://home.test','inventory',data='--clean inventory\n'+token)
    assert not guard.exists() and not json.loads((config/'runner.json').read_bytes())['allowPatch']
    call('/root/package','--uninstall')
    assert 'Home setup completed' in call('/root/package','--clean','https://home.test','managed',data='--clean managed\n'+token)
    assert (guard/'linux/used-retained').is_dir()
    assert not json.loads((guard/'linux.json').read_bytes())['allowPatchAll']
    print('PASS: retained state, refused enrollment, tamper, recover, full removal, clean inventory and managed reinstall')
    print('PASS: /tmp, tampered package, 401, Guard failure, recovery, idempotency, runtime tampering, Inventory and symlink rejection')
    maint_suite(work,root,binaries,fixture_agent,fixture_guard,source,signed_build,owner,attacker,arch)


def maint_suite(work,root,binaries,fixture_agent,fixture_guard,source,signed_build,owner,attacker,arch):
    """3.3.0 P0-A/H-05: the installed local tool works offline and verifies before it executes."""
    config=root/'etc/patchplan-home-agent'; state=root/'var/lib/patchplan-home-agent'; guard=root/'etc/patchplan-home-guard'
    maintdir=root/'usr/local/lib/patchplan-home-maint'
    def maint(*args,ok=True):
        result=subprocess.run(['/usr/sbin/chroot',str(root),'/usr/local/sbin/patchplan-home-maint',*args],stdin=subprocess.DEVNULL,
                              text=True,capture_output=True,timeout=120,env={'LC_ALL':'C','PATH':'/usr/sbin:/usr/bin:/sbin:/bin'})
        if (result.returncode==0)!=ok:
            raise AssertionError(f'maint {args}: {result.returncode}: {result.stdout}\n{result.stderr}')
        return result.stdout+result.stderr
    assert (root/'etc/patchplan-home-release-trust/release-keys.json').is_file()
    assert sorted(p.name for p in maintdir.iterdir())==sorted(['maint-linux.py','release_verify.py','trust-linux.py',
           'configure-guard-linux.py','uninstall-linux.py','recover-linux.py','upgrade-linux.py'])
    out=maint('status')
    assert 'Installed Home package release '+RELEASE in out and 'verified against the installed manifest' in out
    # Offline repair: no server is reachable from the chroot and no token is used.
    (root/'activated').unlink(missing_ok=True)
    assert 'repair completed offline' in maint('repair')
    assert (root/'activated').exists()
    # A modified maintenance file is detected before the tool acts.
    target=maintdir/'uninstall-linux.py'; original=target.read_bytes()
    target.write_bytes(original+b'\n# tampered')
    assert 'differs from the approved release' in maint('repair',ok=False)
    assert 'differs from the approved release' in maint('--confirm','REMOVE','uninstall',ok=False)
    target.write_bytes(original)
    # Confirmation is required and must match.
    assert 'interactively' in maint('uninstall',ok=False)
    assert 'does not match' in maint('--confirm','yes','uninstall',ok=False)
    assert (config/'runner.json').exists()
    # Upgrade: write the real fixture binaries back (the previous-release branch replaces them).
    (binaries/('patchplan-agent-linux-'+arch)).write_bytes(fixture_agent)
    (binaries/('guard-linux-'+arch)).write_bytes(fixture_guard)
    installed_release=json.loads((config/'manifest.json').read_bytes())['version']
    assert installed_release==RELEASE
    next_release=next_fixture_version(installed_release)
    crash_release=next_fixture_version(next_release)
    nxt=work/'source-next'; shutil.copytree(source,nxt)
    info=json.loads((nxt/'package.json').read_text()); info['agentVersion']=next_release; (nxt/'package.json').write_text(json.dumps(info))
    signed_build(nxt,work/'next',owner); signed_build(nxt,work/'evil',attacker)
    zipname=f'patchplan-home-{next_release}-linux-{arch}.zip'
    shutil.copy(work/'next'/zipname,root/'root/next.zip'); shutil.copy(work/'evil'/zipname,root/'root/evil.zip')
    shutil.copy(work/'packages'/f'patchplan-home-{installed_release}-linux-{arch}.zip',root/'root/older.zip')
    before={p:p.read_bytes() for p in (config/'manifest.json',config/'runner.json',guard/'linux.json',
            root/'usr/local/lib/patchplan-home-agent-go/patchplan-agent')}
    # A server that signs its own package with matching hashes is rejected; nothing runs.
    assert 'signature not from a locally trusted key' in maint('--confirm','UPGRADE','upgrade','--zip','/root/evil.zip',ok=False)
    assert all(p.read_bytes()==b for p,b in before.items())
    assert not any((root/'var/lib/patchplan-home-maint').glob('stage-*'))
    # A correctly signed package with a failing local Guard check leaves everything unchanged.
    write(root,'fail-guard','yes')
    maint('--confirm','UPGRADE','upgrade','--zip','/root/next.zip',ok=False)
    assert all(p.read_bytes()==b for p,b in before.items())
    (root/'fail-guard').unlink()
    assert 'Local runtime upgraded' in maint('--confirm','UPGRADE','upgrade','--zip','/root/next.zip')
    assert json.loads((config/'manifest.json').read_bytes())['version']==next_release
    assert (config/'runner.json').read_bytes()==before[config/'runner.json']
    after={p:p.read_bytes() for p in before}
    for path in ('/root/next.zip','/root/older.zip'):
        assert 'not newer than the installed release' in maint('--confirm','UPGRADE','upgrade','--zip',path,ok=False)
        assert all(p.read_bytes()==b for p,b in after.items())
    print(f'PASS: fixture {installed_release} -> {next_release}; same-version and signed downgrade rejected without mutation')
    assert 'repair completed offline' in maint('repair')
    print('PASS: offline repair, maintenance file tampering, own-key server rejected, failed upgrade unchanged, signed upgrade, no downgrade')
    # H-11 rollback to the locally verified previous release, and only once.
    keep=root/'var/lib/patchplan-home-maint/previous'
    assert (keep/'backup.json').is_file()
    blob=sorted(keep.glob('*.bin'))[0]; original_blob=blob.read_bytes()
    blob.write_bytes(original_blob+b'x')
    assert 'backup file changed' in maint('--confirm','ROLLBACK','rollback',ok=False)
    assert json.loads((config/'manifest.json').read_bytes())['version']==next_release
    blob.write_bytes(original_blob)
    assert 'Rollback completed' in maint('--confirm','ROLLBACK','rollback')
    assert json.loads((config/'manifest.json').read_bytes())['version']==RELEASE
    assert all(p.read_bytes()==b for p,b in before.items()), 'rollback restores the previous release exactly'
    assert 'does not belong' in maint('--confirm','ROLLBACK','rollback',ok=False)
    assert 'Local runtime upgraded' in maint('--confirm','UPGRADE','upgrade','--zip','/root/next.zip')
    # H-11 crash during replacement: marker + flushed backup remain; the agent claims nothing; repair restores.
    crash='''
import json,runpy,sys
U=runpy.run_path('/usr/local/lib/patchplan-home-maint/upgrade-linux.py')
paths=[U['RUNTIME'],U['C']/'manifest.json']
previous, following = sys.argv[1:]
assert json.loads(paths[1].read_bytes())['version']==previous
backup=U['write_backup'](paths,{'from':{'version':previous,'pin':'x'},'to':{'version':following,'pin':'y'},'operation':'upgrade'})
U['atomic'](U['MARKER'],json.dumps({'schema':1,'phase':'replacing','backup':str(backup),'from':{'version':previous},'to':{'version':following}}).encode(),0o600)
U['RUNTIME'].write_bytes(b'half-written')
'''
    runtime=root/'usr/local/lib/patchplan-home-agent-go/patchplan-agent'; good_runtime=runtime.read_bytes()
    result=subprocess.run(['/usr/sbin/chroot',str(root),'/usr/bin/python3','-I','-c',crash,next_release,crash_release],capture_output=True,text=True,timeout=60,env={'LC_ALL':'C','PATH':'/usr/sbin:/usr/bin:/sbin:/bin'})
    assert result.returncode==0,result.stderr
    assert (state/'upgrade.json').exists() and runtime.read_bytes()!=good_runtime
    assert 'needs local recovery' in maint('--confirm','UPGRADE','upgrade','--zip','/root/next.zip',ok=False)
    out=maint('repair')
    assert 'rolled back to the backed-up release' in out and 'repair completed offline' in out
    assert not (state/'upgrade.json').exists() and runtime.read_bytes()==good_runtime
    assert json.loads((config/'manifest.json').read_bytes())['version']==next_release
    print('PASS: locally verified rollback (tampered backup refused, one step only), crash during upgrade recovered by offline repair')
    # Offline removal: an active mutation blocks it; an idle journal is retained as evidence.
    write(root,'var/lib/patchplan-home-agent/pending.json','{"id":"x","phase":"claiming"}')
    write(root,'mutation-active','yes')
    assert 'may still be running' in maint('--confirm','REMOVE','uninstall',ok=False)
    assert (config/'runner.json').exists() and (state/'pending.json').exists()
    (root/'mutation-active').unlink()
    assert 'removed locally' in maint('--confirm','REMOVE','uninstall')
    assert not (config/'runner.json').exists() and not maintdir.exists() and not (root/'usr/local/sbin/patchplan-home-maint').exists()
    assert not (state/'pending.json').exists() and len(list(state.glob('retained-*-pending.json')))==1
    assert (guard/'linux.json').exists() and (root/'etc/patchplan-home-release-trust/release-keys.json').exists()
    print('PASS: offline uninstall refuses during a possible mutation, retains idle job evidence, keeps Guard and trust store')

    # K36: the local tool deletes itself before retiring the exact installed pins.
    # Reinstall the same signed package from a verified protected fixture directory.
    stage=root/'root/next-package';stage.mkdir(mode=0o700)
    with zipfile.ZipFile(root/'root/next.zip') as archive:
        for name in archive.namelist():write(root,'root/next-package/'+name,archive.read(name))
    def enroll(mode,profile):
        data=mode+' '+profile+'\n'+('home-'+'a'*64)+'\n'
        r=subprocess.run(['/usr/sbin/chroot',str(root),'/bin/bash','/root/next-package/setup.sh',
                          mode,'https://home.test',profile],input=data,text=True,capture_output=True,timeout=60,
                         env=dict(os.environ,LC_ALL='C',PATCHPLAN_HOME_TRUST_KEY=owner['PATCHPLAN_RELEASE_PUBKEY']))
        assert r.returncode==0 and 'Home setup completed' in r.stdout,r.stdout+r.stderr
    enroll('--clean','full')
    (guard/'linux/used-k36').mkdir()
    guard_exe=root/'usr/local/libexec/patchplan-home-guard'
    trust=root/'etc/patchplan-home-release-trust/release-keys.json'
    lock=root/'run/patchplan-home-setup.lock'
    original={p:p.read_bytes() for p in (config/'manifest.json',config/'approval.json',guard/'linux.json',trust,guard_exe)}
    assert 'does not match' in maint('--confirm','REMOVE','uninstall','--full',ok=False)
    assert (config/'runner.json').exists()
    conflict=guard.with_name(guard.name+'.retired')
    conflict.mkdir(mode=0o700)
    assert 'Conflicting Home recovery paths' in maint('--confirm','FULL','uninstall','--full',ok=False)
    assert (config/'runner.json').exists()
    direct=subprocess.run(['/usr/sbin/chroot',str(root),'/bin/bash','/root/next-package/setup.sh','--full-remove'],
                          input='FULL\n',text=True,capture_output=True,timeout=60,env=dict(os.environ,LC_ALL='C'))
    assert direct.returncode!=0 and 'Conflicting Home recovery paths' in direct.stderr,direct.stdout+direct.stderr
    assert (config/'runner.json').exists()
    conflict.rmdir()
    write(root,'var/lib/patchplan-home-agent/upgrade.json','{}')
    assert 'needs local recovery first' in maint('--confirm','FULL','uninstall','--full',ok=False)
    assert (config/'runner.json').exists()
    (state/'upgrade.json').unlink()
    raw_manifest=(config/'manifest.json').read_bytes()
    (config/'manifest.json').write_bytes(raw_manifest+b' ')
    assert 'approval mismatch' in maint('--confirm','FULL','uninstall','--full',ok=False)
    assert (config/'runner.json').exists()
    (config/'manifest.json').write_bytes(raw_manifest)
    def verify_retirement():
        for path in (config,state,guard,guard_exe):
            retired=path.with_name(path.name+'.retired')
            assert not path.exists() and retired.exists(),path
        for path in (config/'manifest.json',config/'approval.json',guard/'linux.json'):
            parent=path.parent
            assert (parent.with_name(parent.name+'.retired')/path.name).read_bytes()==original[path]
        assert guard_exe.with_name(guard_exe.name+'.retired').read_bytes()==original[guard_exe]
        assert trust.read_bytes()==original[trust]
        assert not (config.with_name(config.name+'.retired')/'runner.json').exists()
        assert (guard.with_name(guard.name+'.retired')/'linux/used-k36').is_dir()
        assert not maintdir.exists() and not (root/'usr/local/sbin/patchplan-home-maint').exists()
        assert not (root/'etc/systemd/system/patchplan-home-agent-go.timer').exists()
        assert not any((root/'var/lib/patchplan-home-maint').glob('bundle-*'))
    # The previously untested CLI path must complete, not merely remove the runtime.
    out=maint('--confirm','FULL','uninstall','--full')
    assert 'Active Home pins retired' in out and 'Home agent removed locally' in out
    verify_retirement()
    print('PASS: K36 local full removal via CLI retires exact pins and preserves protected history')
    # Serialise with the same setup lock before any removal. Refusal must be non-destructive.
    enroll('--recover','full')
    assert (guard/'linux/used-k36').is_dir()
    assert json.loads((config/'runner.json').read_bytes())['allowPatchAll']
    with lock.open('r+b') as handle:
        fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
        assert 'Another Home setup' in maint('--confirm','FULL','uninstall','--full',ok=False)
        assert 'Another Home setup' in maint('repair',ok=False)
        assert 'Another Home setup' in maint('--confirm','ROLLBACK','rollback',ok=False)
        assert (config/'runner.json').exists() and (root/'usr/local/sbin/patchplan-home-maint').exists()
    # Actual interactive menu with a pseudo-terminal; respond only after each prompt.
    # It runs the same installed wrapper and its child process; not a mocked dispatch.
    master,slave=pty.openpty()
    process=subprocess.Popen(['/usr/sbin/chroot',str(root),'/usr/local/sbin/patchplan-home-maint','menu'],
                             stdin=slave,stdout=slave,stderr=slave,
                             env={'LC_ALL':'C','PATH':'/usr/sbin:/usr/bin:/sbin:/bin'},close_fds=True)
    os.close(slave)
    output=bytearray(); sent=0; deadline=time.monotonic()+90
    prompts=[(b'Select: ',b'9\n'),(b'Type FULL to remove the agent and retire its release pins: ',b'FULL\n')]
    try:
        while time.monotonic()<deadline:
            ready,_,_=select.select([master],[],[],0.5)
            if ready:
                try:chunk=os.read(master,65536)
                except OSError as exc:
                    if exc.errno==errno.EIO:break
                    raise
                if not chunk:break
                output.extend(chunk)
                if sent<len(prompts) and prompts[sent][0] in output:
                    os.write(master,prompts[sent][1]);sent+=1
            elif process.poll() is not None:break
        assert sent==2 and process.wait(timeout=5)==0,output.decode(errors='replace')
    finally:
        if process.poll() is None:process.kill();process.wait()
        os.close(master)
    assert b'Active Home pins retired' in output and b'Home agent removed locally' in output,output.decode(errors='replace')
    assert b'Operation did not complete' not in output
    verify_retirement()
    enroll('--clean','inventory')
    settings=json.loads((config/'runner.json').read_bytes())
    assert settings['profile']=='inventory' and not any(settings[k] for k in ('allowPatch','allowPatchAll','allowReboot'))
    assert (guard.with_name(guard.name+'.retired')/'linux/used-k36').is_dir()
    assert trust.read_bytes()==original[trust]
    print('PASS: K36 actual menu full removal, setup lock, recover and clean inventory re-enrollment')

if __name__=='__main__':
    if os.geteuid()!=0:
        raise SystemExit('Run in an isolated Linux user namespace: unshare -Ur python3 '+__file__)
    with tempfile.TemporaryDirectory(prefix='home-setup-test-') as name:
        run_suite(Path(name))
