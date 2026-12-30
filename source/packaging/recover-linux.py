"""Offline local state transitions. Only called under the Home setup lock."""
import fcntl, hashlib, json, os, platform, runpy, subprocess, sys, uuid
from pathlib import Path
here=Path(__file__).resolve().parent
g=runpy.run_path(str(here/'configure-guard-linux.py'))
C,S,B,E,R=[g[k] for k in ('CONFIG','STATE','BASE','GUARD','RUNTIME')]
read,protected,require,atomic=[g[k] for k in ('read','protected','require','atomic')]
exists=os.path.lexists
def retired(p):return p.with_name(p.name+'.retired')
def sha(b):return hashlib.sha256(b).hexdigest()
def locate(p):
    require(not (exists(p) and exists(retired(p))),'Conflicting Home recovery paths')
    return retired(p) if exists(retired(p)) else p

def main(mode,*args):
    os.umask(0o077)
    require(os.geteuid()==0 and mode in ('--recover','--clean','--retire'),'Invalid recovery operation')
    c,s,b,e=map(locate,(C,S,B,E))
    for path in (c,s):protected(path,directory=True,private=True)
    for path in (c/'runner.json',c/'native.json',s/'pending.json',s/'go-migration.pending',s/'upgrade.json',R.parent,
                 Path('/etc/systemd/system/patchplan-home-agent-go.timer'),Path('/etc/systemd/system/patchplan-home-agent-go.service'),
                 Path('/etc/init.d/patchplan-home-agent-go'),Path('/usr/local/lib/patchplan-home-trust')):
        require(not exists(path),'Active or incomplete deployment: '+str(path))
    locks=[]
    for path in (c/'native.lock',s/'lock'):
        if exists(path):
            protected(path,private=True)
            fd=os.open(path,os.O_RDWR|os.O_NOFOLLOW)
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);locks.append(fd)
    raw=read(c/'manifest.json');m=json.loads(raw)
    pin=sha(raw);a=json.loads(read(c/'approval.json'))
    target={'x86_64':'linux-amd64','aarch64':'linux-arm64'}.get(platform.machine())
    require(target and m['profile']=='home' and m['target']==target and m['schema']=='patchplan-release-v1'
            and pin==a['ManifestSHA256'] and m['version']==a['Version'],'Retained manifest mismatch')
    protected(e)
    require(sha(e.read_bytes())==m['files']['patchplan-guard'] and sha(read(c/'check-runtime.py',1048576))==m['files']['check-runtime.py'],'Retained runtime changed')
    newraw=(here/'manifest.json').read_bytes();new=json.loads(newraw)
    version=lambda v:tuple(map(int,v.split('.')))
    require(version(new['version'])>version(m['version']) or newraw==raw,'Older or conflicting Home build')
    policy=None
    if exists(b):
        for path in (b,b/'linux'):protected(path,directory=True,private=True)
        policy=json.loads(read(b/'linux.json'))
        require(read(b/'linux.manifest.json')==raw and policy['manifestSHA256']==pin and policy['profile']=='managed','Protected policy needs local review')
        require(g['local_policy'](policy,pin,None,None,old=policy)==policy,'Invalid retained policy')
    if mode=='--retire':
        for path in (c,s,e,b):
            if exists(path) and not path.name.endswith('.retired'):path.rename(retired(path))
        print('Active Home pins retired. Protected history retained.')
        return
    server,access=args
    require(server.startswith('https://') and access in ('inventory','managed','full'),'Invalid local selection')
    if mode=='--recover':
        expected='inventory'
        if policy and policy['allowPatch']:
            expected='full' if policy['allowPatchAll'] else 'managed'
            require(policy['allowReboot']==policy['allowPatchAll'],'Custom local permissions require manual review')
        require(access==expected,'Recover requires the previous profile: '+expected+'. Use Clean for an explicit new selection.')
    flags=['--profile','inventory' if access=='inventory' else 'managed']
    if access=='full':flags+=['--allow-patch-all','--allow-reboot']
    moved=[]
    try:
        for path in (c,s,e):
            dest=path.with_name(path.name+'.history-'+uuid.uuid4().hex)
            path.rename(dest);moved.append((path,dest))
        subprocess.run(['bash','install.sh',*flags,server],check=True)
    except BaseException:
        for path,dest in reversed(moved):
            if not exists(path) and not exists(C/'runner.json'):dest.rename(path)
        raise
    if policy:
        if mode=='--clean':
            policy.update(allowPatch=access!='inventory',allowPatchAll=access=='full',allowReboot=access=='full',startUTC=0,endUTC=1440)
        policy['manifestSHA256']=sha(newraw)
        atomic(b/'linux.manifest.json',newraw)
        atomic(b/'linux.json',json.dumps(policy,separators=(',',':')).encode())
        destination=retired(B) if access=='inventory' else B
        if b!=destination:b.rename(destination)
    # Keep protected diagnostics and state, discard the superseded executable.
    moved[-1][1].unlink()

if __name__=='__main__':
    try:main(*sys.argv[1:])
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError) as exc:
        raise SystemExit('Home recovery stopped: '+str(exc))
