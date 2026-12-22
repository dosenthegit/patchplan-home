"""Locally authorized Home upgrade and rollback. Never changes registration or policy rights.

3.3.0 (H-11): the replacement is transactional across interruptions.
  1. Every file that will change is copied to a private backup directory with its SHA-256 and
     mode, and flushed, before anything is replaced.
  2. A phase marker (/var/lib/patchplan-home-agent/upgrade.json) is written. While it exists
     the agent claims no jobs (UPGRADE_INCOMPLETE) and inventory continues.
  3. Files are replaced atomically and verified (manifest, runtime and Guard hashes, Guard check).
  4. On success the marker is removed and the backup becomes the single locally verified
     previous release. On an error the backup is restored at once. After a crash or power loss
     the marker remains and `patchplan-home-maint repair` restores the backup (--recover). setup.sh
     --upgrade and --resume of a verified package run the same recovery first.
  Rollback (--rollback) restores the previous release only if every backed-up file still has
  its recorded hash and the previous manifest is the one that was locally approved.
"""
import fcntl
import hashlib
import json
import os
import platform
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE=Path(__file__).resolve().parent
G=runpy.run_path(str(HERE/'configure-guard-linux.py'))
C,S,B,GUARD,RUNTIME=(G[x] for x in ('CONFIG','STATE','BASE','GUARD','RUNTIME'))
protected,read,require=G['protected'],G['read'],G['require']
MARKER=S/'upgrade.json'
WORK=Path('/var/lib/patchplan-home-maint')
PREVIOUS=WORK/'previous'
MAINT=Path('/usr/local/lib/patchplan-home-maint')
SBIN=Path('/usr/local/sbin/patchplan-home-maint')
TEMP='.patchplan-new-'

def sha(data):return hashlib.sha256(data).hexdigest()
def version(s):return tuple(int(x) for x in s.split('.'))
def run(*cmd):subprocess.run(cmd,check=True,timeout=60)
def active(*cmd):return subprocess.run(cmd,capture_output=True,timeout=60).returncode==0
def fsync_dir(path):
    fd=os.open(path,os.O_DIRECTORY|os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)
def atomic(path,data,mode):
    with tempfile.NamedTemporaryFile(dir=path.parent,prefix=TEMP,delete=False) as f:
        temp=Path(f.name)
        try:
            os.fchmod(f.fileno(),mode)
            f.write(data);f.flush();os.fsync(f.fileno())
            os.replace(temp,path)
            fsync_dir(path.parent)
        finally:temp.unlink(missing_ok=True)
# Kept here, not imported: during an interrupted upgrade or rollback the installed copy of
# configure-guard-linux.py may belong to the other release.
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
def private_dir(path):
    if not os.path.lexists(path):path.mkdir(mode=0o700)
    protected(path,directory=True,private=True)

# --- installed state ---------------------------------------------------------------------------
def installed_state():
    for d in (C,S):protected(d,directory=True,private=True)
    for f in (GUARD,RUNTIME):protected(f)
    cfg=json.loads(read(C/'runner.json',65536))
    raw=read(C/'manifest.json')
    manifest=json.loads(raw)
    pin=G['verify_manifest'](raw,json.loads(read(C/'approval.json')),sha(RUNTIME.read_bytes()),{'x86_64':'amd64','aarch64':'arm64'}.get(platform.machine()))
    G['validate_installed'](cfg,manifest)
    require(sha(GUARD.read_bytes())==manifest['files']['patchplan-guard'],'Installed Guard hash mismatch')
    return cfg,raw,manifest,pin

def policy_state(cfg,raw,pin):
    """Returns (policy, base directory) of the Guard policy that pins this release, if any."""
    if cfg['profile']!='inventory':
        protected(B,directory=True,private=True)
        policy=json.loads(read(B/'linux.json'))
        require(policy.get('manifestSHA256')==pin and read(B/'linux.manifest.json')==raw,'Guard pin mismatch')
        require(G['local_policy'](cfg,pin,None,None,old=policy)==policy,'Existing Guard policy needs review')
        protected(B/'linux',directory=True,private=True)
        G['check_guard'](cfg['profile'])
        return policy,B
    require(not os.path.lexists(B) and all(cfg.get(k) is False for k in ('allowPatch','allowPatchAll','allowReboot')),'Inventory policy mismatch')
    dormant=B.with_name(B.name+'.retired')
    if os.path.lexists(dormant):
        protected(dormant,directory=True,private=True)
        protected(dormant/'linux',directory=True,private=True)
        policy=json.loads(read(dormant/'linux.json'))
        require(policy.get('manifestSHA256')==pin and read(dormant/'linux.manifest.json')==raw and
                policy.get('profile')=='managed' and all(policy.get(k) is False for k in ('allowPatch','allowPatchAll','allowReboot'))
                and G['local_policy'](policy,pin,None,None,old=policy)==policy,'Invalid retired Inventory state')
        return policy,dormant
    return None,None

def release_paths(cfg,target):
    """Installed location of every release file, by manifest name."""
    mapping={'patchplan-agent-'+target:RUNTIME,'patchplan-guard':GUARD,
             'check-runtime.py':C/'check-runtime.py','manifest.json':C/'manifest.json','approval.json':C/'approval.json'}
    for name in G['MAINT_FILES']:mapping[name]=MAINT/name
    mapping['patchplan-home-maint']=SBIN
    if cfg['init']=='systemd':
        for ext in ('timer','service'):
            n='patchplan-home-agent-go.'+ext;mapping[n]=Path('/etc/systemd/system')/n
    else:
        mapping['patchplan-home-agent-go.openrc']=Path('/etc/init.d/patchplan-home-agent-go')
    return mapping

def default_mode(path):
    if path==SBIN or path==GUARD or path==RUNTIME or str(path).startswith('/etc/init.d/'):return 0o755
    if path.parent==MAINT or str(path).startswith('/etc/systemd/'):return 0o644
    return 0o600

# --- transactional apply -------------------------------------------------------------------------
def remove_temporary(paths):
    for parent in {p.parent for p in paths}|{S}:
        for item in parent.glob(TEMP+'*') if os.path.lexists(parent) else ():
            if stat.S_ISREG(item.lstat().st_mode):item.unlink()

def remove_leftovers(paths):
    """Called under both locks without an open transaction: temporary files and backups of a
    transaction that a power loss ended before its marker was written or after it was removed."""
    remove_temporary(paths)
    for item in WORK.glob('upgrade-*') if os.path.lexists(WORK) else ():
        protected(item,directory=True,private=True)
        shutil.rmtree(item)

def archive_backup(backup):
    if os.path.lexists(PREVIOUS):shutil.rmtree(PREVIOUS)
    os.rename(backup,PREVIOUS);fsync_dir(WORK)

def keep_rollback(pin):
    """Finish an archive step that a power loss or an error interrupted. A closed transaction whose
    result is the installed release (pin) left its complete backup under its working name: that is
    the previous release. Called under both locks without an open transaction."""
    if os.path.lexists(MARKER) or not os.path.lexists(WORK):return
    found=[]
    for item in WORK.glob('upgrade-*'):
        try:doc,_=load_backup(item)
        except (OSError,ValueError,KeyError,TypeError):continue  # never completed: an ordinary leftover
        if doc.get('to',{}).get('pin')==pin and doc.get('operation') in ('upgrade','rollback'):found.append((doc.get('created',0),item))
    if found:
        archive_backup(max(found)[1])
        print('PPH_UPGRADE: the previous release was kept for rollback; an interruption had left that step open.')

def write_backup(changes,meta,created=()):
    """Copy every path that will change (or record that it did not exist) and flush it."""
    private_dir(WORK)
    backup=WORK/('upgrade-'+time.strftime('%Y%m%dT%H%M%SZ',time.gmtime())+'-'+os.urandom(4).hex())
    backup.mkdir(mode=0o700)
    records=[]
    for i,path in enumerate(changes):
        if os.path.lexists(path):
            protected(path)
            data=path.read_bytes()
            blob=backup/('%03d.bin'%i)
            fd=os.open(blob,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
            records.append(dict(path=str(path),existed=True,sha256=sha(data),mode=stat.S_IMODE(path.stat().st_mode),blob=blob.name))
        else:
            records.append(dict(path=str(path),existed=False))
    doc=dict(schema=1,created=int(time.time()*1000),createdDirs=[str(d) for d in created],files=records,**meta)
    fd=os.open(backup/'backup.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(json.dumps(doc,sort_keys=True).encode());f.flush();os.fsync(f.fileno())
    fsync_dir(backup);fsync_dir(WORK)
    return backup

def load_backup(backup):
    protected(backup,directory=True,private=True)
    doc=json.loads(read(backup/'backup.json',1<<20))
    require(doc.get('schema')==1 and isinstance(doc.get('files'),list),'Invalid upgrade backup')
    restore={}
    for r in doc['files']:
        path=Path(r['path'])
        require(path.is_absolute() and '..' not in path.parts,'Invalid path in upgrade backup')
        if r['existed']:
            data=read(backup/r['blob'],256<<20)
            require(sha(data)==r['sha256'],'Upgrade backup file changed: '+r['path'])
            restore[path]=(data,r['mode'])
        else:
            restore[path]=(None,0)
    return doc,restore

def restore_files(restore,created_dirs=()):
    for path,(data,mode) in restore.items():
        if data is None:path.unlink(missing_ok=True)
        else:
            if not os.path.lexists(path.parent):path.parent.mkdir(mode=0o755,parents=True)
            atomic(path,data,mode)
    for d in sorted(created_dirs,key=lambda p:len(str(p)),reverse=True):
        if os.path.lexists(d) and d.is_dir() and not any(d.iterdir()):d.rmdir()

def apply_changes(replacement,meta,verify,systemd):
    """replacement: {path: (bytes or None for delete, mode)}. Crash-safe via backup + marker."""
    require(not os.path.lexists(MARKER),'An interrupted upgrade needs local recovery first: patchplan-home-maint repair (or bash setup.sh --resume from a verified package)')
    keep_rollback(meta['from']['pin'])
    remove_leftovers(replacement)
    created=[d for d in {p.parent for p in replacement} if not os.path.lexists(d)]
    backup=write_backup(list(replacement),meta,created)
    atomic(MARKER,json.dumps(dict(schema=1,phase='replacing',backup=str(backup),started=int(time.time()*1000),**meta),sort_keys=True).encode(),0o600)
    try:
        for d in sorted(created,key=lambda p:len(str(p))):d.mkdir(mode=0o755,parents=True)
        for path,(data,mode) in replacement.items():
            if data is None:path.unlink(missing_ok=True)
            else:atomic(path,data,mode)
        if systemd:run('systemctl','daemon-reload')
        verify()
    except BaseException:
        try:
            _,restore=load_backup(backup)
            restore_files(restore,created)
            if systemd:run('systemctl','daemon-reload')
            MARKER.unlink();fsync_dir(S)
            shutil.rmtree(backup)
        except BaseException:
            print('Rollback incomplete; the agent stays stopped and claims no jobs. Run patchplan-home-maint repair.',file=sys.stderr)
        raise
    # The new release is verified: close the transaction before the backup leaves the path the
    # marker names. A power loss in between can only lose the optional rollback copy; the reverse
    # order left a marker without a backup, which repair could neither restore nor finish.
    MARKER.unlink();fsync_dir(S)
    # The previous release stays available for a locally verified rollback.
    try:
        archive_backup(backup)
    except OSError as exc:
        # The new release is verified and active. The backup stays; repair, rollback and the next
        # upgrade try again, and status shows until then that no copy is ready.
        print('PPH_ROLLBACK_UNAVAILABLE: the previous release could not be kept for rollback:',exc.strerror+'. Correct the cause and run patchplan-home-maint repair.',file=sys.stderr)
        return False
    return True

def recover_interrupted(systemd):
    """After a crash during replacement: restore the backup recorded in the marker."""
    if not os.path.lexists(MARKER):
        print('No interrupted upgrade.');return False
    marker=json.loads(read(MARKER,65536))
    require(marker.get('schema')==1 and marker.get('phase')=='replacing','Unknown upgrade marker; local review required')
    backup=Path(marker['backup'])
    require(backup.parent==WORK and backup.name.startswith('upgrade-'),'Unexpected upgrade backup location')
    if not os.path.lexists(backup):
        # Earlier 3.3.0 candidates moved the backup of an already verified release before they
        # removed the marker. Finish only if the complete installed release verifies as the new one.
        cfg,raw,_,pin=installed_state()
        require(pin==marker.get('to',{}).get('pin'),'The upgrade backup is missing and the installed release is not the new one; local review required')
        policy_state(cfg,raw,pin)
        MARKER.unlink();fsync_dir(S)
        print('PPH_UPGRADE: the installed release',marker['to'].get('version'),'is complete and verified; the open transaction was closed.')
        return True
    doc,restore=load_backup(backup)
    remove_temporary(restore)  # first, so that a directory the upgrade created can be removed again
    restore_files(restore,[Path(d) for d in doc.get('createdDirs',[])])
    if systemd:run('systemctl','daemon-reload')
    MARKER.unlink();fsync_dir(S)
    remove_leftovers(restore)
    print('PPH_UPGRADE: interrupted upgrade from',marker.get('from',{}).get('version'),'to',marker.get('to',{}).get('version'),'rolled back to the backed-up release.')
    return True

# --- scheduler pause -------------------------------------------------------------------------------
def with_paused_agent(cfg,body):
    """Stop only the polling scheduler, never a package transaction; run body under the state lock."""
    systemd=cfg['init']=='systemd'
    was_active=active('systemctl','is-active','--quiet','patchplan-home-agent-go.timer') if systemd else active('rc-service','patchplan-home-agent-go','status')
    success=False;paused=False
    try:
        if systemd:
            run('systemctl','stop','patchplan-home-agent-go.timer');paused=True
            idle=lambda:subprocess.check_output(['systemctl','show','patchplan-home-agent-go.service','--property=ActiveState','--value'],text=True,timeout=60).strip() in ('inactive','failed')
            for _ in range(180):
                if idle():break
                time.sleep(1)
            require(idle(),'Agent is active; retry when idle')
        with os.fdopen(os.open(S/'lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600),'r+b') as lock:
            protected(S/'lock',private=True);lock_state(lock)
            G['recovery_phase'](S)
            if not systemd and was_active:
                run('rc-service','patchplan-home-agent-go','stop');paused=True
            result=body(systemd)
            success=True
            return result
    finally:
        # On success setup/maint re-activates after the final checks; on failure resume as before,
        # unless an interrupted upgrade marker remains (the agent then claims nothing anyway).
        if paused and was_active and not success and not os.path.lexists(MARKER):
            run('systemctl','start','patchplan-home-agent-go.timer') if systemd else run('rc-service','patchplan-home-agent-go','start')

# --- operations --------------------------------------------------------------------------------------
def upgrade():
    cfg,oldraw,old,oldpin=installed_state()
    newraw=(HERE/'manifest.json').read_bytes();new=json.loads(newraw);newpin=sha(newraw)
    require(version(new['version'])>version(old['version']),'Only a newer independently verified build can replace this agent. Use Repair for the current version.')
    require(new['target']==old['target'] and new['profile']=='home','Wrong upgrade target')
    policy,policy_base=policy_state(cfg,oldraw,oldpin)
    mapping=release_paths(cfg,new['target'])
    replacement={}
    for name,path in mapping.items():
        mode=stat.S_IMODE(path.lstat().st_mode) if os.path.lexists(path) else default_mode(path)
        if os.path.lexists(path):protected(path)
        replacement[path]=((HERE/name).read_bytes(),mode)
    if policy is not None:
        replacement[policy_base/'linux.manifest.json']=(newraw,0o600)
        replacement[policy_base/'linux.json']=(json.dumps(dict(policy,manifestSHA256=newpin),separators=(',',':')).encode(),0o600)
    def verify():
        G['validate_installed'](cfg,new)
        require(sha(RUNTIME.read_bytes())==new['files']['patchplan-agent-'+new['target']] and sha(GUARD.read_bytes())==new['files']['patchplan-guard'],'New runtime hash mismatch')
        if cfg['profile']!='inventory':G['check_guard'](cfg['profile'])
    meta={'from':dict(version=old['version'],pin=oldpin),'to':dict(version=new['version'],pin=newpin),'operation':'upgrade'}
    kept=with_paused_agent(cfg,lambda systemd:apply_changes(replacement,meta,verify,systemd))
    print('Local runtime upgraded. Credentials, policy, identity and replay state retained.',
          'Previous release kept for rollback.' if kept else 'WARNING: no previous release is ready for rollback yet; see the message above.')

def rollback():
    """Restore the locally verified previous release kept by the last upgrade."""
    cfg,raw,current,pin=installed_state()
    with_paused_agent(cfg,lambda systemd:keep_rollback(pin))
    require(os.path.lexists(PREVIOUS),'No previous release is kept on this host.')
    doc,restore=load_backup(PREVIOUS)
    require(doc.get('operation')=='upgrade' and doc.get('to',{}).get('pin')==pin,'The kept release does not belong to the installed upgrade; rollback refused.')
    by_path={Path(r['path']):r for r in doc['files']}
    old_raw=restore.get(C/'manifest.json',(None,0))[0]; old_approval=restore.get(C/'approval.json',(None,0))[0]
    require(old_raw is not None and old_approval is not None,'The kept release is incomplete')
    old=json.loads(old_raw); approval=json.loads(old_approval)
    require(all(name in old.get('files',{}) for name in G['MAINT_FILES']),'The kept release has no local maintenance tool; rollback refused.')
    require(sha(old_raw)==approval.get('ManifestSHA256')==doc['from']['pin'] and old.get('version')==approval.get('Version')==doc['from']['version'] and
            old.get('target')==current['target'] and old.get('profile')=='home' and version(old['version'])<version(current['version']),
            'The kept release is not the locally approved previous version')
    mapping=release_paths(cfg,old['target'])
    for name,path in mapping.items():
        rec=by_path.get(path)
        if name in old['files']:
            require(rec is not None and rec['existed'] and rec['sha256']==old['files'][name],'Kept file differs from the previous approved release: '+name)
    policy,policy_base=policy_state(cfg,raw,pin)
    if policy is not None:
        require(policy_base/'linux.json' in restore and policy_base/'linux.manifest.json' in restore and restore[policy_base/'linux.manifest.json'][0]==old_raw,'Kept Guard pin is incomplete')
        restored=json.loads(restore[policy_base/'linux.json'][0])
        # A rollback never changes local permissions: only the pin returns to the previous release.
        require(dict(restored,manifestSHA256=pin)==policy and restored.get('manifestSHA256')==doc['from']['pin'],'Kept Guard policy differs from the current permissions; local review required')
    def verify():
        G['validate_installed'](cfg,old)
        require(sha(RUNTIME.read_bytes())==old['files']['patchplan-agent-'+old['target']] and sha(GUARD.read_bytes())==old['files']['patchplan-guard'],'Rolled-back runtime hash mismatch')
        if cfg['profile']!='inventory':G['check_guard'](cfg['profile'])
    meta={'from':dict(version=current['version'],pin=pin),'to':dict(version=old['version'],pin=doc['from']['pin']),'operation':'rollback'}
    with_paused_agent(cfg,lambda systemd:apply_changes(restore,meta,verify,systemd))
    print('Rolled back to the locally verified release',old['version']+'. Credentials, policy, identity and replay state retained.')

def recovery_idle():
    """The agent's own rules, as before every other local change. The runtime is complete at any moment
    of an interrupted upgrade (it is replaced by rename). A damaged journal or hold is kept as it is
    and does not stop the restoration of the program files."""
    if not os.path.lexists(RUNTIME):return
    protected(RUNTIME)
    try:result=subprocess.run([str(RUNTIME),'--maintenance-check','--lock-held'],capture_output=True,text=True,timeout=60,env={'LC_ALL':'C','PATH':'/usr/sbin:/usr/bin:/sbin:/bin'},cwd='/')
    except OSError:
        # Damaged by the crash. The upgrade began only after this check had passed, and a program that
        # cannot start has started no job and requested no restart since.
        require(os.path.lexists(MARKER),'The installed agent cannot be started; local review required')
        return
    try:reason=json.loads(result.stdout.strip().splitlines()[-1]).get('reason','unknown')
    except (ValueError,IndexError,AttributeError):reason='no answer from the agent'
    require(result.returncode in (0,5),'A package operation or a requested restart may still be open: %s. Never kill it. No changes made.'%reason)

def recover():
    cfg=json.loads(read(C/'runner.json',65536))
    with os.fdopen(os.open(S/'lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600),'r+b') as lock:
        protected(S/'lock',private=True);lock_state(lock)
        recovery_idle()
        if os.path.lexists(MARKER):recover_interrupted(cfg['init']=='systemd')
        keep_rollback(installed_state()[3])

def rollback_state():
    """One line for status. Reads only."""
    pin=installed_state()[3]
    try:
        doc,_=load_backup(PREVIOUS)
        if doc.get('operation')=='upgrade' and doc.get('to',{}).get('pin')==pin:
            print('Rollback: release',doc['from']['version'],'is kept and verified');return
    except (OSError,ValueError,KeyError,TypeError):pass
    waiting=any(WORK.glob('upgrade-*')) if os.path.lexists(WORK) else False
    print('Rollback: PPH_ROLLBACK_UNAVAILABLE - the copy of the previous release is not in place. Run patchplan-home-maint repair.' if waiting else 'Rollback: no previous release is kept on this host')

def main():
    require(os.geteuid()==0,'Root required')
    os.umask(0o077)
    arg=sys.argv[1:]
    if arg==['--recover']:return recover()
    if arg==['--rollback']:return rollback()
    if arg==['--rollback-state']:return rollback_state()
    require(not arg,'Usage: upgrade-linux.py [--recover|--rollback|--rollback-state]')
    if os.path.lexists(MARKER):
        raise ValueError('An interrupted upgrade needs local recovery first: patchplan-home-maint repair (or bash setup.sh --resume from a verified package)')
    upgrade()

if __name__=='__main__':
    try:main()
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError) as e:
        raise SystemExit('Home upgrade stopped: '+str(e))
