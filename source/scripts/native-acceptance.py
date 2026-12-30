"""Private lab controller. Run owner-provided, asserting native test commands serially.

A command may control a real disposable VM across reboot or power loss. This
runner has no VM credentials, never provisions a VM, and cannot infer whether a
command really exercised a case. Review its protected harness and logs before
signing. An empty command is pending, never PASS.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
REQ=json.loads((ROOT/'release/acceptance-requirements.json').read_text())
E=runpy.run_path(str(ROOT/'scripts/acceptance-evidence.py'))
NATIVE={p['id']:p for p in REQ['platforms'] if p['family']!='server'}


def insist(ok,message):
    if not ok:raise SystemExit(message)


def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()


def validate_config(config, platform):
    insist(isinstance(config,dict) and set(config)=={'platform','commands'},'Invalid private harness configuration')
    insist(config['platform']==platform and platform in NATIVE,'Wrong platform')
    commands=config['commands']
    insist(isinstance(commands,dict) and set(commands)==set(NATIVE[platform]['tests']),'Exact test IDs required')
    for v in commands.values():
        insist(v is None or (isinstance(v,list) and v and all(isinstance(s,str) and s and '\0' not in s for s in v)),
               'Use null or an argv array')
    return commands


def already_passed(directory, platform, test, commit, tested):
    p=directory/'logs'/platform/(test+'.result.json')
    l=directory/'logs'/platform/(test+'.log')
    if not p.exists() and not l.exists():return False
    insist(p.is_file() and l.is_file() and not p.is_symlink() and not l.is_symlink(),'Incomplete prior attempt')
    data=json.loads(p.read_bytes());lines=l.read_text(errors='replace').splitlines()
    insist(data['id']==test and data['log']==l.relative_to(directory).as_posix() and data['logSha256']==digest(l),'Existing observation differs')
    insist(l.read_bytes().startswith(E['GATE']['observation_header'](commit,platform,test,*tested).encode()),
           'Existing observation belongs to other packages, another release index or another candidate; keep it elsewhere')
    insist(data['result']=='PASS' and 'RESULT PASS' in lines,'Preserve failed attempt privately before rerun')
    try:E['GATE']['observed_guest'](l.read_bytes(),NATIVE[platform])
    except ValueError as exc:raise SystemExit(f'Existing observation of {test}: {exc}')
    return True


def run(args):
    os.umask(0o077)
    # Formal acceptance starts every case from the clean snapshot.
    insist('LAB_REUSE' not in os.environ,'LAB_REUSE is for development only; formal acceptance never reuses an installation')
    platform=args.platform
    commands=validate_config(json.loads(args.config.read_bytes()),platform)
    commit=args.commit
    insist(re.fullmatch(r'[a-f0-9]{40}',commit),'Full commit required')
    insist(subprocess.check_output(['git','-C',str(ROOT),'rev-parse','HEAD'],text=True).strip()==commit,'Wrong commit')
    insist(not subprocess.check_output(['git','-C',str(ROOT),'status','--porcelain','--untracked-files=all']),'Dirty source')
    insist(args.disposable_lab=='isolated-native-vm','Explicit isolated lab acknowledgement required')
    dest=args.dir.resolve();packages=args.packages.resolve()
    insist(ROOT not in dest.parents and dest!=ROOT,'Keep acceptance data outside the repository')
    insist(not (dest/(platform+'.json')).exists() and not (dest/(platform+'.json.sig')).exists(),'Platform already assembled')
    candidate=json.loads(args.candidate.read_bytes())
    insist(candidate['commit']==commit and candidate['releaseApproved'] is False
           and candidate['releaseIndexSha256']==digest(packages/'RELEASE-INDEX.json'),'Candidate or package mismatch')
    key=args.pubkey.read_text().strip()
    roots=json.loads((ROOT/'release/trust-roots.json').read_text())['roots']
    insist(key==roots['production']['publicKey'],'Formal acceptance needs packages signed with the committed production key')
    subprocess.run([sys.executable,'-I',str(ROOT/'scripts/release-gate.py'),str(packages),'--pubkey',key,'--scope','signing'],check=True,capture_output=True)
    tested=E['tested_release'](args,NATIVE[platform])
    env=os.environ.copy()
    # Do not export signing keys or GHCR tokens to owner-provided native commands.
    for k in tuple(env):
        if any(s in k.upper() for s in ('TOKEN','PASSWORD','PRIVATE_KEY','PRODUCTION_KEY','ACCEPTANCE_KEY','LAB_KEY','SECRET')):
            del env[k]
    env.update(PATCHPLAN_TEST_PLATFORM=platform,PATCHPLAN_TEST_COMMIT=commit,
               PATCHPLAN_TEST_FORMAL='1',PATCHPLAN_TEST_PACKAGES=str(packages),PATCHPLAN_TEST_INDEX=tested[0],PATCHPLAN_TEST_MANIFEST=candidate['manifestDigest'])
    failures=missing=0
    for test in NATIVE[platform]['tests']:
        if already_passed(dest,platform,test,commit,tested):print(platform,test,'existing PASS (review required)');continue
        command=commands[test]
        if command is None:
            print(platform,test,'PENDING');missing+=1;continue
        # The controller must keep its own timeouts and guest state. No shell is
        # inserted, and all stdout/stderr is captured privately by the recorder.
        result=subprocess.run([sys.executable,'-I',str(ROOT/'scripts/acceptance-evidence.py'),'record',
            '--dir',str(dest),'--platform',platform,'--test',test,'--commit',commit,
            '--packages',str(packages),'--candidate',str(args.candidate),'--',*command],env=env)
        if result.returncode:
            failures+=1
            print('Stopped after failed case. Inspect private logs and reset the lab.')
            break
    return 1 if failures or missing else 0


def main():
    p=argparse.ArgumentParser()
    sub=p.add_subparsers(dest='operation',required=True)
    t=sub.add_parser('template');t.add_argument('platform',choices=NATIVE)
    a=sub.add_parser('run');a.add_argument('--platform',choices=NATIVE,required=True)
    for k in ('config','dir','packages','candidate','pubkey'):a.add_argument('--'+k,type=Path,required=True)
    a.add_argument('--commit',required=True);a.add_argument('--disposable-lab',required=True)
    args=p.parse_args()
    if args.operation=='template':
        print(json.dumps({'platform':args.platform,'commands':dict.fromkeys(NATIVE[args.platform]['tests'])},indent=2))
        return 0
    return run(args)


if __name__=='__main__':sys.exit(main())
