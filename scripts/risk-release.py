"""K38 conservative acceptance planning for Home. Git and verified artifact identity are authoritative.
Plans do not approve releases. Only the full gate accepts existing signed evidence.
"""
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
HEX = re.compile(r'[a-f0-9]{40}')
SERVER_ONLY = frozenset(('public/styles.css', 'trivy-central.mjs', 'scripts/build-scanner.sh',
                         'licenses/trivy/NOTICE', 'licenses/trivy/LICENSE'))
# Explicitly reviewed platform-local inputs. Changes to shared code, local
# permission boundaries, build/test policy and unknown paths always require full acceptance.
LINUX_ONLY = frozenset(('agents/go/patchplan-agent-go.timer',))
WINDOWS_ONLY = frozenset(('agents/windows/Inventory.ps1',))
MAX_AGE = dt.timedelta(days=365)


def git(repo, *args):
    return subprocess.check_output(['git', '--no-replace-objects', '-C', str(repo), *args],
                                   stderr=subprocess.PIPE, timeout=60)


def blob(repo, commit, path):
    return git(repo, 'show', commit + ':' + path)


def ancestor(repo, old, new):
    if not all(isinstance(x, str) and HEX.fullmatch(x) for x in (old, new)) or old == new:
        return False
    try:
        # Reject shallow clones: the comparison must have complete ancestry.
        return (git(repo, 'rev-parse', '--is-shallow-repository').strip() == b'false'
                and subprocess.run(['git', '--no-replace-objects', '-C', str(repo),
                                    'merge-base', '--is-ancestor', old, new],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60).returncode == 0
                and git(repo, 'cat-file', '-t', old).strip() == b'commit'
                and git(repo, 'cat-file', '-t', new).strip() == b'commit')
    except (OSError, subprocess.SubprocessError):
        return False


def version_only(repo, old, new, path):
    a,b = (json.loads(blob(repo, c, path)) for c in (old,new))
    before, after = a.pop('version'), b.pop('version')
    if not all(isinstance(v,str) and re.fullmatch(r'\d+\.\d+\.\d+',v) for v in (before,after)):
        return False
    if tuple(map(int, after.split('.'))) < tuple(map(int,before.split('.'))):
        return False
    if path == 'package-lock.json':
        if a['packages'][''].pop('version') != before or b['packages'][''].pop('version') != after:
            return False
    return a == b


def server_base_only(repo, old, new):
    # Only digest-pinned, same-family Node and scanner stages may change here.
    # No new commands, stage names, COPY paths or other build inputs are allowed.
    patterns = (
        (r'^FROM node:26\.\d+\.\d+-alpine3\.\d+@sha256:[a-f0-9]{64}( AS build)?$', r'FROM node:26-alpine@DIGEST\1'),
        (r'^FROM ghcr.io/aquasecurity/trivy:\d+\.\d+\.\d+@sha256:[a-f0-9]{64} AS trivy$', 'FROM scanner-source@DIGEST AS trivy'),
        (r'^FROM golang:\d+\.\d+\.\d+-bookworm@sha256:[a-f0-9]{64} AS patched-scanner$', 'FROM scanner-builder@DIGEST AS patched-scanner'),
    )
    def normalize(commit):
        raw=blob(repo,commit,'Dockerfile').decode('utf-8')
        for pattern,replacement in patterns:
            raw=re.sub(pattern,replacement,raw,flags=re.M)
        return raw
    return normalize(old)==normalize(new)


def classify(repo, old, new):
    """Fixed labels only. No raw changed path or file contents in diagnostics."""
    if not ancestor(repo,old,new):
        return {'risk':'full','groups':['unknown-history'],'changed':None}
    groups=set()
    try:
        # Raw diff disables rename pairing and exposes mode changes, including symlinks.
        fields=git(repo,'diff','--raw','-z','--no-renames','--no-abbrev',old,new,'--').split(b'\0')
        if fields[-1]!=b'' or (len(fields)-1)%2:
            raise ValueError('Malformed diff')
        for header, raw in zip(fields[0:-1:2],fields[1:-1:2]):
            mode0,mode1,_,_,status=header.decode('ascii').lstrip(':').split()
            path=raw.decode('utf-8','strict')
            # Only ordinary file edits/additions/deletions can be scoped.
            if not {mode0,mode1} <= {'000000','100644','100755'} or (mode0!=mode1 and '000000' not in (mode0,mode1)):
                groups.add('unknown');continue
            if re.fullmatch(r'(?:docs/)?[A-Za-z0-9._/-]+\.md',path) and (path.startswith('docs/') or '/' not in path):
                groups.add('documentation')
            elif status=='M' and path in ('package.json','package-lock.json') and version_only(repo,old,new,path):
                groups.add('server')
            elif status=='M' and path=='Dockerfile' and server_base_only(repo,old,new):groups.add('server')
            elif status=='M' and path in SERVER_ONLY:groups.add('server')
            elif status=='M' and path in LINUX_ONLY:groups.add('linux')
            elif status=='M' and path in WINDOWS_ONLY:groups.add('windows')
            else:groups.add('unknown')
    except (OSError, subprocess.SubprocessError, UnicodeError, ValueError, KeyError, TypeError):
        return {'risk':'full','groups':['unknown-history'],'changed':None}
    risk='full' if 'unknown' in groups else 'targeted' if groups-{'documentation'} else 'documentation'
    return {'risk':risk,'groups':sorted(groups),'changed':(len(fields)-1)//2}


def eligible(plan, family):
    return family in ('linux','windows') and plan['risk']!='full' and family not in plan['groups']


def reused_release(doc, platform, expected, index_sha, now, repo=ROOT):
    """Return original binding for a directly signed native document, or raise.
    The existing gate still verifies the signature, all required cases, actual new
    artifact hashes, log hashes, platform and source. No derived PASS documents.
    """
    prior=doc['release']
    old,new=prior['gitCommit'],expected['gitCommit']
    if not eligible(classify(repo,old,new),platform['family']):
        raise ValueError('Changes require fresh platform evidence')
    start=dt.datetime.fromisoformat(doc['startedAt'].replace('Z','+00:00'))
    end=dt.datetime.fromisoformat(doc['finishedAt'].replace('Z','+00:00'))
    if not now-MAX_AGE <= start <= end <= now+dt.timedelta(minutes=5):
        raise ValueError('Prior observation outside reuse period')
    previous=json.loads(blob(repo,old,'package.json'))
    required={'serverVersion':previous['version'],'agentVersion':previous['agentVersion'],
              'guardVersion':previous['components']['guard'],'apiVersion':previous['components']['api'],
              'gitCommit':old,'dockerfileSha256':hashlib.sha256(blob(repo,old,'Dockerfile')).hexdigest(),
              'releaseIndexSha256':prior['releaseIndexSha256']}
    if (not re.fullmatch(r'[a-f0-9]{64}', required['releaseIndexSha256']) or prior!=required
            or any(required[k]!=expected[k] for k in ('agentVersion','guardVersion','apiVersion'))):
        raise ValueError('Prior release identity invalid')
    # A previous document must use the same acceptance requirements and trust roots.
    for path in ('release/acceptance-requirements.json','release/trust-roots.json','release/risk-policy.json'):
        if blob(repo,old,path)!=blob(repo,new,path):
            raise ValueError('Acceptance requirements or trust roots changed')
    return required


def plan(repo, base, current, requirements):
    change=classify(repo,base,current)
    rows=[]
    for p in requirements['platforms']:
        reuse=eligible(change,p['family'])
        rows.append(dict(platform=p['id'],tests=len(p['tests']),action='verify-prior-evidence-or-run' if reuse else 'run-current',
                         reason='unchanged-scope-needs-identical-signed-artifacts' if reuse else 'current-candidate-or-affected-scope'))
    return dict(schema='patchplan-home-risk-plan-v1',base=base,current=current,change=change,
                freshTests=sum(p['tests'] for p in rows if p['action']=='run-current'),
                reusableIfVerified=sum(p['tests'] for p in rows if p['action']!='run-current'),
                platforms=rows,releaseApproved=False)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--base',required=True)
    parser.add_argument('--commit',required=True)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    if not HEX.fullmatch(args.base) or not HEX.fullmatch(args.commit):
        parser.error('Full commit IDs required')
    result=plan(ROOT,args.base,args.commit,json.loads((ROOT/'release/acceptance-requirements.json').read_text()))
    raw=json.dumps(result,indent=2)+'\n'
    if args.output:
        with args.output.open('x') as out:out.write(raw)
    else:print(raw,end='')


if __name__=='__main__':main()
