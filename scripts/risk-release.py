"""Which acceptance evidence a change invalidates. Git objects and artifact hashes are authoritative.

release/risk-policy.json maps every path to a component and the platform families it can affect;
an unknown path affects all of them. The digest of everything that can affect a family decides:
equal digest at the evidence commit and at the release commit - the original signed document may be
reused; anything else - run the platform again. A plan never approves a release. Only the full gate
accepts existing signed evidence, and only if the signed packages are byte-identical as well.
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
POLICY = json.loads((ROOT / 'release/risk-policy.json').read_text())
FAMILIES = ('linux', 'windows', 'server')
SENTINELS = POLICY['sentinels']
MAX_AGE = dt.timedelta(days=POLICY['maxAgeDays'])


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


def component(path):
    for c in POLICY['components']:
        if any(re.fullmatch(p, path) for p in c['paths']):
            return c
    return {'id': 'unknown', 'families': list(FAMILIES)}


def affected(c):
    return tuple(c['families']) + tuple(f + '-sentinel' for f in c.get('sentinels', []))


def content(repo, commit, path, blob_id):
    """The bytes that count. Two files change in every release without changing what was tested."""
    if path in ('package.json', 'package-lock.json'):
        doc = json.loads(blob(repo, commit, path))
        doc.pop('version', None)  # the server version; dependencies and every other version count
        if path == 'package-lock.json':
            doc['packages'][''].pop('version', None)
        return json.dumps(doc, sort_keys=True)
    if path == 'Dockerfile':
        # Only digest-pinned images of the same family may move. Commands, stages, COPY paths and
        # every other build input remain part of the digest.
        raw = blob(repo, commit, path).decode()
        for pattern, name in ((r'node:26\.\d+\.\d+-alpine3\.\d+', 'node'), (r'ghcr\.io/aquasecurity/trivy:\d+\.\d+\.\d+', 'trivy')):
            raw = re.sub(r'^FROM ' + pattern + r'@sha256:[a-f0-9]{64}(?= |$)', 'FROM ' + name, raw, flags=re.M)
        return raw
    return blob_id


def base_images(text):
    return ' '.join(sorted(re.findall(r'^FROM ((?:node|ghcr\.io/aquasecurity/trivy):\S+)', text, re.M)))


def tree(repo, commit):
    """{path: (component, families, identity, blob)} for every tracked file of a commit."""
    result = {}
    for row in git(repo, 'ls-tree', '-r', '-z', '--full-tree', commit).split(b'\0')[:-1]:
        header, raw = row.split(b'\t', 1)
        mode, _, blob_id = header.decode('ascii').split()
        path = raw.decode('utf-8', 'surrogateescape')
        c = component(path) if mode in ('100644', '100755') else {'id': 'unknown', 'families': list(FAMILIES)}
        result[path] = (c['id'], affected(c), mode + ' ' + content(repo, commit, path, blob_id), blob_id)
    return result


def digest(files, family):
    rows = sorted((path, identity) for path, (_, families, identity, _) in files.items() if family in families)
    return hashlib.sha256(json.dumps(rows).encode()).hexdigest()


def classify(repo, old, new):
    """Component names and counts only; no path or file content in diagnostics."""
    full = {'risk': 'full', 'components': ['unknown-history'], 'families': list(FAMILIES), 'sentinels': list(SENTINELS), 'changed': None}
    if not ancestor(repo, old, new):
        return full
    try:
        a, b = tree(repo, old), tree(repo, new)
        # The Node and Trivy releases of the image are part of the running server (see content()).
        for files, commit in ((a, old), (b, new)):
            if 'Dockerfile' in files:
                files['Dockerfile#runtime'] = ('server-runtime', ('server', 'linux-sentinel', 'windows-sentinel'), base_images(blob(repo, commit, 'Dockerfile').decode()), None)
        changed = [path for path in {*a, *b} if a.get(path) != b.get(path)]
        # The server image is built and verified for every release; it is never reused.
        families = [f for f in FAMILIES if f == 'server' or digest(a, f) != digest(b, f)]
        sentinels = [f for f in SENTINELS if f in families or digest(a, f + '-sentinel') != digest(b, f + '-sentinel')]
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError):
        return full
    names = sorted({(b.get(path) or a[path])[0] for path in changed})
    risk = 'full' if set(families) == set(FAMILIES) else 'documentation' if set(names) <= {'documentation'} else 'targeted'
    return {'risk': risk, 'components': names, 'families': families, 'sentinels': sentinels, 'changed': len([p for p in changed if '#' not in p])}


def eligible(change, platform):
    family = platform['family']
    return (family in SENTINELS and family not in change['families']
            and not (family in change['sentinels'] and platform['id'] == SENTINELS[family]))


def reused_release(doc, platform, expected, index_sha, now, repo=ROOT):
    """Return original binding for a directly signed native document, or raise.
    The existing gate still verifies the signature, all required cases, actual new
    artifact hashes, log hashes, platform and source. No derived PASS documents.
    """
    prior=doc['release']
    old,new=prior['gitCommit'],expected['gitCommit']
    if not eligible(classify(repo,old,new),platform):
        raise ValueError('Changes require fresh platform evidence')
    start=dt.datetime.fromisoformat(doc['startedAt'].replace('Z','+00:00'))
    end=dt.datetime.fromisoformat(doc['finishedAt'].replace('Z','+00:00'))
    if not now-MAX_AGE <= start <= end <= now+dt.timedelta(minutes=5):
        raise ValueError('Prior observation outside reuse period')
    previous=json.loads(blob(repo,old,'package.json'))
    required={'serverVersion':previous['version'],'agentVersion':previous['agentVersion'],
              'guardVersion':previous['components']['guard'],'apiVersion':previous['components']['api'],
              'gitCommit':old,'dockerfileSha256':hashlib.sha256(blob(repo,old,'Dockerfile')).hexdigest(),
              'releaseIndexSha256':prior['releaseIndexSha256'],'candidateManifestDigest':prior['candidateManifestDigest']}
    if (not re.fullmatch(r'[a-f0-9]{64}', required['releaseIndexSha256']) or not re.fullmatch(r'sha256:[a-f0-9]{64}', required['candidateManifestDigest']) or prior!=required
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
        reuse=eligible(change,p)
        rows.append(dict(platform=p['id'],tests=len(p['tests']),action='verify-prior-evidence-or-run' if reuse else 'run-current',
                         reason='nothing that can affect it changed; the gate still requires identical signed packages' if reuse
                         else 'server image is never reused' if p['family']=='server' else 'first platform of its family to meet the changed server' if p['family'] not in change['families'] else 'affected by the change'))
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
