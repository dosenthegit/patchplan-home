"""What changed since the last published release, which test groups that concerns, and whether the
approved release policy is still the one in use. Git objects are the only source; nothing is judged
by commit messages or free text.

  risk-release.py plan   --commit SHA [--base SHA] [--output FILE]
  risk-release.py policy --revision SHA --commit SHA --repository DIR

plan: a deterministic list. The complete CI runs every group for a released commit, so a plan cannot leave out a test;
the gate calculates the plan again and refuses a release in which a named group has no result.

policy: run it from a checkout of the approved revision, never from the commit that is judged. The
control chain must be the same in the release commit as in the revision that the owner approved: every
file that "protected" in release/risk-policy.json matches (workflows, gate, contract, all tests and
their helpers, signer, package builder and verifiers), every file that no component knows, and every
stage of the Dockerfile that is not listed as product, above all the scanner.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
HEX = re.compile(r'[a-f0-9]{40}')
SCHEMA = 'patchplan-home-risk-plan-v2'
LEDGER = 'release/published-packages.json'
PACKAGE_INPUTS = ('agent-linux', 'agent-windows', 'guard', 'packages-and-signing', 'server-image', 'release-identity')


def policy():
    return json.loads((ROOT / 'release/risk-policy.json').read_text())


def git(repo, *args):
    return subprocess.check_output(['git', '--no-replace-objects', '-C', str(repo), *args], stderr=subprocess.PIPE, timeout=60)


def comparable(repo, old, new):
    """old is the same commit or a real ancestor of new, in a complete clone."""
    if not all(isinstance(x, str) and HEX.fullmatch(x) for x in (old, new)):
        return False
    try:
        return (git(repo, 'rev-parse', '--is-shallow-repository').strip() == b'false'
                and all(git(repo, 'cat-file', '-t', x).strip() == b'commit' for x in (old, new))
                and subprocess.run(['git', '--no-replace-objects', '-C', str(repo), 'merge-base', '--is-ancestor', old, new],
                                   capture_output=True, timeout=60).returncode == 0)
    except (OSError, subprocess.SubprocessError):
        return False


def tree(repo, commit):
    """{path: "mode blob"} of every tracked entry, submodules and links included."""
    result = {}
    for row in git(repo, 'ls-tree', '-r', '-z', '--full-tree', commit).split(b'\0')[:-1]:
        header, raw = row.split(b'\t', 1)
        mode, _, blob = header.decode('ascii').split()
        result[raw.decode('utf-8', 'surrogateescape')] = mode + ' ' + blob
    return result


def components(path, entries, rules):
    """Every matching component. None: unknown, which concerns everything."""
    if any(e and e.split()[0] not in ('100644', '100755') for e in entries):
        return None
    return [c for c in rules['components'] if any(re.fullmatch(p, path) for p in c['paths'])] or None


def base_commit(repo, commit, rules):
    """The commit of the newest published release; before the first one the approved baseline."""
    released = json.loads(git(repo, 'show', commit + ':' + LEDGER))['releases']
    if not released:
        return rules['initialBaseline'], 'first release: compared with the approved baseline; no earlier evidence exists or is needed'
    newest = max(released, key=lambda r: tuple(map(int, r['product'].split('.'))))
    return newest['commit'], 'compared with the published release ' + newest['product']


def plan(repo, commit, base=None, rules=None):
    rules = rules or policy()
    everything = sorted(rules['groups'])
    reason = 'compared with the given commit'
    if base is None:
        try:
            base, reason = base_commit(repo, commit, rules)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
            base, reason = None, 'the published releases cannot be read'
    doc = dict(schema=SCHEMA, base=base, commit=commit, comparison=reason, policySha256=hashlib.sha256(json.dumps(rules, sort_keys=True).encode()).hexdigest(),
               components=['unknown'], groups=everything, changes=None, protectedChanges=None, packageInputsChanged=True, releaseApproved=False)
    if not comparable(repo, base, commit):
        doc['comparison'] = 'no comparable history: every group'
        return doc
    old, new = tree(repo, base), tree(repo, commit)
    changes, names, groups = [], set(), set()
    # A renamed file is a removed and an added one: both names count.
    for path in sorted(p for p in {*old, *new} if old.get(p) != new.get(p)):
        found = components(path, (old.get(path), new.get(path)), rules)
        ids = [c['id'] for c in found] if found else ['unknown']
        names.update(ids)
        groups.update(g for c in found for g in c['groups']) if found else groups.update(everything)
        changes.append(dict(path=path.encode('utf-8', 'surrogateescape').decode('utf-8', 'replace'), before=old.get(path), after=new.get(path), components=ids))
    doc.update(components=sorted(names), groups=sorted(groups), changes=changes, protectedChanges=differences(control_chain(repo, base, rules), control_chain(repo, commit, rules)),
               packageInputsChanged=bool(names & {'unknown', *PACKAGE_INPUTS}))
    return doc


def stages(text, rules):
    """{stage: digest} of a Dockerfile without its product stages. The references of ordinary base images
    are left out, so that such an update stays an ordinary change; those of the scanner count.
    ValueError for anything that this simple reading could misunderstand."""
    if re.search(r'^\s*#\s*[a-z]+\s*=', text, re.I | re.M) or '<<' in text or '\r' in text:
        raise ValueError('directive, heredoc or carriage return')
    found, name = {'(before the first stage)': ''}, '(before the first stage)'
    continued = False
    for line in text.split('\n'):
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        if not continued and re.match(r'\s*from\b', line, re.I):
            m = re.fullmatch(r'FROM (\S+)(?: AS ([a-z][a-z0-9-]*))?', line)
            name = (m[2] or '(final)') if m else ''
            if not m or name in found:
                raise ValueError('unreadable or repeated stage')
            found[name] = ''
            if name not in rules['scannerStages']:
                line = re.sub(r':[^\s:@]+@sha256:[a-f0-9]{64}', '', line)
        continued = line.endswith('\\')
        found[name] += line + '\n'
    return {k: hashlib.sha256(v.encode()).hexdigest() for k, v in found.items() if k not in rules['productStages']}


def control_chain(repo, commit, rules):
    """{path: "mode blob"} of everything that decides whether a release is good."""
    files = tree(repo, commit)
    chain = {p: e for p, e in files.items() if any(re.fullmatch(x, p) for x in rules['protected']) or (p != 'Dockerfile' and components(p, (e,), rules) is None)}
    if 'Dockerfile' in files:
        try:
            if not files['Dockerfile'].startswith('100644 '):
                raise ValueError('not an ordinary file')
            chain.update({'Dockerfile, stage ' + k: v for k, v in stages(git(repo, 'show', commit + ':Dockerfile').decode(), rules).items()})
        except ValueError:  # what cannot be read is compared as a whole
            chain['Dockerfile'] = files['Dockerfile']
    return chain


def differences(old, new):
    return sorted(p for p in {*old, *new} if old.get(p) != new.get(p))


def protected_digest(chain):
    return hashlib.sha256(json.dumps(sorted(chain.items())).encode()).hexdigest()


def policy_digest(repo, commit):
    return protected_digest(control_chain(repo, commit, policy()))


def approved_policy(repo, revision, commit, rules=None):
    """The approved digest, or ValueError. The rules are those of the checkout that this program is in."""
    rules = rules or policy()
    if not comparable(repo, revision, commit):
        raise ValueError('The approved policy revision is missing, is no full commit ID or is not part of the history of the release commit')
    if not rules.get('protected') or tree(repo, revision).get('release/risk-policy.json') is None:
        raise ValueError('The approved revision has no release policy')
    old, new = control_chain(repo, revision, rules), control_chain(repo, commit, rules)
    changed = differences(old, new)
    if changed:
        raise ValueError('The release chain differs from the approved policy revision; the owner must review and approve a new one (docs/PRODUCTION-RELEASE.md): ' + ', '.join(changed[:20]) + (f' and {len(changed) - 20} more' if len(changed) > 20 else ''))
    return protected_digest(new)


def summary(doc):
    lines = ['Compared with `%s` (%s).' % (doc['base'], doc['comparison']), '', 'Groups: ' + (', '.join(doc['groups']) or 'none beyond the basic ones'), 'Components: ' + (', '.join(doc['components']) or 'no change')]
    if doc['changes'] is not None:
        lines.append(f"Changed files: {len(doc['changes'])}")
    if doc['protectedChanges']:
        lines += ['', f"**The release chain changed.** Review these files. A release needs `PATCHPLAN_POLICY_REVISION` = `{doc['commit']}` (or a later reviewed commit without such changes) in both environments, production-signing and production-publish:", *('- `%s`' % p for p in doc['protectedChanges'])]
    if doc['packageInputsChanged']:
        lines += ['', 'Input of the agent packages changed. If `agentVersion` is already published and the signed packages get other bytes, the release stops: raise `agentVersion` in a reviewed commit.']
    return '\n'.join(lines) + '\n'


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    sub = parser.add_subparsers(dest='operation', required=True)
    p = sub.add_parser('plan'); p.add_argument('--commit', required=True); p.add_argument('--base'); p.add_argument('--output', type=Path); p.add_argument('--summary', action='store_true', help='print a short text instead of JSON')
    p = sub.add_parser('policy'); p.add_argument('--revision', required=True); p.add_argument('--commit', required=True); p.add_argument('--repository', type=Path, required=True)
    a = parser.parse_args()
    if a.operation == 'policy':
        head = git(ROOT, 'rev-parse', 'HEAD').decode().strip()
        if head != a.revision or git(ROOT, 'status', '--porcelain', '--untracked-files=all'):
            raise ValueError('Run this check from a clean checkout of the approved revision')
        print('PASS: the release chain is the approved one, digest ' + approved_policy(a.repository, a.revision, a.commit))
        return
    if not all(HEX.fullmatch(x) for x in (a.commit, *([a.base] if a.base else []))):
        parser.error('Full commit IDs required')
    doc = plan(ROOT, a.commit, a.base)
    raw = json.dumps(doc, indent=1, sort_keys=True) + '\n'
    if a.output:
        with a.output.open('x') as f:
            f.write(raw)
    print(summary(doc) if a.summary else raw, end='')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print('RELEASE BLOCKED:', str(exc) if isinstance(exc, ValueError) else type(exc).__name__, file=sys.stderr)
        sys.exit(1)
