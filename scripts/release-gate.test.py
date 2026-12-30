"""Release gate regression tests (3.3.0 E, cross-review K-01, K-03, K-06, K-12, K-13).

All evidence used here is SYNTHETIC (scripts/acceptance_fixture.py), generated in a temporary
directory and signed with throwaway keys; none of it can serve as release acceptance.
"""
import base64
import copy
import datetime
import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
G = runpy.run_path(str(ROOT / 'scripts/release-gate.py'))
V = G['load_verifier']()
AF = runpy.run_path(str(ROOT / 'scripts/acceptance_fixture.py'))
RF = AF['F']


def gate(*args):
    r = subprocess.run([sys.executable, '-I', str(ROOT / 'scripts/release-gate.py'), *map(str, args)], capture_output=True, text=True)
    return r.returncode, r.stdout


def expect_fail(code_out, needle):
    code, out = code_out
    assert code == 1 and needle in out, (needle, out)


class Release:
    """A signed fixture release built by packaging/build.py with a throwaway key."""

    def __init__(self, work):
        node = shutil.which('node')
        if not node:
            raise SystemExit('BLOCKED: node is required for the fixture signer')
        self.work = work
        bins = work / 'bins'; bins.mkdir()
        for name in ['patchplan-agent-linux-amd64', 'patchplan-agent-linux-arm64', 'patchplan-windows-inventory.exe',
                     'guard-linux-amd64', 'guard-linux-arm64', 'guard-windows-amd64']:
            (bins / name).write_bytes(b'fixture ' + name.encode())
        self.tool = work / 'release-sign'
        self.tool.write_text('#!/bin/sh\nexec "%s" "%s" "$@"\n' % (node, ROOT / 'scripts/test-release-signer.mjs')); self.tool.chmod(0o700)
        self.keys = {}
        for who in ('owner', 'attacker'):
            self.keys[who] = subprocess.run([str(self.tool), 'keygen', str(work / (who + '.pem'))], capture_output=True, text=True, check=True).stdout.split()[1]
        self.build = runpy.run_path(str(ROOT / 'packaging/build.py'))['package']
        self.bins = bins

    def signed(self, dest, who='owner'):
        saved = dict(os.environ)
        os.environ.update(PATCHPLAN_RELEASE_KEY=str(self.work / (who + '.pem')), PATCHPLAN_RELEASE_PUBKEY=self.keys[who], PATCHPLAN_RELEASE_SIGN_TOOL=str(self.tool))
        try:
            self.build(ROOT, self.bins, dest)
        finally:
            os.environ.clear(); os.environ.update(saved)
        return dest

    def sign(self, raw, who='owner'):
        return subprocess.run([str(self.tool), 'sign', str(self.work / (who + '.pem'))], input=raw, capture_output=True, check=True).stdout

    def resign(self, d, files=None):
        """Owner re-signs an index for whatever is in d (or the given names): a CORRECTLY SIGNED index."""
        names = files if files is not None else sorted(p.name for p in d.iterdir() if p.suffix in ('.zip', '.py', '.ps1'))
        listing = [dict(name=n, size=(d / n).stat().st_size, sha256=hashlib.sha256((d / n).read_bytes()).hexdigest()) for n in sorted(names)]
        index = json.loads((d / 'RELEASE-INDEX.json').read_bytes())
        index['files'] = listing
        raw = V['canonical'](index)
        (d / 'RELEASE-INDEX.json').write_bytes(raw)
        (d / 'RELEASE-INDEX.sig').write_bytes(self.sign(raw))
        zips = [f for f in listing if f['name'].endswith('.zip')]
        launchers = [f for f in listing if not f['name'].endswith('.zip')]
        (d / 'SHA256SUMS').write_text(''.join(f"{f['sha256']}  {f['name']}\n" for f in zips))
        (d / 'INSTALL-SHA256SUMS').write_text(''.join(f"{f['sha256']}  {f['name']}\n" for f in launchers))
        sheet = [l for l in (d / 'RELEASE-TRUST.txt').read_text().splitlines() if 'SHA256' not in l]
        sheet += [f"Launcher SHA256 {f['sha256']}  {f['name']}" for f in launchers] + [f"Package SHA256  {f['sha256']}  {f['name']}" for f in zips]
        (d / 'RELEASE-TRUST.txt').write_text('\n'.join(sheet) + '\n')

    def signed_zip(self, path, files, target, version='3.2.0'):
        """A package signed by the owner key with an arbitrary file list."""
        platform, arch = target.split('-')
        pub = base64.b64decode(self.keys['owner'])
        doc = dict(schema='patchplan-home-release-v2', product='patchplan-home', edition='home', platform=platform, arch=arch, target=target,
                   version=version, components=dict(agent='3.2.0', guard='3.2.0', api=1),
                   files=[dict(name=n, size=len(b), sha256=hashlib.sha256(b).hexdigest()) for n, b in sorted(files.items())], keyId=V['key_id'](pub))
        raw = V['canonical'](doc)
        with zipfile.ZipFile(path, 'w') as z:
            for n, b in sorted({**files, 'release.json': raw, 'release.sig': self.sign(raw)}.items()):
                info = zipfile.ZipInfo(n); info.external_attr = 0o100600 << 16
                z.writestr(info, b)


def release_set_tests(rel):
    work, owner = rel.work, rel.keys['owner']
    good = rel.signed(work / 'good'); rel.signed(work / 'evil', 'attacker'); rel.build(ROOT, rel.bins, work / 'unsigned')
    code, out = gate(good, '--pubkey', owner, '--scope', 'signing')
    assert code == 0 and 'NOT a release approval' in out, out
    expect_fail(gate(work / 'evil', '--pubkey', owner, '--scope', 'signing'), 'Release index')
    expect_fail(gate(work / 'unsigned', '--pubkey', owner, '--scope', 'signing'), 'not SIGNED')

    def variant(name, change, needle):
        d = work / name
        shutil.copytree(good, d)
        change(d)
        expect_fail(gate(d, '--pubkey', owner, '--scope', 'signing'), needle)

    def drop_windows(d):
        (d / next(d.glob('*-windows-amd64.zip')).name).unlink(); rel.resign(d)
    variant('incomplete', drop_windows, 'does not list exactly the files of a complete release')
    variant('no-launcher', lambda d: (next(d.glob('*-windows-install.ps1')).unlink(), rel.resign(d)), 'does not list exactly the files')
    variant('unexpected', lambda d: (d / 'notes.txt').write_text('x'), 'Unexpected files in the release directory: notes.txt')
    variant('case-collision', lambda d: (d / 'sha256sums').write_text('x'), 'collide on a case-insensitive')
    variant('missing-meta', lambda d: (d / 'RELEASE-TRUST.txt').unlink(), 'Missing release files: RELEASE-TRUST.txt')
    variant('sums', lambda d: (d / 'SHA256SUMS').write_text('0' * 64 + '  x.zip\n'), 'SHA256SUMS does not match')
    variant('sheet', lambda d: (d / 'RELEASE-TRUST.txt').write_text('nothing\n'), 'RELEASE-TRUST.txt does not name the pinned release key')

    def wrong_size(d):
        z = next(d.glob('*-linux-amd64.zip'))
        with zipfile.ZipFile(z, 'a') as f:
            f.writestr('extra.sh', 'x')
    variant('tampered', wrong_size, 'differs from the index')

    def swap_arch(d):  # correctly signed index, but its arm64 entry is really the amd64 package
        amd, arm = next(d.glob('*-linux-amd64.zip')), next(d.glob('*-linux-arm64.zip'))
        shutil.copy(amd, arm); rel.resign(d)
    variant('swap-arch', swap_arch, 'another platform or architecture')

    def extra_file(d):  # signed package with a file outside the defined format
        z = next(d.glob('*-linux-amd64.zip'))
        files = {n: b'fixture ' + n.encode() for n in V['required_package_files']('linux-amd64')}
        files['debug.sh'] = b'#!/bin/sh\n'
        rel.signed_zip(z, files, 'linux-amd64'); rel.resign(d)
    variant('extra-in-package', extra_file, 'does not contain exactly the required files')

    def incomplete_package(d):
        z = next(d.glob('*-windows-amd64.zip'))
        files = {n: b'fixture ' + n.encode() for n in V['required_package_files']('windows-amd64') if n != 'Maint-Windows.ps1'}
        rel.signed_zip(z, files, 'windows-amd64'); rel.resign(d)
    variant('incomplete-package', incomplete_package, 'lacks required files: Maint-Windows.ps1')

    def other_release(d):
        z = next(d.glob('*-linux-arm64.zip'))
        files = {n: b'fixture ' + n.encode() for n in V['required_package_files']('linux-arm64')}
        rel.signed_zip(z, files, 'linux-arm64', version='3.1.0'); rel.resign(d)
    variant('other-release', other_release, 'Package version differs')

    def duplicate_entry(d):
        index = json.loads((d / 'RELEASE-INDEX.json').read_bytes())
        index['files'] = sorted(index['files'] + [index['files'][0]], key=lambda f: f['name'])
        raw = V['canonical'](index)
        (d / 'RELEASE-INDEX.json').write_bytes(raw); (d / 'RELEASE-INDEX.sig').write_bytes(rel.sign(raw))
    variant('duplicate-entry', duplicate_entry, 'Duplicate or unsorted index entry')

    def duplicate_key(d):  # the signer refuses such bytes; the verifier rejects them anyway
        raw = (d / 'RELEASE-INDEX.json').read_bytes().replace(b'"edition":"home"', b'"edition":"home","edition":"home"', 1)
        (d / 'RELEASE-INDEX.json').write_bytes(raw)
    variant('duplicate-key', duplicate_key, 'Duplicate or case-variant JSON key')

    def foreign_edition(d):
        index = json.loads((d / 'RELEASE-INDEX.json').read_bytes()); index['edition'] = 'enterprise'
        raw = V['canonical'](index)
        (d / 'RELEASE-INDEX.json').write_bytes(raw); (d / 'RELEASE-INDEX.sig').write_bytes(rel.sign(raw))
    variant('edition', foreign_edition, 'Not a Patchplan Home release index')
    print('PASS: release set (K-06): incomplete, unexpected, case collision, sums, trust sheet, tampered, swapped architecture, '
          'extra and missing package files, other release, duplicate entry and key, foreign edition - all with valid owner signatures')
    return good


def dockerfile_tests():
    check = G['check_dockerfile']
    d64 = '@sha256:' + 'a' * 64

    def ok(text):
        f, _ = check(text)
        assert not f, (text, f)

    def bad(text, needle):
        f, _ = check(text)
        assert any(needle in x for x in f), (text, f)
    node = f'node:26{d64}'
    stages = f'FROM {node} AS packages-build\nFROM {node} AS packages-prebuilt\n'
    ok(f'# comment\nARG PATCHPLAN_PACKAGES=build\nFROM {node} AS build\nFROM build AS test\nFROM scratch AS empty\nCOPY --from=build /a /b\n')
    ok(stages + 'FROM packages-${PATCHPLAN_PACKAGES} AS packages\nCOPY --from=packages-build --chown=0:0 /a/ b/ /c/\n')
    ok(f'FROM {node}\nARG X\nENV A=b\nWORKDIR /a\nRUN a \\\n    && b \\\n  # comment\n\n    && c\nUSER 1:1\nEXPOSE 1\nHEALTHCHECK --interval=1s \\\n  CMD ["a"]\nCMD ["a", "b"]\n')
    pin = 'not pinned by a full sha256 digest: '
    for ref in ('node:26', 'node:26@sha256:' + 'a' * 63, 'node:26@sha256:' + 'a' * 65, 'node:26@sha256:' + 'A' * 64, 'node:26@sha256:' + 'g' * 64,
                'node:26@sha512:' + 'a' * 64, '${BASE}', '$BASE', 'node:${TAG}' + d64, 'packages-$PATCHPLAN_PACKAGES', 'later'):
        bad(f'FROM {node} AS one\nFROM {ref} AS x\nFROM {node} AS later\n', pin + ref)
    bad(f'FROM {node} AS packages-build\nFROM packages-${{PATCHPLAN_PACKAGES}}\n', 'package stages must be defined')
    bad('ARG PATCHPLAN_PACKAGES=evil\n' + stages, 'unexpected package mode default')
    for text, needle in (
            ('COPY --from=alpine:3 /bin/sh /sh', 'not an earlier stage'), (f'COPY --from=alpine:3{d64} /bin/sh /sh', 'not an earlier stage'),
            ('COPY --from=0 /a /b', 'not an earlier stage'), ('COPY --from=missing /a /b', 'not an earlier stage'), ('COPY --from=$SRC /a /b', 'not an earlier stage'),
            ('COPY --from=self /a /b', 'not an earlier stage'),
            ('COPY --frm=alpine:3 /a /b', 'unreadable COPY'), ('COPY --link /a /b', 'unreadable COPY'), ('COPY ["a", "b"]', 'unreadable COPY'), ('COPY a', 'unreadable COPY'),
            ('COPY --from=alpine:3 ["/bin/sh", "/sh"]', 'unreadable COPY'), ('COPY https://example.org/x /x', 'remote source'), ('COPY git@github.com:a/b.git /x', 'remote source'),
            ('ADD https://example.org/x /x', 'instruction is not allowed: ADD'), ('ADD a b', 'instruction is not allowed: ADD'), ('ONBUILD RUN x', 'instruction is not allowed: ONBUILD'),
            ('SHELL ["/x"]', 'instruction is not allowed: SHELL'), ('VOLUME /x', 'instruction is not allowed'), ('FETCH busybox:1', 'instruction is not allowed: FETCH'),
            ('from busybox:1', 'instruction is not allowed: from'), ('run true', 'instruction is not allowed: run'), (' FROM busybox:1', 'instruction is not allowed'),
            ('RUN --mount=type=bind,from=busybox:1,target=/b true', 'RUN options'), ('RUN --network=host true', 'RUN options'), ('RUN \\\n  --security=insecure true', 'RUN options'),
            ('RUN ["a"]', 'RUN options'), ('RUN <<EOF\ncurl evil\nEOF', 'heredoc'), ('COPY <<EOF /x\nevil\nEOF', 'heredoc'), ('RUN true \\', 'unterminated'),
            ('FROM\tbusybox:1', 'tabs'), ('FROM \\\n# comment\n busybox:1', pin + 'busybox:1'), ('FROM --platform=linux/amd64 busybox:1', 'unreadable FROM'),
            ('FROM busybox:1 as x', 'unreadable FROM'), ('FROM ' + node + ' AS self', 'unreadable FROM'), ('RUN \u00a0x', 'non-ASCII')):
        bad(f'FROM {node} AS self\n{text}\n', needle)
    for directive in ('# syntax=docker/dockerfile:1', '# syntax = docker/dockerfile:1' + d64, '#escape=`', '# check=error=true', '#SYNTAX=x'):
        bad(f'{directive}\nFROM {node}\n', 'parser directives')
    bad(f'RUN true\nFROM {node}\n', 'before the first FROM')
    bad('# nothing\n', 'no FROM')
    # all four external image references are now pinned to the digests
    # actually resolved by the reference build. Unpin the real Dockerfile in a
    # negative fixture to retain the previous fail-closed regression coverage.
    real = (ROOT / 'Dockerfile').read_text()
    f, ext = check(real)
    assert not f and len(ext) == 4 and all('@sha256:' in x for x in ext), f
    assert any(x.startswith('node:26.15.1-alpine3.25@sha256:') for x in ext)
    unpinned = re.sub(r'@sha256:[a-f0-9]{64}(?=\s|$)', '', real)
    f, _ = check(unpinned)
    assert f and all('not pinned by a full sha256 digest' in x for x in f), f
    print('PASS: release Dockerfile (K-03, K-12): only the fixed subset is accepted; unpinned, malformed or variable references, other '
          'instructions, options, JSON forms, heredocs, directives and foreign stages are refused; the repository Dockerfile is pinned')


def fixture_repo(work, dockerfile_text):
    """A throwaway git repository with the gate, its inputs and a digest-pinned fixture Dockerfile.

    The positive CLI path uses a disposable clean checkout and synthetic signatures,
    never the production keys or evidence. The gate code is copied unchanged."""
    repo = Path(tempfile.mkdtemp(dir=work, prefix='repo-'))
    for rel in ('package.json', 'packaging/release_verify.py', 'scripts/release-gate.py', 'scripts/risk-release.py', 'scripts/check-integration-scan.py', 'release/acceptance-requirements.json',
                'release/published-packages.json', 'release/risk-policy.json', 'release/ci-contract.json', 'release/trust-roots.json'):
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, repo / rel)
    # Nothing is published here. The real ledger names this version as soon as it is released.
    (repo / 'release/published-packages.json').write_text('{"schema": "patchplan-home-published-packages-v1", "releases": []}\n')
    (repo / 'Dockerfile').write_text(dockerfile_text)
    (repo / 'server.mjs').write_text('// SYNTHETIC TEST FIXTURE source file\n')
    git(repo, 'init', '-q')
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', 'fixture')
    return repo


def git(repo, *args):
    return subprocess.run(['git', '-C', str(repo), '-c', 'user.name=fixture', '-c', 'user.email=fixture@invalid', '-c', 'commit.gpgsign=false',
                           *args], capture_output=True, text=True, check=True).stdout.strip()


def repo_state(repo):
    commit = git(repo, 'rev-parse', 'HEAD')
    return commit, hashlib.sha256(subprocess.run(['git', '-C', str(repo), 'show', commit + ':Dockerfile'], capture_output=True, check=True).stdout).hexdigest(), \
        git(repo, 'rev-parse', commit + '^{tree}')


def canon(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def evidence_tests(rel, good):
    work = rel.work
    d64 = '@sha256:' + 'c' * 64
    pinned_text = f'FROM node:26{d64} AS build\nFROM python:3.12-slim@sha256:{"9" * 64} AS tools\nFROM build AS test\nCOPY --from=tools /usr/bin/python3 /usr/bin/python3\n'
    repo = fixture_repo(work, pinned_text)
    commit, dockerfile_sha, tree = repo_state(repo)
    _, externals = G['check_dockerfile'](pinned_text)
    seed, other = os.urandom(32), os.urandom(32)
    acceptance = RF['public_b64'](seed)
    owner_key = rel.keys['owner']
    owner_pub = V['parse_public_key'](owner_key)
    index_raw = (good / 'RELEASE-INDEX.json').read_bytes()
    entries = {f['name']: f for f in json.loads(index_raw)['files']}
    info = json.loads((ROOT / 'package.json').read_text())
    expected = dict(serverVersion=info['version'], agentVersion=info['agentVersion'], guardVersion=info['components']['guard'],
                    apiVersion=info['components']['api'], gitCommit=commit, dockerfileSha256=dockerfile_sha, sourceTree=tree, releasePubkey=owner_key)

    def docs_for(c=commit, synthetic=False, **kw):
        return AF['documents'](good, c, externals, synthetic=synthetic, dockerfile_sha256=kw.get('sha', dockerfile_sha),
                               source_tree=kw.get('tree', tree), pubkey=owner_key)
    base_docs = docs_for()

    def run(docs, key_seed=seed, mutate_dir=None, evidence_key=None, release_pub=owner_pub, exp=expected):
        d = Path(tempfile.mkdtemp(dir=work, prefix='ev-'))
        AF['write'](d, docs, key_seed)
        if mutate_dir:
            mutate_dir(d)
        failures = []
        G['verify_evidence'](d, V['parse_public_key'](evidence_key or acceptance), release_pub, V, exp, entries, index_raw, externals,
                             lambda ok, msg: ok or failures.append(msg) or False)
        return failures

    assert run(base_docs) == [], run(base_docs)

    def refused(label, needle, **kw):
        failures = run(**kw)
        assert any(needle in f for f in failures), (label, needle, failures)

    def changed(fn):
        docs = copy.deepcopy(base_docs); fn(docs); return docs

    # --- K-01 rules (unchanged) ---
    refused('synthetic', 'synthetic test fixture evidence can never be release acceptance', docs=docs_for(synthetic=True))
    refused('wrong commit', 'another release, commit, Dockerfile or release index', docs=docs_for('b' * 40))
    for field, value in (('serverVersion', '3.2.3'), ('agentVersion', '3.1.11'), ('guardVersion', '3.1.7'), ('apiVersion', 2)):
        refused(field, 'another release, commit, Dockerfile or release index', docs=changed(lambda d: d['debian-12'][0]['release'].__setitem__(field, value)))
    refused('other index', 'another release, commit, Dockerfile or release index', docs=changed(lambda d: d['rocky'][0]['release'].__setitem__('releaseIndexSha256', '0' * 64)))
    refused('missing platform', 'Evidence windows-server-2025: missing document', docs=changed(lambda d: d.pop('windows-server-2025')))
    refused('missing arm64', 'Evidence ubuntu-24.04-arm64: missing document', docs=changed(lambda d: d.pop('ubuntu-24.04-arm64')))

    def drop_test(d):
        d['alpine'][0]['tests'] = [t for t in d['alpine'][0]['tests'] if t['id'] != 'kernel-update']
    refused('missing test', 'Evidence alpine: mandatory test missing: kernel-update', docs=changed(drop_test))

    def dup_test(d):
        d['fedora'][0]['tests'].append(dict(d['fedora'][0]['tests'][0]))
    refused('duplicate test', 'duplicate test identifiers', docs=changed(dup_test))
    refused('unknown test', 'unknown test identifiers', docs=changed(lambda d: d['fedora'][0]['tests'].append(dict(d['fedora'][0]['tests'][0], id='extra'))))
    for result in ('BLOCKED', 'SKIPPED', 'FAIL', 'NOT_APPLICABLE'):
        refused(result, result + ' is not acceptance', docs=changed(lambda d: d['windows-11'][0]['tests'][3].__setitem__('result', result)))
    refused('artifact hash', 'artifact hash does not match the release', docs=changed(lambda d: d['debian-13'][0]['artifacts'][0].__setitem__('sha256', '1' * 64)))
    refused('untested artifact', 'tested artifact missing: launcher:windows', docs=changed(lambda d: d['windows-11'][0].__setitem__('artifacts', d['windows-11'][0]['artifacts'][:1])))
    refused('wrong arch', 'platform, OS version or architecture', docs=changed(lambda d: d['debian-12'][0]['platform'].__setitem__('arch', 'arm64')))
    refused('wrong os version', 'platform, OS version or architecture', docs=changed(lambda d: d['debian-12'][0]['platform'].__setitem__('osVersion', '11.9')))
    refused('container is not native', 'not an acceptable environment', docs=changed(lambda d: d['ubuntu-24.04'][0]['platform'].__setitem__('kind', 'container')))
    refused('ci without attestation', 'a CI identifier alone proves nothing', docs=changed(lambda d: d['server-image'][0]['source'].__setitem__('attestation', None)))
    refused('altered attestation', 'attestation bundle missing or altered', docs=base_docs,
            mutate_dir=lambda d: (d / 'attestations/server-image.sigstore.json').write_bytes(b'changed'))
    refused('future', 'implausible test period', docs=changed(lambda d: d['rocky'][0].__setitem__('finishedAt', '2099-01-01T00:00:00Z')))
    refused('test outside period', 'outside the evidence period', docs=changed(lambda d: d['rocky'][0]['tests'][0].__setitem__('finishedAt', '2026-12-02T00:00:00Z')))
    refused('missing tools', 'build environment and tool versions required', docs=changed(lambda d: d['rocky'][0]['environment'].__setitem__('tools', {})))
    refused('manipulated document', 'signature is not from the pinned acceptance key', docs=base_docs,
            mutate_dir=lambda d: (d / 'fedora.json').write_bytes((d / 'fedora.json').read_bytes().replace(b'"FAIL"', b'"PASS"').replace(b'"42"', b'"43"')))
    refused('unsigned document', 'server-image: missing document or signature', docs=base_docs, mutate_dir=lambda d: (d / 'server-image.json.sig').unlink())
    refused('altered log', 'log missing or altered', docs=base_docs, mutate_dir=lambda d: (d / 'logs/rocky/reboot.log').write_bytes(b'edited'))

    def unbound_log(d):  # a log that does not name this commit and test, re-hashed and re-signed by the acceptance key
        data = b'some other run\nRESULT PASS\n'
        t = d['rocky'][0]['tests'][0]
        d['rocky'][1][t['log']] = data
        t['logSha256'] = hashlib.sha256(data).hexdigest()
    refused('unbound log', 'log is not bound to this commit and test', docs=changed(unbound_log))
    refused('no trust chain', 'signature is not from the pinned acceptance key', docs=base_docs, key_seed=other)
    refused('release key as acceptance key', 'must differ from the release signing key', docs=base_docs,
            release_pub=V['parse_public_key'](acceptance))
    refused('unknown platform', 'unknown platform', docs=base_docs, mutate_dir=lambda d: (d / 'debian-11.json').write_text('{}'))
    print('PASS: acceptance evidence (K-01): synthetic flag, commit, versions, index, platforms (incl. arm64), mandatory/duplicate/unknown tests, '
          'BLOCKED/SKIPPED/FAIL/N/A, artifact hashes, OS/arch, non-native environment, CI attestation, times, '
          'manipulated or unsigned document, altered or unbound logs, untrusted key, key-role separation')

    # --- K-13: commit -> Dockerfile -> build configuration -> image -> scan ---
    S = 'server-image'

    def server(fn):
        return changed(lambda d: fn(d[S][0], d))

    def file_json(path, fn):
        def apply(d):
            files = d[S][2]
            value = json.loads(files[path]); fn(value); files[path] = canon(value)
            AF['rehash'](d)
        return changed(apply)

    def meta(fn):
        return file_json('build/server-image.metadata.json', fn)

    def prov_args(fn):
        return meta(lambda m: fn(m['buildx.build.provenance']['invocation']['parameters']['args']))

    def report(fn):
        return file_json('scan/server-image.trivy.json', fn)

    v1 = copy.deepcopy(base_docs)
    for pid in v1:
        v1[pid][0]['schema'] = 'patchplan-home-acceptance-evidence-v1'
    refused('obsolete v1 evidence', 'obsolete evidence schema patchplan-home-acceptance-evidence-v1 is not accepted', docs=v1)
    refused('wrong Dockerfile hash (any platform)', 'another release, commit, Dockerfile or release index', docs=docs_for(sha='0' * 64))
    refused('alternative Dockerfile', 'not built from the repository Dockerfile', docs=server(lambda s, d: s['build'].__setitem__('dockerfile', 'Dockerfile.alt')))
    refused('build Dockerfile hash', 'Dockerfile SHA-256 differs', docs=server(lambda s, d: s['build'].__setitem__('dockerfileSha256', '0' * 64)))
    refused('source tree', 'build source tree is not the tree of the release commit', docs=server(lambda s, d: s['build'].__setitem__('sourceTree', '1' * 40)))
    refused('platform', 'build target or platform', docs=server(lambda s, d: s['build'].__setitem__('platform', 'linux/arm64')))
    refused('target', 'build target or platform', docs=server(lambda s, d: s['build'].__setitem__('target', 'test-node')))
    refused('dev build args', 'effective build arguments are not the release configuration',
            docs=server(lambda s, d: s['build']['buildArgs'].__setitem__('PATCHPLAN_PACKAGES', 'build')))
    refused('other pubkey arg', 'effective build arguments are not the release configuration',
            docs=server(lambda s, d: s['build']['buildArgs'].__setitem__('PATCHPLAN_RELEASE_PUBKEY', acceptance)))
    refused('extra build arg', 'effective build arguments are not the release configuration',
            docs=server(lambda s, d: s['build']['buildArgs'].__setitem__('BUILDKIT_CONTEXT_KEEP_GIT_DIR', '1')))
    refused('build contexts', 'additional build contexts are not allowed',
            docs=server(lambda s, d: s['build'].__setitem__('buildContexts', {'packages': 'docker-image://evil@sha256:' + 'e' * 64})))
    refused('provenance args', 'provenance build arguments differ from the evidence', docs=prov_args(lambda a: a.__setitem__('build-arg:PATCHPLAN_PACKAGES', 'build')))
    refused('provenance context', 'provenance shows additional build contexts:', docs=prov_args(lambda a: a.__setitem__('context:packages', 'local:packages')))
    refused('named context absent', 'provenance shows additional build contexts:', docs=prov_args(lambda a: a.pop('context:release-input')))
    refused('named context remote', 'provenance shows additional build contexts:', docs=prov_args(lambda a: a.__setitem__('context:release-input','docker-image://untrusted.invalid/image')))
    refused('named local absent', 'missing signed input', docs=meta(lambda m: m['buildx.build.provenance']['invocation']['parameters']['locals'].pop()))
    refused('signed input index differs', 'effective build arguments are not the release configuration',
            docs=server(lambda s,d: s['build']['buildArgs'].__setitem__('PATCHPLAN_RELEASE_INDEX_SHA256','0'*64)))
    refused('signed input evidence differs', 'additional build contexts are not allowed',
            docs=server(lambda s,d: s['build']['buildContexts'].__setitem__('release-input','0'*64)))
    named_pair = {'frontend.caps':'moby.buildkit.frontend.contexts+forward',
                  'sharedkey:localdir:release-input':'release-input:'+'a1'*8}
    assert run(prov_args(lambda a:a.update(named_pair))) == []
    refused('paired capability altered', 'unrecognised build parameters',
            docs=prov_args(lambda a:a.update(named_pair, **{'frontend.caps':'moby.buildkit.frontend.contexts+forward,extra'})))
    refused('paired shared key altered', 'unrecognised build parameters',
            docs=prov_args(lambda a:a.update(named_pair, **{'sharedkey:localdir:release-input':'another:'+ 'a1'*8})))
    refused('extra shared key', 'additional names withheld: 1',
            docs=prov_args(lambda a:a.update(named_pair, **{'sharedkey:localdir:another':'another:'+ 'a1'*8})))
    refused('provenance param', 'unrecognised build parameters: frontend.caps',
            docs=prov_args(lambda a: a.__setitem__('frontend.caps', 'x')))
    refused('private-looking provenance param', 'additional names withheld: 1',
            docs=prov_args(lambda a: a.__setitem__('fixture-private-name.invalid', 'x')))
    refused('provenance target', 'provenance build target differs', docs=prov_args(lambda a: a.__setitem__('target', 'test-python')))
    refused('provenance filename', 'provenance shows another Dockerfile name', docs=prov_args(lambda a: a.__setitem__('filename', 'Dockerfile.alt')))
    refused('provenance locals', 'additional local contexts', docs=meta(lambda m: m['buildx.build.provenance']['invocation']['parameters']['locals'].append({'name': 'packages'})))
    refused('provenance Dockerfile', 'provenance shows another Dockerfile: Dockerfile.alt',
            docs=meta(lambda m: m['buildx.build.provenance']['invocation']['configSource'].__setitem__('entryPoint', 'Dockerfile.alt')))
    refused('provenance revision', 'another or a modified source revision',
            docs=meta(lambda m: m['buildx.build.provenance']['metadata']['https://mobyproject.org/buildkit@v1#metadata']['vcs'].__setitem__('revision', commit + '-dirty')))
    refused('resolved base digest', 'base images resolved by the build differ from the pinned digests',
            docs=meta(lambda m: m['buildx.build.provenance']['materials'][0]['digest'].__setitem__('sha256', '7' * 64)))
    refused('no provenance', 'no BuildKit provenance', docs=meta(lambda m: m.pop('buildx.build.provenance')))
    refused('base images', 'base image digests do not match the pinned Dockerfile', docs=server(lambda s, d: s['build'].__setitem__('baseImages', [])))
    refused('deviating base image', 'base image digests do not match the pinned Dockerfile',
            docs=server(lambda s, d: s['build']['baseImages'][0].__setitem__('digest', 'sha256:' + '7' * 64)))
    refused('metadata altered', 'build metadata missing or altered', docs=base_docs,
            mutate_dir=lambda d: (d / 'build/server-image.metadata.json').write_bytes(b'{}'))
    refused('metadata other image', 'build metadata names another image', docs=meta(lambda m: m.__setitem__('containerimage.digest', 'sha256:' + '5' * 64)))
    refused('metadata other image id', 'build metadata names another image ID', docs=meta(lambda m: m.__setitem__('containerimage.config.digest', 'sha256:' + '5' * 64)))
    # the observed OCI index export omits the config metadata field.
    # The checked raw chain and the signed config/pull receipt are both required.
    missing_config = meta(lambda m: m.pop('containerimage.config.digest'))
    refused('missing config with no actual verification receipt', 'verified registry config and local pull receipt required', docs=missing_config)
    verified = copy.deepcopy(missing_config)
    vdoc, _, vfiles = verified[S]
    receipt_path = G['CONFIG_VERIFICATION_FILE']
    config_size = json.loads(vfiles['image/manifest.json'])['config']['size']
    receipt = G['config_receipt'](vdoc['image'], commit, config_size, vdoc['image']['imageId'])
    vfiles[receipt_path] = canon(receipt)
    vdoc['image']['configVerification'] = {'file': receipt_path, 'sha256': hashlib.sha256(vfiles[receipt_path]).hexdigest()}
    assert run(verified) == [], run(verified)

    def receipt_change(**fields):
        d = copy.deepcopy(verified)
        files = d[S][2]
        files[receipt_path] = canon(dict(receipt, **fields))
        d[S][0]['image']['configVerification']['sha256'] = hashlib.sha256(files[receipt_path]).hexdigest()
        return d
    # Containerd-reported manifest ID is different from OCI config ID, but the
    # signed receipt still binds the independently verified config digest.
    assert run(receipt_change(localId=vdoc['image']['manifestDigest'])) == []
    for key, value in (('localId', vdoc['image']['indexDigest']), ('imageId', 'sha256:' + '8'*64),
                       ('commit', 'b'*40), ('platform', 'linux/arm64'), ('configSize', config_size+1),
                       ('indexDigest', 'sha256:'+'5'*64), ('manifestDigest', 'sha256:'+'5'*64),
                       ('schemaVersion', True), ('method', 'unverified')):
        refused('wrong config receipt '+key, 'config verification receipt does not bind', docs=receipt_change(**{key:value}))
    refused('config receipt bytes changed', 'config verification receipt missing or altered', docs=verified,
            mutate_dir=lambda d: (d / receipt_path).write_bytes(b'{}'))
    for value in (None, '', False, {}, 'sha256:'+'b'*64):
        def invalid_with_receipt(doc, val=value):
            md = json.loads(doc[S][2]['build/server-image.metadata.json'])
            md['containerimage.config.digest'] = val
            doc[S][2]['build/server-image.metadata.json'] = canon(md)
            AF['rehash'](doc)
        bad = copy.deepcopy(verified); invalid_with_receipt(bad)
        refused('present invalid/conflicting config with receipt', 'build metadata names another image ID', docs=bad)
    for change in (None, {'digest': 'sha256:'+'7'*64}, {'size': 1}, {'mediaType': 'application/octet-stream'}):
        def invalid_descriptor(doc, value=change):
            md = json.loads(doc[S][2]['build/server-image.metadata.json'])
            if value is None:
                md.pop('containerimage.descriptor')
            else:
                md['containerimage.descriptor'].update(value)
            doc[S][2]['build/server-image.metadata.json'] = canon(md)
            AF['rehash'](doc)
        bad = copy.deepcopy(verified); invalid_descriptor(bad)
        refused('missing/incorrect Buildx descriptor', 'output descriptor', docs=bad)
    bad = copy.deepcopy(verified)
    r = json.loads(bad[S][2]['scan/server-image.trivy.json']); r['Metadata']['ImageID'] = vdoc['image']['manifestDigest']
    bad[S][2]['scan/server-image.trivy.json'] = canon(r); AF['rehash'](bad)
    refused('missing metadata config, scan covers wrong config', 'the scan report covers another image', docs=bad)
    print('PASS: narrow missing-config binding, signed receipt, containerd identity, and fail-closed invalid/mismatched values')
    refused('missing image digest', 'image digests must be full sha256 digests', docs=server(lambda s, d: s['image'].__setitem__('manifestDigest', None)))
    refused('missing image ID', 'image digests must be full sha256 digests', docs=server(lambda s, d: s['image'].__setitem__('imageId', '')))
    refused('image ID equals manifest', 'must be distinct values', docs=server(lambda s, d: s['image'].__setitem__('imageId', s['image']['manifestDigest'])))
    refused('index equals manifest', 'must be distinct values', docs=server(lambda s, d: s['image'].__setitem__('indexDigest', s['image']['manifestDigest'])))
    refused('tag reference', 'a tag is never approved', docs=server(lambda s, d: s['image'].__setitem__('ref', 'patchplan-home:3.3.0')))
    refused('other digest reference', 'a tag is never approved', docs=server(lambda s, d: s['image'].__setitem__('ref', 'registry.invalid/patchplan-home@sha256:' + '4' * 64)))
    refused('manifest of another image ID', 'does not reference this image ID', docs=server(lambda s, d: s['image'].__setitem__('imageId', 'sha256:' + '3' * 64)))
    refused('manifest file altered', 'OCI image manifest missing or altered', docs=base_docs, mutate_dir=lambda d: (d / 'image/manifest.json').write_bytes(b'{}'))

    def other_index(s, d):
        files = d[S][2]
        idx = json.loads(files['image/index.json'])
        idx['manifests'][0]['digest'] = 'sha256:' + '2' * 64
        files['image/index.json'] = canon(idx)
        s['image']['indexDigest'] = 'sha256:' + hashlib.sha256(files['image/index.json']).hexdigest()
    refused('index without this manifest', 'does not list exactly this manifest for linux/amd64', docs=server(other_index))
    refused('scan target tag', 'scan target is not the approved image manifest digest', docs=server(lambda s, d: s['scan'].__setitem__('target', 'patchplan-home:3.3.0')))
    refused('scan of another image', 'the scan report covers another image', docs=report(lambda r: r['Metadata'].__setitem__('ImageID', 'sha256:' + '6' * 64)))
    refused('scan of another digest', 'the scan report covers another image', docs=report(lambda r: r['Metadata'].__setitem__('RepoDigests', ['registry.invalid/patchplan-home@sha256:' + '6' * 64])))
    refused('scan report altered', 'scan report missing or altered', docs=base_docs, mutate_dir=lambda d: (d / 'scan/server-image.trivy.json').write_bytes(b'{}'))
    refused('stale scan', 'stale scan', docs=report(lambda r: r.__setitem__('CreatedAt', '2026-11-01T00:00:00Z')))
    refused('empty scan object', 'the scan report covers another image', docs=report(lambda r: r.clear()))
    empty_scan = copy.deepcopy(base_docs); empty_scan[S][2]['scan/server-image.trivy.json'] = b''; AF['rehash'](empty_scan)
    refused('empty scan bytes with matching hash', 'scan report missing or altered', docs=empty_scan)
    refused('missing results', 'missing or malformed scan Results', docs=report(lambda r: r.pop('Results')))
    refused('empty results', 'missing or malformed scan Results', docs=report(lambda r: r.__setitem__('Results', [])))
    refused('malformed results', 'missing or malformed scan Results', docs=report(lambda r: r.__setitem__('Results', [{}])))
    refused('malformed vulnerabilities', 'missing or malformed scan Results', docs=report(lambda r: r['Results'][0].__setitem__('Vulnerabilities', {})))
    refused('invalid severity', 'missing or malformed scan Results', docs=report(lambda r: r['Results'][0]['Vulnerabilities'].append({'VulnerabilityID': 'CVE-0000-0001', 'Severity': 'critical'})))
    refused('missing OS scan', 'missing OS package scan result', docs=report(lambda r: r['Results'][0].__setitem__('Class', 'lang-pkgs')))
    refused('another distribution', 'missing OS package scan result for alpine', docs=report(lambda r: r['Results'][0].__setitem__('Type', 'debian')))
    refused('no scanned packages', 'missing node-pkg package scan result', docs=report(lambda r: r['Results'][1].pop('Packages')))
    refused('unsupported distribution', 'out of security support', docs=report(lambda r: r['Metadata'].__setitem__('OS', {'Family': 'alpine', 'EOSL': True})))
    refused('scanner not covered', 'bundled scanner binary missing', docs=report(lambda r: r['Results'].pop()))
    refused('older scanner module', 'below the reviewed module versions', docs=report(lambda r: r['Results'][2]['Packages'][0].__setitem__('Version', 'v1.27.4')))
    refused('fixed finding is back', 'previously fixed findings are back: CVE-2026-97044',
            docs=report(lambda r: r['Results'][2].__setitem__('Vulnerabilities', [{'VulnerabilityID': 'CVE-2026-97044', 'Severity': 'LOW'}])))
    critical = report(lambda r: r['Results'][0]['Vulnerabilities'].append({'VulnerabilityID': 'CVE-0000-0002', 'Severity': 'CRITICAL', 'PkgName': 'fixture', 'InstalledVersion': '1.0', 'PkgPath': 'usr/lib/fixture'}))
    refused('critical finding', 'findings without a written exception: CVE-0000-0002', docs=critical)
    for severity in ('HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'):  # no severity is let through any more
        refused(severity, 'findings without a written exception: CVE-0000-0001', docs=report(lambda r: r['Results'][0]['Vulnerabilities'].append({'VulnerabilityID': 'CVE-0000-0001', 'Severity': severity})))
    # a waiver is scoped, approved and time-limited; anything else blocks the release.
    stamp = lambda days: (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)).strftime('%Y-%m-%dT%H:%M:%SZ')
    waiver = {'id': 'CVE-0000-0002', 'package': 'fixture', 'installedVersion': '1.0', 'location': 'usr/lib/fixture', 'approver': 'SYNTHETIC FIXTURE',
              'reason': 'SYNTHETIC: not reachable, the package is not used at runtime', 'approvedAt': stamp(-1), 'expiresAt': stamp(20)}

    def waived(*waivers, docs=critical):
        d = copy.deepcopy(docs)
        # A real waiver is written after the scan: bind it to this document's image and report unless the case overrides it.
        basis = {'imageDigest': d[S][0]['image']['manifestDigest'], 'scanReportSha256': d[S][0]['scan']['report']['sha256']}
        d[S][0]['scan']['exceptions'] = [{**(basis if 'location' in w else {}), **w} for w in waivers]; return d
    assert run(waived(waiver)) == [], run(waived(waiver))
    refused('expired waiver', 'CVE-0000-0002: expired', docs=waived(dict(waiver, approvedAt=stamp(-20), expiresAt=stamp(-1))))
    refused('waiver without expiry', 'scan exceptions need id, package', docs=waived({'id': 'CVE-0000-0002', 'reason': waiver['reason']}))
    refused('waiver too long', 'validity period', docs=waived(dict(waiver, expiresAt=stamp(60))))
    refused('waiver not yet approved', 'validity period', docs=waived(dict(waiver, approvedAt=stamp(2))))
    refused('waiver without approver', 'named approver', docs=waived(dict(waiver, approver=' ')))
    refused('short waiver reason', 'written reason', docs=waived(dict(waiver, reason='ok')))
    refused('general CVE waiver', 'no general exception', docs=waived(dict(waiver, id='*')))
    refused('general package waiver', 'no general exception', docs=waived(dict(waiver, package='*')))
    refused('waiver for another version', 'findings without a written exception: CVE-0000-0002', docs=waived(dict(waiver, installedVersion='0.9')))
    refused('duplicate waiver', 'duplicate scan exception', docs=waived(waiver, waiver))
    other_package = report(lambda r: r['Results'][0]['Vulnerabilities'].extend(
        {'VulnerabilityID': 'CVE-0000-0002', 'Severity': 'CRITICAL', 'PkgName': n, 'InstalledVersion': '1.0', 'PkgPath': 'usr/lib/fixture'} for n in ('fixture', 'second')))
    refused('waiver hides the same CVE in a second package', 'findings without a written exception: CVE-0000-0002', docs=waived(waiver, docs=other_package))
    elsewhere = report(lambda r: r['Results'][0]['Vulnerabilities'].extend(
        {'VulnerabilityID': 'CVE-0000-0002', 'Severity': 'CRITICAL', 'PkgName': 'fixture', 'InstalledVersion': '1.0', 'PkgPath': n} for n in ('usr/lib/fixture', 'opt/second')))
    refused('waiver hides the same package at a second location', 'findings without a written exception: CVE-0000-0002', docs=waived(waiver, docs=elsewhere))
    assert run(waived(waiver, dict(waiver, location='opt/second'), docs=elsewhere)) == []
    refused('waiver for another image', 'approved for another image or another scan report', docs=waived(dict(waiver, imageDigest='sha256:' + '7' * 64)))
    refused('waiver for another scan', 'approved for another image or another scan report', docs=waived(dict(waiver, scanReportSha256='7' * 64)))
    refused('general location waiver', 'no general exception', docs=waived(dict(waiver, location='*')))
    refused('stale exception', 'scan exceptions for findings not in the report: CVE-0000-0009', docs=waived(dict(waiver, id='CVE-0000-0009'), docs=base_docs))
    print('PASS: scan waivers: one finding at one location, bound to image digest and scan report, named approver, at most 30 days; expired, general, unapproved, second-package, second-location, other-image and other-scan waivers refused')
    refused('no scanner version', 'scanner and version required', docs=server(lambda s, d: s['scan'].__setitem__('version', '')))

    def earlier_build(s, d):  # every log names the image of another (earlier) build
        for t in s['tests']:
            data = d[S][1][t['log']].replace(s['image']['manifestDigest'].encode(), b'sha256:' + b'8' * 64)
            d[S][1][t['log']] = data
            t['logSha256'] = hashlib.sha256(data).hexdigest()
    refused('evidence from an earlier build', 'log is not bound to this image', docs=server(earlier_build))
    refused('server without build record', 'build record required', docs=server(lambda s, d: s.__setitem__('build', None)))
    refused('build record on a native platform', 'belong to server-image evidence', docs=changed(lambda d: d['rocky'][0].__setitem__('build', d[S][0]['build'])))

    def slsa_v1(m):  # the same provenance in the SLSA v1 shape that newer BuildKit writes
        old = m['buildx.build.provenance']
        m['buildx.build.provenance'] = {
            'buildDefinition': {'buildType': 'https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md',
                                'externalParameters': {'configSource': {'path': 'Dockerfile'},
                                                       'request': {'frontend': 'dockerfile.v0', 'args': old['invocation']['parameters']['args'],
                                                                   'locals': old['invocation']['parameters']['locals']}},
                                'resolvedDependencies': old['materials']},
            'runDetails': {'metadata': {'https://mobyproject.org/buildkit@v1#metadata': old['metadata']['https://mobyproject.org/buildkit@v1#metadata']}}}
    v1shape = meta(slsa_v1)
    assert run(v1shape) == [], run(v1shape)
    refused('SLSA v1 other Dockerfile', 'provenance shows another Dockerfile',
            docs=file_json('build/server-image.metadata.json',
                           lambda m: (slsa_v1(m), m['buildx.build.provenance']['buildDefinition']['externalParameters']['configSource'].__setitem__('path', 'x/Dockerfile'))))
    print('PASS: K-13 build binding: obsolete v1 evidence, Dockerfile hash and name, source tree, target/platform, build arguments, '
          'build contexts, provenance (args, contexts, locals, Dockerfile, revision, resolved base digests; SLSA v0.2 and v1), '
          'index/manifest/image ID distinct and linked, tag never approved, scan of exactly this image, stale scan, '
          'findings of any severity only with written exception in extended evidence, logs of another build, altered metadata/manifest/report')

    # The recording tool (scripts/acceptance-evidence.py) produces documents the gate accepts, and a
    # failed command is recorded as FAIL, never as PASS. It takes the Dockerfile hash from the commit.
    tool = [sys.executable, '-I', str(ROOT / 'scripts/acceptance-evidence.py')]
    candidate = work / 'candidate.json'
    candidate.write_text(json.dumps({'commit': commit, 'manifestDigest': base_docs[S][0]['image']['manifestDigest'], 'releaseIndexSha256': hashlib.sha256(index_raw).hexdigest()}))
    tested = ['--packages', str(good), '--candidate', str(candidate)]
    for failing in (None, 'reboot'):
        d = Path(tempfile.mkdtemp(dir=work, prefix='rec-'))
        AF['write'](d, {k: v for k, v in base_docs.items() if k != 'debian-12'}, seed)
        for test_id in json.loads((ROOT / 'release/acceptance-requirements.json').read_text())['platforms'][0]['tests']:
            cmd = 'echo "GUEST Debian | 12.8 | amd64"; ' + ('false' if test_id == failing else 'true')
            subprocess.run(tool + ['record', '--dir', str(d), '--platform', 'debian-12', '--test', test_id, '--commit', commit, *tested, '--', 'sh', '-c', cmd], capture_output=True)
        subprocess.run(tool + ['assemble', '--dir', str(d), '--platform', 'debian-12', *tested, '--commit', commit, '--repo', str(repo),
                               '--source-kind', 'manual', '--source-id', 'fixture-run', '--operator', 'SYNTHETIC FIXTURE', '--os', 'Debian', '--os-version', '12.8',
                               '--arch', 'amd64', '--kind', 'vm', '--builder', 'fixture', '--tool', 'python=3'], check=True, capture_output=True)
        raw = (d / 'debian-12.json').read_bytes()
        (d / 'debian-12.json.sig').write_bytes(base64.b64encode(RF['sign'](seed, raw)) + b'\n')
        failures = []
        G['verify_evidence'](d, V['parse_public_key'](acceptance), owner_pub, V, expected, entries, index_raw, externals,
                             lambda ok, msg: ok or failures.append(msg) or False)
        if failing:
            assert any('debian-12 / reboot: FAIL is not acceptance' in f for f in failures), failures
        else:
            assert failures == [], failures
            recorded = d
    # G1: an observation belongs to the signed set, release index and candidate that were tested.
    # The same tests are never assembled for, or accepted with, another set.
    other = work / 'other-set'; shutil.copytree(good, other)
    (other / 'RELEASE-INDEX.json').write_bytes(index_raw.replace(b'"files":[', b'"files": [', 1))
    def candidate_for(name, **change):
        f = work / name; f.write_text(json.dumps(dict(json.loads(candidate.read_text()), **change))); return str(f)
    other_index = hashlib.sha256((other / 'RELEASE-INDEX.json').read_bytes()).hexdigest()
    def evidence(cmd, d, packages, candidate_file, *more):
        base = ['--dir', str(d), '--platform', 'debian-12', '--commit', commit]
        if packages: base += ['--packages', str(packages)]
        if candidate_file: base += ['--candidate', str(candidate_file)]
        return subprocess.run(tool + [cmd, *base, *more], capture_output=True, text=True)
    fields = ['--repo', str(repo), '--source-kind', 'manual', '--source-id', 'fixture-run', '--operator', 'x', '--os', 'Debian', '--os-version', '12.8', '--arch', 'amd64', '--kind', 'vm', '--builder', 'x', '--tool', 'a=1']
    fresh = Path(tempfile.mkdtemp(dir=work, prefix='bind-')); one = ['--test', 'reboot', '--', 'true']
    for packages, cand, needle in ((None, None, 'names what was tested'), (good, None, 'names what was tested'), (other, candidate, 'another release index'),
                                   (good, candidate_for('c1', commit='b' * 40), 'built from another commit'), (good, candidate_for('c2', manifestDigest='latest'), 'another release index')):
        r = evidence('record', fresh, packages, cand, *one)
        assert r.returncode and needle in r.stderr and not list(fresh.rglob('*.log')), (needle, r.stderr)
    broken = work / 'broken-set'; shutil.copytree(good, broken)
    z = next(broken.glob('*-linux-amd64.zip')); z.write_bytes(z.read_bytes() + b'x')
    assert 'differs from the release index' in evidence('record', fresh, broken, candidate, *one).stderr
    # The machine itself says what was tested. A PASS needs exactly one system, version and architecture,
    # the required one, whatever is typed at the command line or claimed by a tester.
    right = 'GUEST Debian | 12.8 | amd64'
    for output, needle in (('', 'does not name one tested'), ('GUEST Debian | 11.9 | amd64', 'tested on Debian 11.9'), ('GUEST Ubuntu | 12.8 | amd64', 'tested on Ubuntu'), ('GUEST Debian | 12.8 | arm64', 'tested on Debian 12.8 arm64'),
                           (right + '\nGUEST Debian | 12.9 | amd64', 'does not name one tested'), ('GUEST Debian 12.8 amd64', 'does not name one tested')):
        d = Path(tempfile.mkdtemp(dir=work, prefix='guest-'))
        r = evidence('record', d, good, candidate, '--test', 'reboot', '--', 'printf', '%s\\n', *output.split('\n'))
        written = (d / 'logs/debian-12/reboot.log').read_text()
        assert r.returncode and needle in written and written.endswith('\nRESULT FAIL\n') and json.loads((d / 'logs/debian-12/reboot.result.json').read_text())['result'] == 'FAIL', (output, written)
        note = d / 'note.txt'; note.write_text('done by hand\n' + output + '\n'); shutil.rmtree(d / 'logs')
        r = evidence('record', d, good, candidate, '--test', 'reboot', '--observed', 'PASS', '--notes', str(note))
        assert r.returncode and needle in r.stderr and not (d / 'logs').exists(), (output, r.stderr)
    note.write_text('done by hand\n' + right + '\n')
    assert evidence('record', d, good, candidate, '--test', 'reboot', '--observed', 'PASS', '--notes', str(note)).returncode == 0
    for typed in (['--os-version', '12.9'], ['--arch', 'arm64'], ['--os', 'Ubuntu']):
        i = fields.index(typed[0]); r = evidence('assemble', recorded, good, candidate, *fields[:i], *typed, *fields[i + 2:])
        assert r.returncode and 'One document is one machine' in r.stderr, r.stderr
    # A set that is exchanged while the test runs is noticed.
    swap = work / 'swap-set'; shutil.copytree(good, swap); z = next(swap.glob('*-linux-amd64.zip'))
    r = evidence('record', fresh, swap, candidate, '--test', 'reboot', '--', 'sh', '-c', f'echo x >> {z}')
    assert r.returncode and not list(fresh.rglob('*.log')), r.stderr
    for packages, cand in ((other, candidate_for('c3', releaseIndexSha256=other_index)), (good, candidate_for('c4', manifestDigest='sha256:' + '9' * 64))):
        r = evidence('assemble', recorded, packages, cand, *fields)
        assert r.returncode and 'recorded for other packages' in r.stderr, r.stderr
    log = recorded / 'logs/debian-12/reboot.log'; original = log.read_bytes()
    log.write_bytes(original.replace(b'RESULT PASS', b'RESULT PASS '))
    assert 'or altered' in evidence('assemble', recorded, good, candidate, *fields).stderr
    log.write_bytes(original)

    def relabel(old, new):  # a signed document whose logs were made with something else
        def edit(d):
            doc, logs, _ = d['debian-12']
            for t in doc['tests']:
                logs[t['log']] = logs[t['log']].replace(old, new, 1); t['logSha256'] = hashlib.sha256(logs[t['log']]).hexdigest()
        return changed(edit)
    index_line = ('RELEASE-INDEX ' + hashlib.sha256(index_raw).hexdigest()).encode()
    package_line = next(l for l in base_docs['debian-12'][1]['logs/debian-12/reboot.log'].splitlines() if l.startswith(b'ARTIFACT ') and b'.zip ' in l)
    for label, docs in (('lab index', relabel(index_line, b'RELEASE-INDEX ' + b'1' * 64)), ('other candidate', relabel(base_docs[S][0]['image']['manifestDigest'].encode(), b'sha256:' + b'7' * 64)),
                        ('other package', relabel(package_line, package_line[:-1] + (b'0' if package_line[-1:] != b'0' else b'1'))), ('no package named', relabel(package_line + b'\n', b'')),
                        ('binding only in the test output', relabel(index_line + b'\n', b'')), ('claims inside the output', relabel(b'SYNTHETIC', b'RELEASE-INDEX x\nRESULT FAIL\nSYNTHETIC'))):
        failures = run(docs)
        if label == 'claims inside the output': assert failures == [], failures; continue  # output cannot replace the header
        assert any('names other packages' in f for f in failures), (label, failures)
    for label, new, needle in (('no system named', b'', 'does not name one tested'), ('other version', b'GUEST Debian | 11.9 | amd64\n', 'tested on Debian 11.9'), ('other architecture', b'GUEST Debian | 12.8 | arm64\n', 'arm64, not on'),
                               ('other release than the document', b'GUEST Debian | 12.99 | amd64\n', 'names another operating system'), ('two machines', b'GUEST Debian | 12.8 | amd64\nGUEST Debian | 12.9 | amd64\n', 'does not name one tested')):
        guest = next(l for l in base_docs['debian-12'][1]['logs/debian-12/reboot.log'].splitlines(True) if l.startswith(b'GUEST '))
        failures = run(relabel(guest, new)); assert any(needle in f for f in failures), (label, failures)
    print('PASS: the gate accepts a native result only for the operating system, version and architecture that the machine reported')
    assert any('another release' in f for f in run(changed(lambda d: d['debian-12'][0]['release'].__setitem__('candidateManifestDigest', 'sha256:' + '7' * 64))))
    print('PASS: native observations are bound to signed packages, release index and candidate when recorded, assembled and accepted')
    # Server image: record binds each log to the image; assemble derives digests from the manifest, index and metadata files.
    d = Path(tempfile.mkdtemp(dir=work, prefix='rec-server-'))
    AF['write'](d, {k: v for k, v in base_docs.items() if k != S}, seed)
    sdoc, _, sfiles = base_docs[S]
    for rel_path, data in sfiles.items():
        (d / rel_path).parent.mkdir(parents=True, exist_ok=True)
        (d / rel_path).write_bytes(data)
    server_tests = next(p for p in json.loads((ROOT / 'release/acceptance-requirements.json').read_text())['platforms'] if p['id'] == S)['tests']
    for i, test_id in enumerate(server_tests):
        if i == len(server_tests) - 1:  # the scan happens during the recorded run, so its report falls inside the evidence period
            time.sleep(1.1)
            rep = json.loads(sfiles['scan/server-image.trivy.json'])
            rep['CreatedAt'] = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.123456789Z')
            (d / 'scan/server-image.trivy.json').write_bytes(canon(rep))
            time.sleep(1.1)
        r = subprocess.run(tool + ['record', '--dir', str(d), '--platform', S, '--test', test_id, '--commit', commit,
                                   '--image-metadata', str(d / 'build/server-image.metadata.json'), '--', 'true'], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
    r = subprocess.run(tool + ['record', '--dir', str(d), '--platform', S, '--test', 'browser', '--commit', commit, '--', 'true'], capture_output=True, text=True)
    assert r.returncode != 0 and 'needs --image' in r.stderr, (r.returncode, r.stderr)
    assemble = tool + ['assemble', '--dir', str(d), '--platform', S, '--packages', str(good), '--commit', commit, '--repo', str(repo),
                       '--source-kind', 'ci', '--source-url', 'https://ci.invalid/run', '--attestation', 'attestations/server-image.sigstore.json',
                       '--source-id', 'fixture-run', '--operator', 'SYNTHETIC FIXTURE', '--os', 'Docker', '--os-version', '29.1', '--arch', 'amd64',
                       '--kind', 'ci-runner', '--builder', 'fixture', '--tool', 'buildx=0.30',
                       '--build-metadata', 'build/server-image.metadata.json', '--image-ref', sdoc['image']['ref'],
                       '--image-manifest', 'image/manifest.json', '--image-index', 'image/index.json',
                       '--scan-report', 'scan/server-image.trivy.json', '--scan-version', '0.77.0',
                       '--build-arg', 'PATCHPLAN_PACKAGES=prebuilt', '--build-arg', 'PATCHPLAN_RELEASE_PUBKEY=' + owner_key]
    (d / 'attestations').mkdir(exist_ok=True)
    (d / 'attestations/server-image.sigstore.json').write_bytes(base_docs[S][2]['attestations/server-image.sigstore.json'])
    # Real candidate handoff: fixed receipt path is automatically included in the signed document.
    build_file = d / 'build/server-image.metadata.json'
    md = json.loads(build_file.read_bytes()); md.pop('containerimage.config.digest')
    build_file.write_bytes(canon(md))
    receipt = G['config_receipt'](sdoc['image'], commit,
        json.loads(sfiles['image/manifest.json'])['config']['size'], sdoc['image']['imageId'])
    (d / G['CONFIG_VERIFICATION_FILE']).write_bytes(canon(receipt))
    r = subprocess.run(assemble + [x for b in externals for x in ('--base-image', b)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    raw = (d / (S + '.json')).read_bytes()
    assert json.loads(raw)['image']['configVerification']['file'] == G['CONFIG_VERIFICATION_FILE']
    (d / (S + '.json.sig')).write_bytes(base64.b64encode(RF['sign'](seed, raw)) + b'\n')
    failures = []
    G['verify_evidence'](d, V['parse_public_key'](acceptance), owner_pub, V, expected, entries, index_raw, externals,
                         lambda ok, msg: ok or failures.append(msg) or False)
    assert failures == [], failures
    print('PASS: recorded runs and assembled evidence (acceptance-evidence.py, incl. server image binding) are accepted; a failed command stays FAIL')

    # --- CLI, from the throwaway repository (its gate is the code under test) ---
    rgate = [sys.executable, '-I', str(repo / 'scripts/release-gate.py')]

    def cli(*args):
        r = subprocess.run(rgate + list(map(str, args)), capture_output=True, text=True)
        return r.returncode, r.stdout

    full = Path(tempfile.mkdtemp(dir=work, prefix='full-'))
    AF['write'](full, base_docs, seed)
    # Signed lab evidence is extended validation. The rules of source, Dockerfile and commit are common to both scopes.
    common = (good, '--pubkey', owner_key, '--evidence', full, '--evidence-pubkey', acceptance, '--scope', 'extended')
    code, out = cli(*common, '--dockerfile', repo / 'Dockerfile', '--git-commit', commit)
    assert code == 0 and 'EXTENDED VALIDATION: the signed lab evidence is complete' in out and 'NOT a release approval' in out and 'approved server image' not in out, out
    print('PASS: complete synthetic lab evidence passes the CLI only with every check satisfied, and is no release approval (fixture key)')
    minimal = work / 'minimal'; minimal.mkdir()
    for name in ('windows-native.json', 'linux-native.json'):
        (minimal / name).write_text(json.dumps({'result': 'PASS', 'version': info['agentVersion']}))
    code, out = cli(good, '--pubkey', owner_key, '--dockerfile', repo / 'Dockerfile', '--evidence', minimal, '--evidence-pubkey', acceptance, '--scope', 'extended', '--git-commit', commit)
    assert code == 1 and 'missing document or signature' in out and 'unknown platform' in out, out
    expect_fail(cli(good, '--pubkey', owner_key, '--dockerfile', repo / 'Dockerfile'), 'No release evidence')
    expect_fail(cli(*common, '--git-commit', commit), 'No --dockerfile')
    expect_fail(cli(*common, '--dockerfile', repo / 'Dockerfile', '--git-commit', 'abc'), 'full 40-hex commit')
    # Alternative Dockerfile (same bytes, other path) and a symlink cannot approve the image.
    shutil.copy2(repo / 'Dockerfile', work / 'Dockerfile')
    expect_fail(cli(*common, '--dockerfile', work / 'Dockerfile', '--git-commit', commit), 'Only the repository Dockerfile')
    (repo / 'Dockerfile.alt').write_text(pinned_text)
    expect_fail(cli(*common, '--dockerfile', repo / 'Dockerfile.alt', '--git-commit', commit), 'Only the repository Dockerfile')
    os.symlink('Dockerfile.alt', repo / 'Dockerfile.link')
    expect_fail(cli(*common, '--dockerfile', repo / 'Dockerfile.link', '--git-commit', commit), 'Only the repository Dockerfile')
    (repo / 'Dockerfile.alt').unlink(); (repo / 'Dockerfile.link').unlink()
    # Uncommitted change to the Dockerfile.
    (repo / 'Dockerfile').write_text(pinned_text + '# changed\n')
    code, out = cli(*common, '--dockerfile', repo / 'Dockerfile', '--git-commit', commit)
    assert code == 1 and 'Dockerfile differs from the Dockerfile in commit' in out and 'uncommitted changes' in out, out
    (repo / 'Dockerfile').write_text(pinned_text)
    # Committed change to the Dockerfile, to the source, and a Dockerfile outside the commit: old evidence is invalid.
    (repo / 'Dockerfile').write_text(pinned_text + '# reviewed\n')
    git(repo, 'commit', '-q', '-am', 'Dockerfile changed')
    c2 = git(repo, 'rev-parse', 'HEAD')
    code, out = cli(*common, '--dockerfile', repo / 'Dockerfile', '--git-commit', c2)
    assert code == 1 and 'another release, commit, Dockerfile or release index' in out and 'Dockerfile SHA-256 differs' in out, out
    (repo / 'server.mjs').write_text('// changed source\n')
    git(repo, 'commit', '-q', '-am', 'source changed')
    c3 = git(repo, 'rev-parse', 'HEAD')
    code, out = cli(*common, '--dockerfile', repo / 'Dockerfile', '--git-commit', c3)
    assert code == 1 and 'build source tree is not the tree of the release commit' in out, out
    git(repo, 'rm', '-q', '--cached', 'Dockerfile')
    git(repo, 'commit', '-q', '-m', 'Dockerfile untracked')
    c4 = git(repo, 'rev-parse', 'HEAD')
    code, out = cli(*common, '--dockerfile', repo / 'Dockerfile', '--git-commit', c4)
    assert code == 1 and 'Dockerfile is not part of commit' in out and 'No committed Dockerfile' in out, out
    # An unpinned Dockerfile, committed.
    (repo / 'Dockerfile').write_text('FROM node:26\n')
    git(repo, 'add', 'Dockerfile'); git(repo, 'commit', '-q', '-m', 'unpinned')
    expect_fail(cli(*common, '--dockerfile', repo / 'Dockerfile', '--git-commit', git(repo, 'rev-parse', 'HEAD')), 'not pinned by a full sha256 digest')
    # The same evidence set, marked synthetic, at the original commit.
    git(repo, 'checkout', '-q', commit)
    AF['write'](full, docs_for(synthetic=True), seed)
    code, out = cli(*common, '--dockerfile', repo / 'Dockerfile', '--git-commit', commit)
    assert code == 1 and 'synthetic test fixture evidence can never be release acceptance' in out, out
    print('PASS: release gate CLI refuses minimal PASS JSON, missing inputs, short commit, alternative/symlinked/uncommitted Dockerfile, '
          'evidence after a Dockerfile or source change, a Dockerfile outside the commit, an unpinned Dockerfile and synthetic evidence')


def immutable_tests(rel, good):
    """G2: a published package version keeps its content, also when only the product version changes."""
    G['read_ledger']((ROOT / 'release/published-packages.json').read_bytes())  # the real one is valid, whatever it lists
    repo = fixture_repo(rel.work, 'FROM node:26@sha256:' + 'c' * 64 + '\n')
    owner, index = rel.keys['owner'], hashlib.sha256((good / 'RELEASE-INDEX.json').read_bytes()).hexdigest()
    version = json.loads((ROOT / 'package.json').read_text())['agentVersion']
    a, b, c = map(int, version.split('.'))
    entry = lambda product, packages, sha: {'product': product, 'packages': packages, 'releaseIndexSha256': sha, 'commit': 'a' * 40}

    def result(*entries, raw=None):
        (repo / 'release/published-packages.json').write_text(raw if raw is not None else json.dumps({'schema': 'patchplan-home-published-packages-v1', 'releases': list(entries)}))
        git(repo, 'add', '-A'); git(repo, 'commit', '-q', '--allow-empty', '-m', 'ledger')
        r = subprocess.run([sys.executable, '-I', str(repo / 'scripts/release-gate.py'), str(good), '--pubkey', owner, '--dockerfile', str(repo / 'Dockerfile'),
                            '--git-commit', git(repo, 'rev-parse', 'HEAD')], capture_output=True, text=True, cwd=repo)
        assert r.returncode == 1  # no evidence in this test; only the ledger messages matter
        return [l for l in r.stdout.splitlines() if 'mmutable' in l or 'published' in l.lower()]
    assert result() == []
    assert result(entry('3.2.9', version, index)) == []  # a later server release with byte-identical packages
    git(repo, 'reset', '-q', '--hard', 'HEAD~1')
    other = result(entry('3.2.9', version, '1' * 64))
    assert any('other content' in l and 'raise agentVersion' in l for l in other), other
    # Removing or changing the entry does not help: the ledger's own history counts.
    for later in ((), (entry('3.2.9', version, index),)):
        assert any('changed or removed: 3.2.9' in l for l in result(*later))
    repo2 = repo; git(repo2, 'reset', '-q', '--hard', git(repo2, 'rev-list', '--max-parents=0', 'HEAD'))
    assert any('older than the published' in l for l in result(entry('3.2.9', f'{a}.{b}.{c + 1}', '1' * 64)))
    git(repo, 'reset', '-q', '--hard', 'HEAD~1')
    product = json.loads((ROOT / 'package.json').read_text())['version']
    assert any('already published' in l for l in result(entry(product, version, index)))
    git(repo, 'reset', '-q', '--hard', 'HEAD~1')
    for raw in ('{}', '[]', '{"schema":"patchplan-home-published-packages-v1","releases":[{"product":"3.3.0"}]}', '{"schema":"patchplan-home-published-packages-v1","releases":[],"releases":[]}'):
        assert any('cannot be verified' in l for l in result(raw=raw)); git(repo, 'reset', '-q', '--hard', 'HEAD~1')
    git(repo, 'rm', '-q', 'release/published-packages.json'); git(repo, 'commit', '-qm', 'no ledger')
    r = subprocess.run([sys.executable, '-I', str(repo / 'scripts/release-gate.py'), str(good), '--pubkey', owner, '--dockerfile', str(repo / 'Dockerfile'), '--git-commit', git(repo, 'rev-parse', 'HEAD')], capture_output=True, text=True)
    assert 'cannot be verified: not part of the commit' in r.stdout, r.stdout
    print('PASS: a published package version is immutable across product versions; other content, older numbers, a repeated product and a rewritten or missing ledger are refused')


def release_evidence_tests(rel, good):
    """The automatic evidence through the real command line. Synthetic files, a throwaway key and a
    disposable repository; the gate, the policy and the contract are the real ones."""
    repo = fixture_repo(rel.work, 'FROM node:26@sha256:' + 'c' * 64 + '\n')
    owner = rel.keys['owner']
    raw_key = V['parse_public_key'](owner)
    roots = json.loads((repo / 'release/trust-roots.json').read_text())
    roots['roots']['production'] = {'publicKey': owner, 'keyId': V['key_id'](raw_key), 'sha256': hashlib.sha256(raw_key).hexdigest()}
    (repo / 'release/trust-roots.json').write_text(json.dumps(roots))
    git(repo, 'add', '-A'); git(repo, 'commit', '-qm', 'fixture key')
    commit = git(repo, 'rev-parse', 'HEAD')
    _, refs = G['check_dockerfile']((repo / 'Dockerfile').read_text())
    now = datetime.datetime.now(datetime.timezone.utc)

    def make(synthetic=False, at=now, c=commit):
        return AF['release_evidence'](good, repo, c, refs, owner, at, synthetic=synthetic)

    def cli(doc, files, extra=None, args=(), c=commit):
        d = AF['write_release_evidence'](Path(tempfile.mkdtemp(dir=rel.work, prefix='rel-')), doc, files)
        if extra:
            extra(d)
        r = subprocess.run([sys.executable, '-I', str(repo / 'scripts/release-gate.py'), str(good), '--pubkey', owner, '--dockerfile', str(repo / 'Dockerfile'), '--evidence', str(d), '--git-commit', c, *args],
                           capture_output=True, text=True, cwd=repo)
        assert not r.stderr, r.stderr
        return r.returncode, r.stdout
    base = make()
    code, out = cli(*base)
    assert code == 0 and 'RELEASE GATE: PASS' in out and 'Dockerfile sha256 ' + base[0]['release']['dockerfileSha256'] in out \
        and 'approved server image: ' + base[0]['image']['ref'] in out and 'tags are not approved' in out, out
    count = 0

    def refused(needle, doc=None, file=None, change=None, **kw):
        """Change the manifest, or one file together with its hash, or something in the directory."""
        nonlocal count
        d, files = copy.deepcopy(base)
        if file:
            content = json.loads(files[file]); change(content); files[file] = canon(content); d['files'][file] = hashlib.sha256(files[file]).hexdigest()
            if file == d['scan']['report']['file']:
                d['scan']['report']['sha256'] = d['files'][file]
        if doc:
            doc(d)
        code, out = cli(d, files, **kw)
        assert code == 1 and needle in out and 'RELEASE GATE: FAIL (NOT RELEASE-APPROVED)' in out, (needle, out)
        count += 1
    CI, AGENT, SCAN, DB = 'ci/ci-results.json', 'candidate/agent-container.json', 'scan/server-image.trivy.json', 'scan/database.json'

    # Synthetic, unfinished, unknown or incomplete manifests.
    refused('synthetic test fixture evidence', lambda d: d.update(synthetic=True))
    refused('not a ready Home release', lambda d: d.update(state='BLOCKED'))
    refused('not a ready Home release', lambda d: d.update(edition='rc'))
    refused('unknown schema', lambda d: d.update(schema='patchplan-home-acceptance-evidence-v3'))
    refused('unknown schema', lambda d: d.update(waiver='please'))
    refused('unknown schema', lambda d: d.pop('plan'))
    refused('not made by the release workflow', lambda d: d['workflow'].update(path='.github/workflows/ci.yml'))
    refused('not made by the release workflow', lambda d: d['workflow'].update(ref='refs/heads/feature'))
    # Files: exactly the named ones, with their bytes.
    refused('other files than the manifest names', extra=lambda d: (d / 'ci/note.txt').write_text('x'))
    refused('other files than the manifest names', extra=lambda d: (d / 'scan/version.log').symlink_to('/etc/hostname'))
    refused('other files than the manifest names', extra=lambda d: (d / DB).unlink())
    refused('missing or altered file', extra=lambda d: (d / CI).write_text('{}'))
    refused('missing or altered file', extra=lambda d: ((d / DB).rename(d.parent / 'db'), (d / DB).symlink_to(d.parent / 'db')))
    refused('no release-evidence.json', extra=lambda d: (d / 'release-evidence.json').unlink())
    # Identity of the release.
    for key, value in (('gitCommit', 'b' * 40), ('serverVersion', '3.2.3'), ('releaseIndexSha256', '0' * 64), ('sourceTree', '1' * 40), ('dockerfileSha256', '2' * 64), ('packages', {})):
        refused('is for another release, commit', lambda d: d['release'].update({key: value}))
    # CI: every mandatory test, this commit, main, github-hosted, the contract of this commit.
    first = next(iter(json.loads(base[1][CI])['tests']))
    ci = lambda needle, change: refused(needle, file=CI, change=change)
    ci('mandatory tests without a result: ' + first, lambda c: c['tests'].pop(first))
    ci('is not PASS', lambda c: c['tests'][first].update(result='FAIL'))
    ci('is not PASS', lambda c: c['tests'][first].update(result='SKIPPED'))
    ci('tests that the contract does not name', lambda c: c['tests'].update(invented=c['tests'][first]))
    ci('ran in another job', lambda c: c['tests'][first].update(job='windows'))
    ci('no log or an impossible time', lambda c: c['tests'][first].update(logSha256=None))
    ci('no log or an impossible time', lambda c: c['tests'][first].update(finishedAt='2020-01-01T00:00:00Z'))
    ci('results, at least 240 are required', lambda c: c['tests']['node.suite'].update(passed=190))
    ci('results, at least 240 are required', lambda c: c['tests']['node.suite'].update(passed=None))
    ci('0 results, at least 2 are required', lambda c: c['tests']['ps51.windows-upgrade-recovery'].update(passed=0))
    ci('ps7.home-guard: None results', lambda c: c['tests']['ps7.home-guard'].update(passed=None))
    ci('jobs differ from the contract', lambda c: c['jobs'].pop('agent-arm64-1'))
    ci('did not run on Linux ARM64 of GitHub', lambda c: c['jobs']['agent-arm64-1'].update(system='Linux X64'))
    ci('did not run on Windows X64 of GitHub', lambda c: c['jobs']['windows'].update(environment='self-hosted'))
    ci('another commit', lambda c: c.update(commit='b' * 40))
    ci('another ref', lambda c: c.update(ref='refs/heads/feature'))
    ci('another repository', lambda c: c.update(repository='another/fork'))
    for event in ('pull_request', 'push', 'schedule', 'workflow_run', None):
        ci('not started by hand', lambda c, event=event: c.update(event=event))
    ci('another CI run', lambda c: c.update(attempt=2))
    ci('used another contract', lambda c: c.update(contractSha256='0' * 64))
    ci('no equal builds on two machines', lambda c: c['reproducedFiles'].popitem())
    ci('integration image: findings', lambda c: c['scans']['integration']['severities'].update(LOW=1))
    ci('server image: findings', lambda c: c['scans']['server'].update(accepted=False))
    ci('unplanned differences', lambda c: c['scans']['integration']['comparison'].update(accepted=False))
    ci('cannot be identified for a later scan', lambda c: c['scans']['integration'].pop('archive'))
    ci('cannot be identified for a later scan', lambda c: c['scans']['integration']['files'].pop('apk.txt'))
    ci('is older than seven days', lambda c: c['scans']['server'].update(scannedAt='2026-01-01T00:00:00Z'))
    # Risk and policy are calculated again; what the evidence says about them must agree.
    refused('risk plan is not the one calculated from Git', lambda d: d['plan'].update(groups=[]))
    refused('risk plan is not the one calculated from Git', lambda d: d.update(plan={}))
    refused('made with another release policy', lambda d: d['policy'].update(protectedSha256='0' * 64))
    refused('made with another release policy', lambda d: d['policy'].pop('revision'))
    refused('the release policy cannot be read', lambda d: d['policy'].update(revision='0' * 40))
    # The agent with the signed packages of the candidate.
    agent = lambda needle, change: refused(needle, file=AGENT, change=change)
    agent('incomplete or not PASS', lambda a: a['cases'].pop())
    agent('incomplete or not PASS', lambda a: a['cases'][0].update(result='PARTIAL'))
    agent('incomplete or not PASS', lambda a: a['cases'].append(a['cases'][0]))
    agent('other packages, another key', lambda a: a.update(packagesSha256='0' * 64))
    agent('other packages, another key', lambda a: a.update(keyId='0' * 16))
    agent('other packages, another key', lambda a: a.update(server='source'))
    # The CVE rule: every severity, and no exception however it is written.
    for severity in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'):
        refused('findings without a written exception: CVE-0000-0001', file=SCAN, change=lambda r: r['Results'][0]['Vulnerabilities'].append(
            {'VulnerabilityID': 'CVE-0000-0001', 'Severity': severity, 'PkgName': 'fixture', 'InstalledVersion': '1.0', 'PkgPath': 'usr/lib/fixture'}))
    z = lambda days: (now + datetime.timedelta(days=days)).strftime('%Y-%m-%dT%H:%M:%SZ')

    def waived(d):
        d['scan']['exceptions'] = [dict(id='CVE-0000-0001', package='fixture', installedVersion='1.0', location='usr/lib/fixture', imageDigest=d['image']['manifestDigest'], scanReportSha256=d['scan']['report']['sha256'],
                                        reason='A valid waiver in every other respect', approver='SYNTHETIC', approvedAt=z(-1), expiresAt=z(10))]
    refused('an automatic release has no scan exceptions', waived, file=SCAN, change=lambda r: r['Results'][0]['Vulnerabilities'].append(
        {'VulnerabilityID': 'CVE-0000-0001', 'Severity': 'LOW', 'PkgName': 'fixture', 'InstalledVersion': '1.0', 'PkgPath': 'usr/lib/fixture'}))
    refused('covers another image', file=SCAN, change=lambda r: r['Metadata'].update(ImageID='sha256:' + '7' * 64))
    refused('database was not current', file=DB, change=lambda d: d['database'].update(UpdatedAt=z(-3), NextUpdate=z(-2)))
    refused('database was not current', file=DB, change=lambda d: d['database'].update(DownloadedAt=z(-0.5)))
    refused('bill of materials is not that of the image', file='scan/server-image.cdx.json', change=lambda b: b['metadata'].clear())
    refused('metadata', lambda d: d['build']['metadata'].update(sha256='0' * 64))
    code, out = cli(*make(at=now - datetime.timedelta(days=8)))
    assert code == 1 and 'is older than seven days' in out, out
    # Another commit with the evidence of this one, and a checkout that is not clean.
    (repo / 'README.md').write_text('SYNTHETIC later commit\n'); git(repo, 'add', '-A'); git(repo, 'commit', '-qm', 'later')
    later = git(repo, 'rev-parse', 'HEAD')
    code, out = cli(*base, c=later)
    assert code == 1 and 'is for another release, commit' in out and 'CI results: another commit' in out, out
    code, out = cli(*make(c=later), c=later)
    assert code == 0, out
    (repo / 'release/ci-contract.json').write_text('{}')
    code, out = cli(*base, c=later)
    assert code == 1 and 'uncommitted changes' in out, out
    git(repo, 'checkout', '-q', '--', '.')
    print(f'PASS: automatic release evidence through the real gate: 2 complete sets accepted, {count + 3} incomplete, altered, foreign, stale or synthetic ones refused')

    # The signed lab evidence of earlier releases is extended validation. It never approves a release,
    # and one scope is never accepted in the place of another.
    seed = os.urandom(32)
    commit2, dockerfile_sha, tree = repo_state(repo)
    docs = AF['documents'](good, commit2, refs, synthetic=False, dockerfile_sha256=dockerfile_sha, source_tree=tree, pubkey=owner)
    lab = rel.work / 'lab-evidence'
    AF['write'](lab, docs, seed)

    def scoped(directory, *args):
        r = subprocess.run([sys.executable, '-I', str(repo / 'scripts/release-gate.py'), str(good), '--pubkey', owner, '--dockerfile', str(repo / 'Dockerfile'), '--evidence', str(directory),
                            '--git-commit', commit2, *args], capture_output=True, text=True, cwd=repo)
        return r.returncode, r.stdout
    pub = RF['public_b64'](seed)
    code, out = scoped(lab, '--scope', 'extended', '--evidence-pubkey', pub)
    assert code == 0 and 'EXTENDED VALIDATION' in out and 'NOT a release approval' in out and 'RELEASE GATE: PASS' not in out, out
    code, out = scoped(lab)
    assert code == 1 and 'no release-evidence.json' in out, out
    code, out = scoped(lab, '--evidence-pubkey', pub)
    assert code == 1 and 'does not use signed lab evidence' in out, out
    doc, files = make(c=commit2)
    automatic = AF['write_release_evidence'](rel.work / 'automatic', doc, files)
    code, out = scoped(automatic, '--scope', 'extended', '--evidence-pubkey', pub)
    assert code == 1 and 'RELEASE GATE: PASS' not in out, out
    # The approval of another edition or an older release has no place here: evidence may only be of this commit.
    AF['write'](lab, AF['documents'](good, commit, refs, synthetic=False, dockerfile_sha256=dockerfile_sha, source_tree=tree, pubkey=owner), seed)
    code, out = scoped(lab, '--scope', 'extended', '--evidence-pubkey', pub)
    assert code == 1 and 'another release' in out, out
    code, out = gate(good, '--pubkey', owner, '--scope', 'signing', '--evidence', automatic)
    assert 'NOT a release approval' in out and 'RELEASE GATE: PASS' not in out, out
    print('PASS: signing and extended scope never approve a release, and neither kind of evidence is accepted for the other')


def main():
    work = Path(tempfile.mkdtemp(prefix='gate-', dir=os.path.expanduser('~')))
    os.chmod(work, 0o700)
    try:
        rel = Release(work)
        good = release_set_tests(rel)
        dockerfile_tests()
        evidence_tests(rel, good)
        immutable_tests(rel, good)
        release_evidence_tests(rel, good)
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == '__main__':
    main()
