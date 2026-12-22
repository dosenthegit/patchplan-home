#!/usr/bin/env python3
"""Controlled lab releases. Lab keys only; never a production or acceptance key, never published.

  releases.py --work /lab/releases [--base]

Writes to --work (outside the repository):
  next/     the current source with the next package version, signed with a new lab key
  foreign/  the same package signed with an unrelated key (a compromised server's own key)
  base/     only with --base: the current version signed with a lab key, for development runs when no
            production-signed candidate exists. Results with base/ are never release evidence.
  lab-release.json  key IDs and paths for lab.json
Needs Go (the Dockerfile's version), Python 3.12 and git. Output directories must not exist.
"""
import argparse, json, os, re, runpy, shutil, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(*args, **kw): return subprocess.run(list(map(str, args)), check=True, **kw)


def binaries(out):
    """The same commands as the go-agent stage of the Dockerfile."""
    out.mkdir(); version = json.loads((ROOT / 'package.json').read_text())['components']['linux']
    env = {**os.environ, 'CGO_ENABLED': '0', 'GOTOOLCHAIN': 'local'}
    want = re.search(r'golang:(\d+\.\d+\.\d+)-', (ROOT / 'Dockerfile').read_text())[1]
    if f'go{want} ' not in subprocess.check_output(['go', 'version'], text=True, env=env): sys.exit(f'Go {want} is required')
    for arch in ('amd64', 'arm64'):
        run('go', 'build', '-trimpath', f'-ldflags=-s -w -X main.version={version}', '-o', out / f'patchplan-agent-linux-{arch}', '.', cwd=ROOT / 'agents/go', env={**env, 'GOOS': 'linux', 'GOARCH': arch})
    run('go', 'build', '-trimpath', '-ldflags=-s -w', '-o', out / 'patchplan-windows-inventory.exe', '.', cwd=ROOT / 'agents/windows/go', env={**env, 'GOOS': 'windows', 'GOARCH': 'amd64'})
    for target in ('linux-amd64', 'linux-arm64', 'windows-amd64'):
        system, arch = target.split('-'); run('go', 'build', '-trimpath', '-o', out / f'guard-{target}', '.', cwd=ROOT / 'guard', env={**env, 'GOOS': system, 'GOARCH': arch})
    run('go', 'build', '-trimpath', '-o', out.parent / 'release-sign', '.', cwd=ROOT / 'tools/release-sign', env=env)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--work', type=Path, required=True); ap.add_argument('--base', action='store_true'); a = ap.parse_args()
    work = a.work.resolve()
    if ROOT == work or ROOT in work.parents: sys.exit('Keep lab keys and releases outside the repository')
    work.mkdir(mode=0o700, parents=True); os.umask(0o077); binaries(work / 'bin'); tool = work / 'release-sign'
    build = runpy.run_path(str(ROOT / 'packaging/build.py'))['package']
    current = json.loads((ROOT / 'package.json').read_text())['agentVersion']
    major, minor, patch = map(int, current.split('.')); following = f'{major}.{minor}.{patch + 1}'
    known = {r['publicKey'] for r in json.loads((ROOT / 'release/trust-roots.json').read_text())['roots'].values()}
    info = {'current': current, 'next_version': following}
    for name, version in [('next', following), ('foreign', following)] + ([('base', current)] if a.base else []):
        source = work / ('source-' + name); names = subprocess.check_output(['git', '-C', str(ROOT), 'ls-files', '-co', '--exclude-standard', 'package.json', 'agents', 'guard', 'packaging'], text=True).splitlines()
        for n in names:
            if (ROOT / n).is_file(): (source / n).parent.mkdir(parents=True, exist_ok=True); shutil.copyfile(ROOT / n, source / n)
        doc = json.loads((source / 'package.json').read_text()); doc['agentVersion'] = version; (source / 'package.json').write_text(json.dumps(doc))
        kid, pub = subprocess.check_output([str(tool), 'keygen', str(work / (name + '.pem'))], text=True).split()
        if pub in known: sys.exit('A lab key must never be a committed trust root')
        os.environ.update(PATCHPLAN_RELEASE_KEY=str(work / (name + '.pem')), PATCHPLAN_RELEASE_PUBKEY=pub, PATCHPLAN_RELEASE_SIGN_TOOL=str(tool))
        build(source, work / 'bin', work / name); shutil.rmtree(source); info[name] = {'key': pub, 'key_id': kid, 'directory': str(work / name)}
    (work / 'lab-release.json').write_text(json.dumps(info, indent=1) + '\n'); print(json.dumps(info, indent=1))


main()
