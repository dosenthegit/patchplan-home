"""N-16: two clean builds from the same source give byte-identical binaries and packages.

Builds Guard, the Linux agent (amd64, arm64) and the Windows helper twice in fresh temporary
directories with the Dockerfile's flags, packages both with build.py and compares every byte.
Uses the local Go toolchain; when it is older than agents/go/go.mod requires, agents/go/alt.mod
(same module, older go line) must exist and the deviation is reported.
With --output FILE it writes the hash of every file. CI compares the lists of two machines, amd64 and arm64.
"""
import argparse
import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def go_env(cache):
    return dict(os.environ, CGO_ENABLED='0', GOTOOLCHAIN='local', GOFLAGS='-mod=mod', GOCACHE=str(cache), GOPATH=str(cache / 'gopath'))


def build_all(out, cache):
    out.mkdir()
    info = json.loads((ROOT / 'package.json').read_text())
    version = info['components']['linux']
    env = go_env(cache)
    local = subprocess.run(['go', 'env', 'GOVERSION'], capture_output=True, text=True, check=True).stdout.strip()
    required = re.search(r'^go (\S+)$', (ROOT / 'agents/go/go.mod').read_text(), re.M).group(1)
    modfile = []
    if tuple(map(int, local[2:].split('.')[:2])) < tuple(map(int, required.split('.')[:2])):
        alt = ROOT / 'agents/go/alt.mod'
        if not alt.exists():
            raise SystemExit(f'BLOCKED: Go {required} required, {local} available and no agents/go/alt.mod')
        modfile = ['-modfile=alt.mod']
    for arch in ('amd64', 'arm64'):
        subprocess.run(['go', 'build', *modfile, '-trimpath', '-ldflags=-s -w -X main.version=' + version,
                        '-o', str(out / f'patchplan-agent-linux-{arch}'), '.'], cwd=ROOT / 'agents/go', check=True,
                       env=dict(env, GOOS='linux', GOARCH=arch))
    subprocess.run(['go', 'build', '-trimpath', '-ldflags=-s -w', '-o', str(out / 'patchplan-windows-inventory.exe'), '.'],
                   cwd=ROOT / 'agents/windows/go', check=True, env=dict(env, GOOS='windows', GOARCH='amd64'))
    for target in ('linux-amd64', 'linux-arm64', 'windows-amd64'):
        goos, goarch = target.split('-')
        subprocess.run(['go', 'build', '-trimpath', '-o', str(out / f'guard-{target}'), '.'], cwd=ROOT / 'guard', check=True,
                       env=dict(env, GOOS=goos, GOARCH=goarch))
    runpy.run_path(str(ROOT / 'packaging/build.py'))['package'](ROOT, out, out / 'packages')
    return local, bool(modfile)


def digests(folder):
    return {str(p.relative_to(folder)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(folder.rglob('*')) if p.is_file()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--output', type=Path)
    output = ap.parse_args().output
    if not shutil.which('go'):
        raise SystemExit('BLOCKED: Go toolchain missing')
    work = Path(tempfile.mkdtemp(prefix='pph-repro-'))
    try:
        # Separate caches: the second build must not reuse objects from the first.
        local, deviated = build_all(work / 'a', work / 'cache-a')
        build_all(work / 'b', work / 'cache-b')
        a, b = digests(work / 'a'), digests(work / 'b')
        assert a.keys() == b.keys(), (sorted(set(a) ^ set(b)))
        different = [name for name in a if a[name] != b[name]]
        assert not different, 'Not reproducible: ' + ', '.join(different)
        if output:
            assert not deviated, 'the required Go version is needed for a comparison'
            output.write_text(json.dumps(a, indent=1, sort_keys=True) + '\n')
        print(f'PASS: two clean builds identical ({len(a)} files) with {local}' + (' (alt.mod toolchain deviation)' if deviated else ''))
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == '__main__':
    main()
