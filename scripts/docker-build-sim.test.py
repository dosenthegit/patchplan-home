"""K-10/K-11: the Docker build's stage layouts, reconstructed by scripts/docker-build-sim.py.

SIMULATION, not a Docker build: it proves that each stage receives the files its commands need
and that the signed-package stage verifies and refuses packages as intended.
"""
import json
import os
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
T = runpy.run_path(str(ROOT / 'scripts/release-gate.test.py'))
SIM = [sys.executable, '-I', str(ROOT / 'scripts/docker-build-sim.py')]


def sim(*args, dockerfile=None, dockerignore=None):
    cmd = SIM + list(map(str, args))
    if dockerfile:
        cmd += ['--dockerfile', str(dockerfile)]
    if dockerignore:
        cmd += ['--dockerignore', str(dockerignore)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def prebuilt(work, packages, pubkey, dockerfile=None):
    return sim('--target', 'packages-prebuilt', '--build-arg', 'PATCHPLAN_PACKAGES=prebuilt', '--build-arg', 'PATCHPLAN_RELEASE_PUBKEY=' + pubkey,
               '--add-context', f'{packages}=release-packages', dockerfile=dockerfile)


def check_go_stage_layout(work):
    # K-22: the simulator substitutes fixture Go binaries, so check the real
    # cross-language test dependency in the reconstructed stage explicitly.
    stage_work = work / 'go-layout'
    r = subprocess.run(SIM + ['--target', 'go-agent', '--work', str(stage_work)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    source = stage_work / 'stage-go-agent/src'
    verifier = source / 'packaging/release_verify.py'
    assert verifier.is_file(), 'Go stage lacks the bootstrap verifier'
    assert verifier.read_bytes() == (ROOT / 'packaging/release_verify.py').read_bytes()
    # Resolve the fixture path exactly as guard/crosscheck_test.go does.
    r = subprocess.run([sys.executable, '-I', '-c',
                        "import runpy; v=runpy.run_path('../packaging/release_verify.py'); "
                        "assert v['required_package_files']('linux-amd64'); "
                        "assert v['canonical']({'x': 1}) == b'{\"x\":1}'"],
                       cwd=source / 'guard', capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    print('PASS (simulation): Go stage contains the actual Python verifier, loadable from the Guard test directory')


def check_package_permissions(work, good, pubkey):
    # K-27: preserve the RC1 input mode through simulated COPY, exercise the
    # common Dockerfile stage for both modes, and inspect its exact file modes.
    good.chmod(0o700)
    for p in good.iterdir():
        p.chmod(0o600)
    for mode in ('prebuilt', 'build'):
        stage_work = work / ('permissions-' + mode)
        args = ['--target', 'packages', '--work', str(stage_work), '--build-arg', 'PATCHPLAN_PACKAGES=' + mode]
        if mode == 'prebuilt':
            args += ['--build-arg', 'PATCHPLAN_RELEASE_PUBKEY=' + pubkey, '--add-context', f'{good}=release-packages']
        r = subprocess.run(SIM + args, capture_output=True, text=True, umask=0o077)
        assert r.returncode == 0, r.stdout + r.stderr
        before = stage_work / ('stage-packages-' + mode) / 'packages'
        after = stage_work / 'stage-packages/packages'
        try:
            assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in before.iterdir()), 'RC1 mode was not reproduced'
            assert stat.S_IMODE(after.stat().st_mode) == 0o555
            assert set(p.name for p in after.iterdir()) == set(p.name for p in before.iterdir())
            for p in after.iterdir():
                assert p.is_file() and not p.is_symlink() and stat.S_IMODE(p.stat().st_mode) == 0o444, p
                assert p.read_bytes() == (before / p.name).read_bytes(), 'package bytes changed'
        finally:
            # The simulator runs as a host user and must be able to remove the
            # test tree. This has no effect on the actual Docker image.
            after.chmod(0o700)
        print('PASS (simulation): ' + mode + ' input files 0600 -> public files 0444 and directory 0555; bytes unchanged')

    # Reconstruct the original RC1 mistake to show that the tested input
    # really does produce 0400 rather than the required 0444.
    broken = work / 'Dockerfile.old-permissions'
    text = (ROOT / 'Dockerfile').read_text()
    old = 'find /packages -type f -exec chmod 0444 {} + && chmod 0555 /packages'
    assert old in text
    broken.write_text(text.replace(old, 'chmod -R a-w /packages'))
    bad_work = work / 'old-permissions'
    code, out = sim('--target', 'packages', '--work', bad_work, '--build-arg', 'PATCHPLAN_PACKAGES=prebuilt',
                    '--build-arg', 'PATCHPLAN_RELEASE_PUBKEY=' + pubkey, '--add-context',
                    f'{good}=release-packages', dockerfile=broken)
    assert code == 0, out
    bad = bad_work / 'stage-packages/packages'
    try:
        assert all(stat.S_IMODE(p.stat().st_mode) == 0o400 for p in bad.iterdir())
    finally:
        bad.chmod(0o700)
    print('PASS (negative simulation): old write-bit-only command reproduces unreadable root-owned file modes')

    # The signing scope checks contents; the final normalization must also
    # reject a metadata symlink, even when its target has the expected bytes.
    linked = work / 'linked'
    shutil.copytree(good, linked)
    trust = linked / 'RELEASE-TRUST.txt'
    outside = work / 'trust-copy.txt'
    outside.write_bytes(trust.read_bytes())
    trust.unlink()
    trust.symlink_to(outside)
    code, out = sim('--target', 'packages', '--build-arg', 'PATCHPLAN_PACKAGES=prebuilt',
                    '--build-arg', 'PATCHPLAN_RELEASE_PUBKEY=' + pubkey, '--add-context', f'{linked}=release-packages')
    assert code == 1 and 'stage packages: RUN failed' in out, out
    print('PASS (negative simulation): package normalization refuses a metadata symlink')


def main():
    work = Path(tempfile.mkdtemp(prefix='docker-sim-test-', dir=os.path.expanduser('~')))
    try:
        check_go_stage_layout(work)
        rel = T['Release'](work)
        good = rel.signed(work / 'good')
        owner, attacker = rel.keys['owner'], rel.keys['attacker']
        check_package_permissions(work, good, owner)

        # K-10: the signed-package stage has every file the gate needs and verifies the packages.
        code, out = prebuilt(work, good, owner)
        assert code == 0 and 'NOT a release approval' in out and 'SIMULATION: PASS' in out, out
        import hashlib
        index_sha=hashlib.sha256((good/'RELEASE-INDEX.json').read_bytes()).hexdigest()
        for value, expected in ((index_sha,0),('0'*64,1)):
            code,out=sim('--target','packages-prebuilt','--build-arg','PATCHPLAN_PACKAGES=prebuilt',
                         '--build-arg','PATCHPLAN_RELEASE_PUBKEY='+owner,
                         '--build-arg','PATCHPLAN_RELEASE_INDEX_SHA256='+value,
                         '--add-context',f'{good}=release-packages')
            assert code==expected and (code==0 or 'Signed release index hash differs' in out),out
        print('PASS (simulation): exact signed release index hash accepted; wrong hash refused')
        # The same stage without package.json (the 3.3.0 cross-review state) fails, as a real build would.
        broken = work / 'Dockerfile.no-package-json'
        text = (ROOT / 'Dockerfile').read_text()
        stage = text[text.index('AS packages-prebuilt'):text.index('FROM packages-${PATCHPLAN_PACKAGES}')]
        assert 'COPY package.json package.json' in stage, 'packages-prebuilt must copy package.json'
        broken.write_text(text.replace(stage, stage.replace('COPY package.json package.json\n', '')))
        code, out = prebuilt(work, good, owner, dockerfile=broken)
        assert code == 1 and "No such file or directory: '" in out and 'package.json' in out, out
        # Component verification stays: refused packages.
        evil = rel.signed(work / 'evil', 'attacker')
        code, out = prebuilt(work, evil, owner)
        assert code == 1 and 'RELEASE GATE (signing scope): FAIL' in out, out
        code, out = prebuilt(work, good, attacker)
        assert code == 1 and 'RELEASE GATE (signing scope): FAIL' in out and 'Release index: Not a Patchplan Home release index' in out, out  # index keyId is not the pinned key

        def variant(name, change):
            d = work / name
            shutil.copytree(good, d)
            change(d)
            return d
        tampered = variant('tampered', lambda d: zipfile.ZipFile(next(d.glob('*-linux-amd64.zip')), 'a').writestr('x.sh', 'x'))
        assert prebuilt(work, tampered, owner)[0] == 1

        def wrong_component(d):
            z = next(d.glob('*-linux-arm64.zip'))
            files = {n: b'fixture ' + n.encode() for n in T['V']['required_package_files']('linux-arm64')}
            platform, arch = 'linux', 'arm64'
            import base64, hashlib
            pub = base64.b64decode(owner)
            doc = dict(schema='patchplan-home-release-v2', product='patchplan-home', edition='home', platform=platform, arch=arch, target='linux-arm64',
                       version='3.2.0', components=dict(agent='3.1.9', guard='3.2.0', api=1),
                       files=[dict(name=n, size=len(b), sha256=hashlib.sha256(b).hexdigest()) for n, b in sorted(files.items())], keyId=T['V']['key_id'](pub))
            raw = T['V']['canonical'](doc)
            with zipfile.ZipFile(z, 'w') as f:
                for n, b in sorted({**files, 'release.json': raw, 'release.sig': rel.sign(raw)}.items()):
                    info = zipfile.ZipInfo(n); info.external_attr = 0o100600 << 16
                    f.writestr(info, b)
            rel.resign(d)
        code, out = prebuilt(work, variant('component', wrong_component), owner)
        assert code == 1 and 'Package component versions differ' in out, out
        code, out = prebuilt(work, variant('incomplete', lambda d: (next(d.glob('*-windows-amd64.zip')).unlink(), rel.resign(d))), owner)
        assert code == 1 and 'does not list exactly the files of a complete release' in out, out
        print('PASS (simulation): packages-prebuilt has package.json and the gate verifies signed packages; without package.json the stage '
              'fails; foreign key, tampered, wrong component version and incomplete releases are refused; signing scope is not approval')

        # K-11: the build context carries exactly the workflow file the static workflow check needs.
        ctx = work / 'ctx'
        files = runpy.run_path(str(ROOT / 'scripts/docker-build-sim.py'))['build_context'](ROOT, ROOT / '.dockerignore', [], ctx)
        assert '.github/workflows/ci.yml' in files and not [f for f in files if f.startswith('.github/') and f != '.github/workflows/ci.yml'], files
        assert 'compose.yaml' in files, 'test-node needs compose.yaml (frontend-safety version check)'
        assert not [f for f in files if f.endswith(('.pem', '.key', '.sqlite', '.env')) or f.startswith('release-packages/') or f == 'agents/go/alt.mod'], files
        mini = work / 'Dockerfile.workflow'
        mini.write_text('FROM python:3.12-slim AS t\nWORKDIR /repo\nCOPY . .\nRUN python3 -I scripts/ci-workflow.test.py && python3 -I scripts/ci-migration.test.py\nFROM scratch AS final\n')
        code, out = sim('--target', 't', dockerfile=mini)
        assert code == 0, out
        without = work / 'dockerignore.without-workflow'
        without.write_text('\n'.join(l for l in (ROOT / '.dockerignore').read_text().splitlines() if '.github' not in l) + '\n')
        code, out = sim('--target', 't', dockerfile=mini, dockerignore=without)
        assert code == 1 and 'ci.yml' in out, out
        print('PASS (simulation): only .github/workflows/ci.yml enters the build context; the workflow and migration suites run in that '
              'layout and fail without it')
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == '__main__':
    main()
