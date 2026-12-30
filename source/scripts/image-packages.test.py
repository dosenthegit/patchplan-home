"""The package commands of the Dockerfile, executed as written against disposable directories.

The complete image is built for real in CI, in both package modes (.github/workflows/ci.yml, "Image"
and "Build signed prebuilt regression image"), and scripts/image-runtime-smoke.sh checks the exact
public file set, modes and integrity as UID 1000. This test adds the refusals that a successful
build cannot show: a symlink or directory among the packages and a wrong signed index hash.
"""
import hashlib
import os
import re
import shlex
import stat
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
text = (ROOT / 'Dockerfile').read_text()


def stage(name):
    return re.search(r'^FROM [^\n]* AS ' + name + r'\n(.*?)(?=^FROM |\Z)', text, re.S | re.M).group(1).replace('\\\n', ' ')


def runs(name):
    return [line[4:].strip() for line in stage(name).splitlines() if line.startswith('RUN ')]


def context_files():
    """The build context as .dockerignore defines it (last matching pattern decides)."""
    rules = [l.strip() for l in (ROOT / '.dockerignore').read_text().splitlines() if l.strip() and not l.startswith('#')]

    def pattern(rule):
        body = re.escape(rule.lstrip('!').strip('/')).replace(r'\*\*/', '(?:.*/)?').replace(r'\*\*', '.*').replace(r'\*', '[^/]*')
        return not rule.startswith('!'), re.compile(body + '(?:/.*)?')
    compiled = [pattern(r) for r in rules]
    names = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '-co', '--exclude-standard'], capture_output=True, text=True, check=True).stdout.splitlines()
    result = set()
    for name in names:
        ignored = False
        for exclude, regex in compiled:
            if regex.fullmatch(name):
                ignored = exclude
        if not ignored and (ROOT / name).is_file():
            result.add(name)
    return result


def context_test():
    files = context_files()
    for line in text.replace('\\\n', ' ').splitlines():
        if not line.startswith('COPY ') or '--from=' in line:
            continue
        for source in [p for p in line.split()[1:] if not p.startswith('--')][:-1]:
            if source in ('.', 'release-packages/'):  # everything; the signed packages arrive as a named context
                continue
            regex = re.compile(re.escape(source.rstrip('/')).replace(r'\*', '[^/]*') + ('/.*' if source.endswith('/') else ''))
            assert any(regex.fullmatch(f) for f in files), 'COPY source is missing from the build context: ' + source
    assert not [f for f in files if f.startswith(('docs/', '.git', 'lab/')) and f != '.github/workflows/ci.yml'], 'unneeded files in the build context'
    print('PASS: every COPY source is in the build context that .dockerignore admits')


def main():
    context_test()
    normalize = [r for r in runs('packages') if 'chmod' in r]
    index = [r for r in runs('packages-prebuilt') if 'PATCHPLAN_RELEASE_INDEX_SHA256' in r]
    assert len(normalize) == len(index) == 1 and '/packages' in normalize[0]
    with tempfile.TemporaryDirectory() as tmp:
        def packages(name):
            d = Path(tmp) / name
            d.mkdir(mode=0o700)
            for f in ('RELEASE-INDEX.json', 'a.zip'):
                (d / f).write_bytes(f.encode())
                (d / f).chmod(0o600)  # release builder with umask 077 (K-27)
            return d

        def run(command, d, env=None):
            command = re.sub(r'/packages\b', lambda m: shlex.quote(str(d)) if "'" not in str(d) else 1 / 0, command)
            return subprocess.run(['/bin/sh', '-c', command], capture_output=True, env={**os.environ, **(env or {})}).returncode

        d = packages('good')
        assert run(normalize[0], d) == 0
        assert stat.S_IMODE(d.stat().st_mode) == 0o555
        assert all(stat.S_IMODE(f.stat().st_mode) == 0o444 and f.read_bytes() == f.name.encode() for f in d.iterdir())
        d.chmod(0o700)
        for bad, create in (('link', lambda d: (d / 'x').symlink_to('/etc/passwd')), ('dir', lambda d: (d / 'x').mkdir()), ('fifo', lambda d: os.mkfifo(d / 'x'))):
            d = packages(bad)
            create(d)
            assert run(normalize[0], d) != 0, bad
            assert stat.S_IMODE((d / 'a.zip').stat().st_mode) == 0o600, bad + ' changed before the refusal'
        print('PASS: package normalization makes 0600 files public read-only and refuses links, directories and special files')
        d = packages('index')
        right = hashlib.sha256((d / 'RELEASE-INDEX.json').read_bytes()).hexdigest()
        for value, accepted in ((right, True), ('', True), ('0' * 64, False), (right.upper(), False), (right[:-1], False)):
            assert (run(index[0], d, {'PATCHPLAN_RELEASE_INDEX_SHA256': value}) == 0) is accepted, value
        print('PASS: the signed release index hash of the build argument must match the package directory')


if __name__ == '__main__':
    main()
