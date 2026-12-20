"""3.2.3 -> 3.3.0 migration test runner for CI (cross-review K-02).

  python3 -I scripts/ci-migration-test.py (--url <https URL> | --baseline <file>) --result <result.json>

Outcome and exit code, never masked:
  0  PASS     the baseline matched the pinned digest and the migration test passed
  1  FAIL     the migration test ran and failed, crashed or was interrupted
  2  BLOCKED  no baseline was supplied or it could not be fetched: the test did not run
  3  FAIL     the baseline does not match the digest pinned in release/baseline-3.2.3.json

Only 0 is a passed migration check; CI fails the job on every other code and the release
readiness job depends on this job. The expected digest comes from the repository, never from
a CI variable, so a changed variable cannot substitute another baseline. The result file is
written in every case so that a missing test is reported as BLOCKED, not as PASS.
"""
import argparse
import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PASS, FAIL, BLOCKED, INTEGRITY = 0, 1, 2, 3


def commit():
    try:
        return subprocess.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def finish(path, code, reason, baseline=None, log=b''):
    result = 'PASS' if code == PASS else 'BLOCKED' if code == BLOCKED else 'FAIL'
    doc = {'testcase': 'migration-323', 'result': result, 'exitCode': code, 'reason': reason, 'commit': commit(),
           'baselineSha256': baseline, 'logSha256': hashlib.sha256(log).hexdigest()}
    Path(path).write_text(json.dumps(doc, sort_keys=True, indent=1) + '\n')
    Path(str(path) + '.log').write_bytes(log)
    print(f'MIGRATION 3.2.3: {result} - {reason}')
    return code


def main(argv):
    ap = argparse.ArgumentParser(allow_abbrev=False)
    source = ap.add_mutually_exclusive_group()
    source.add_argument('--url', default='')
    source.add_argument('--baseline', type=Path)
    ap.add_argument('--result', type=Path, required=True)
    ap.add_argument('--runner', type=Path, default=ROOT / 'scripts/home-setup-isolated.test.py', help=argparse.SUPPRESS)
    ap.add_argument('--pinned', type=Path, default=ROOT / 'release/baseline-3.2.3.json', help=argparse.SUPPRESS)
    ap.add_argument('--timeout', type=int, default=3600)
    args = ap.parse_args(argv)
    pinned = json.loads(args.pinned.read_text())
    work = Path(tempfile.mkdtemp(prefix='migration-'))
    target = work / pinned['file']
    if args.baseline:
        if not args.baseline.is_file():
            return finish(args.result, BLOCKED, 'baseline file not found: ' + str(args.baseline))
        target.write_bytes(args.baseline.read_bytes())
    elif args.url:
        if not args.url.startswith('https://'):
            return finish(args.result, BLOCKED, 'baseline URL must be https')
        try:
            with urllib.request.urlopen(args.url, timeout=120) as response:
                target.write_bytes(response.read(64 << 20))
        except OSError as exc:
            return finish(args.result, BLOCKED, 'baseline could not be fetched: ' + str(exc))
    else:
        return finish(args.result, BLOCKED, 'no 3.2.3 baseline configured (set PATCHPLAN_HOME_323_ZIP_URL); the migration test did not run')
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    if digest != pinned['sha256']:
        return finish(args.result, INTEGRITY, 'baseline digest ' + digest + ' differs from the pinned ' + pinned['sha256'], digest)
    try:
        with zipfile.ZipFile(target) as z:
            version = json.loads(z.read('package.json'))['version']
    except (OSError, KeyError, ValueError, zipfile.BadZipFile) as exc:
        return finish(args.result, INTEGRITY, 'baseline is not a Home source archive: ' + str(exc), digest)
    if version != pinned['version']:
        return finish(args.result, INTEGRITY, 'baseline has version ' + version, digest)
    env = dict(os.environ, PATCHPLAN_HOME_PREVIOUS_ZIP=str(target))
    try:
        run = subprocess.run([sys.executable, '-I', str(args.runner)], env=env, capture_output=True, timeout=args.timeout)
    except subprocess.TimeoutExpired as exc:
        return finish(args.result, FAIL, f'migration test exceeded {args.timeout} s and was stopped', digest, (exc.stdout or b'') + (exc.stderr or b''))
    log = run.stdout + run.stderr
    if run.returncode < 0:
        return finish(args.result, FAIL, 'migration test was terminated by signal ' + signal.Signals(-run.returncode).name, digest, log)
    if run.returncode != 0:
        return finish(args.result, FAIL, f'migration test failed (exit {run.returncode})', digest, log)
    if b'PASS: upgrade rollback' not in log:  # the baseline variant must actually have run
        return finish(args.result, FAIL, 'migration test exited 0 without running the 3.2.3 migration variant', digest, log)
    return finish(args.result, PASS, 'migration from the pinned 3.2.3 baseline passed', digest, log)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
