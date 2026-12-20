"""K-02: the CI migration runner reports PASS only for a verified baseline and a passing test.

Functional suite, independent of the workflow file (K-11); it runs in docker build and in CI.
"""
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    work = Path(tempfile.mkdtemp(prefix='ci-migration-'))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        z.writestr('package.json', json.dumps({'name': 'patchplan-home', 'version': '3.2.3'}))
    baseline = work / 'baseline.zip'; baseline.write_bytes(buf.getvalue())
    pinned = work / 'pinned.json'
    pinned.write_text(json.dumps({'file': 'patchplan-home-3.2.3.zip', 'sha256': hashlib.sha256(buf.getvalue()).hexdigest(), 'version': '3.2.3'}))
    tampered = work / 'tampered.zip'; tampered.write_bytes(buf.getvalue() + b'x')
    runners = {
        'pass': 'import os\nassert os.path.isfile(os.environ["PATCHPLAN_HOME_PREVIOUS_ZIP"])\nprint("PASS: upgrade rollback, ...")\n',
        'fail': 'import sys\nprint("AssertionError: rollback lost the token")\nsys.exit(1)\n',
        'crash': 'import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n',
        'hang': 'import time\ntime.sleep(30)\n',
        'novariant': 'print("PASS: other sections only")\n',
    }
    for name, code in runners.items():
        (work / (name + '.py')).write_text(code)

    def run(*args, runner='pass'):
        result = work / 'result.json'
        p = subprocess.run([sys.executable, '-I', str(ROOT / 'scripts/ci-migration-test.py'), '--result', str(result), '--pinned', str(pinned),
                            '--runner', str(work / (runner + '.py')), '--timeout', '5', *map(str, args)], capture_output=True, text=True)
        doc = json.loads(result.read_text())
        assert doc['exitCode'] == p.returncode and doc['testcase'] == 'migration-323', (doc, p.stdout)
        return p.returncode, doc['result'], doc['reason']

    assert run('--baseline', baseline) == (0, 'PASS', 'migration from the pinned 3.2.3 baseline passed')       # 1. correct baseline, test passes
    code, result, reason = run()                                                                             # 2. no baseline configured
    assert (code, result) == (2, 'BLOCKED') and 'did not run' in reason, reason
    assert run('--baseline', work / 'missing.zip')[:2] == (2, 'BLOCKED')
    assert run('--url', 'http://insecure.example/x.zip')[:2] == (2, 'BLOCKED')
    code, result, reason = run('--baseline', tampered)                                                       # 3. manipulated baseline
    assert (code, result) == (3, 'FAIL') and 'differs from the pinned' in reason, reason
    assert run('--baseline', baseline, runner='fail')[:2] == (1, 'FAIL')                                     # 4. test ran and failed
    code, result, reason = run('--baseline', baseline, runner='crash')                                       # 5. aborted unexpectedly
    assert (code, result) == (1, 'FAIL') and 'SIGKILL' in reason, reason
    code, result, reason = run('--baseline', baseline, runner='hang')
    assert (code, result) == (1, 'FAIL') and 'exceeded' in reason, reason
    assert run('--baseline', baseline, runner='novariant')[:2] == (1, 'FAIL')                                # exit 0 without the variant is not PASS
    # The static workflow checks (no masking, job dependencies) are in scripts/ci-workflow.test.py (K-11).
    print('PASS: migration runner - verified baseline passes; missing, unfetchable, tampered, failed, killed, hung and incomplete runs are never PASS')


if __name__ == '__main__':
    main()
