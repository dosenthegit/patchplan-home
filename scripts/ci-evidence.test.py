"""The recorder of CI results: it can only record what a command did, and an incomplete run is refused.
The commands here are small fixtures; the program, the contract and the rule in the gate are the real ones."""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TOOL = [sys.executable, '-I', str(ROOT / 'scripts/ci-evidence.py')]
CONTRACT = json.loads((ROOT / 'release/ci-contract.json').read_text())
ENV = dict(os.environ, GITHUB_REPOSITORY='example/patchplan-home', GITHUB_SHA='a' * 40, GITHUB_RUN_ID='77', GITHUB_RUN_ATTEMPT='2', GITHUB_EVENT_NAME='push', GITHUB_REF='refs/heads/main',
           RUNNER_ENVIRONMENT='github-hosted', ImageOS='fixture', ImageVersion='1')


def tool(folder, *args, **env):
    return subprocess.run([*TOOL, *map(str, args)], env=dict(ENV, CI_EVIDENCE=str(folder), **env), capture_output=True, text=True)


def refused(done, needle):
    assert done.returncode and needle in done.stdout + done.stderr, (needle, done)


def recording(work):
    d = work / 'records'
    record = lambda name: json.loads((d / (name + '.record.json')).read_text())
    done = tool(d, 'run', 'a.pass', '--', 'sh', '-c', 'echo out; echo err >&2')
    assert done.returncode == 0 and record('a.pass')['result'] == 'PASS' and (d / 'a.pass.log').read_text() == 'out\nerr\n' == done.stdout
    done = tool(d, 'run', 'a.modules', '--', 'sh', '-c', 'echo "[$PSModulePath][$KEPT]"', PSModulePath='of another PowerShell', KEPT='yes')
    assert done.stdout == '[][yes]\n', done
    done = tool(d, 'run', 'a.fail', '--', 'sh', '-c', 'echo PASS; exit 7')
    assert done.returncode == 7 and record('a.fail')['result'] == 'FAIL'  # what a program prints does not count
    refused(tool(d, 'run', 'a.fail', '--', 'true'), 'a second result for a.fail')
    refused(tool(d, 'run', '../a', '--', 'true'), 'invalid record')
    tap = lambda **k: 'printf "%s"' % ''.join(f'# {n} {v}\\n' for n, v in dict(dict(tests=3, fail=0, cancelled=0, skipped=0, todo=0, **{'pass': 3}), **k).items())
    for i, (kind, command, code, passed) in enumerate((
            ('tap', tap(), 0, 3), ('tap', tap(**{'pass': 2, 'skipped': 1}), 1, 2), ('tap', tap(**{'pass': 2, 'todo': 1}), 1, 2), ('tap', 'echo no result', 1, 0), ('tap', tap(tests=0, **{'pass': 0}), 1, 0),
            ('go', 'echo "--- PASS: TestA (0.00s)"; echo "    --- PASS: TestA/b (0.00s)"', 0, 2), ('go', 'echo "--- PASS: TestA (0s)"; echo "--- SKIP: TestB (0s)"', 1, 1), ('go', 'echo ok', 1, 0))):
        done = tool(d, 'run', '--count', kind, f'count.{i}', '--', 'sh', '-c', command)
        assert done.returncode == code and record(f'count.{i}')['passed'] == passed and record(f'count.{i}')['result'] == ('FAIL' if code else 'PASS'), (command, done)
    (d / 'a.pass.log').write_text('altered')
    refused(tool(d, 'job', 'linux', RUNNER_OS='Linux', RUNNER_ARCH='X64'), 'log of a.pass changed')
    # The cases of the agent test: every log is bound, and PARTIAL is not PASS.
    a = work / 'agent'
    a.mkdir()
    case = lambda name, result: ((a / f'container.{name}.log').write_text(name), dict(id='container.' + name, result=result, startedAt='2026-12-01T10:00:00Z', finishedAt='2026-12-01T10:01:00Z', logSha256=hashlib.sha256(name.encode()).hexdigest()))[1]
    (a / 'agent-container.json').write_text(json.dumps({'cases': [case('one', 'PASS'), case('two', 'PARTIAL')]}))
    assert tool(d, 'cases', 'agent-x', a / 'agent-container.json').returncode == 0 and (record('agent-x.one')['result'], record('agent-x.two')['result'], record('agent-x.one')['seconds']) == ('PASS', 'FAIL', 60)
    (a / 'container.one.log').write_text('altered')
    refused(tool(work / 'other', 'cases', 'agent-x', a / 'agent-container.json'), 'log of container.one changed')
    print('PASS: a record follows the exit status; skipped, postponed, missing and uncounted tests, second results and altered logs are refused')


def assembling(work):
    base = work / 'evidence'
    stamp = subprocess.run(['date', '-u', '+%Y-%m-%dT%H:%M:%SZ'], capture_output=True, text=True, check=True).stdout.strip()
    zero = dict.fromkeys(('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'), 0)
    for name, job in CONTRACT['jobs'].items():
        d = base / f'evidence-{name}-2'
        d.mkdir(parents=True)
        for test, wanted in job['tests'].items():
            (d / (test + '.log')).write_text(test)
            (d / (test + '.record.json')).write_text(json.dumps(dict(id=test, result='PASS', startedAt=stamp, finishedAt=stamp, seconds=0, passed=wanted.get('minimum'), logSha256=hashlib.sha256(test.encode()).hexdigest())))
        system, arch = job['system'].split()
        done = tool(d, 'job', name, RUNNER_OS=system, RUNNER_ARCH=arch)
        assert done.returncode == 0, done
        if name in CONTRACT['reproducibleBuilds']:
            (d / 'packages.json').write_text(json.dumps({f'f{i}': hashlib.sha256(str(i).encode()).hexdigest() for i in range(16)}))
    images = base / 'evidence-linux-2/images'
    for folder, extra in (('integration/corrected', ('sbom.cdx.json', 'identity.json', 'packages.json', 'files.json', 'runtime.json')), ('server-scan', ('server-image.cdx.json', 'database.json', 'version.txt'))):
        (images / folder).mkdir(parents=True)
        for n in extra:
            (images / folder / n).write_text('{}')
        (images / folder / 'summary.json').write_text(json.dumps(dict(imageId='sha256:' + '1' * 64, scannedAt=stamp, severities=zero, accepted=True)))
    (images / 'integration/comparison.json').write_text('{"accepted": true}')
    count = 0

    def run(change=None, needle=None, **env):
        nonlocal count
        with tempfile.TemporaryDirectory(dir=work) as t:
            e = Path(t) / 'e'
            shutil.copytree(base, e)
            if change:
                change(e)
            out = Path(t) / 'ci-results.json'
            done = tool(e, 'assemble', e, out, **env)
            if needle:
                refused(done, needle)
                assert not out.exists()
                count += 1
                return None
            assert done.returncode == 0, done
            return json.loads(out.read_text())

    def edit(path, fn):
        def change(e):
            doc = json.loads((e / path).read_text())
            fn(doc)
            (e / path).write_text(json.dumps(doc))
        return change
    doc = run()
    assert set(doc['tests']) == {t for j in CONTRACT['jobs'].values() for t in j['tests']} and doc['run'] == '77' and doc['attempt'] == 2 and len(doc['reproducedFiles']) == 16
    linux, arm = 'evidence-linux-2', 'evidence-agent-arm64-1-2'
    run(lambda e: shutil.rmtree(e / 'evidence-windows-2'), 'jobs differ from the contract: windows')
    run(edit(linux + '/job.json', lambda d: d['tests'].pop('node.suite')), 'mandatory tests without a result: node.suite')
    run(edit(linux + '/job.json', lambda d: d['tests']['node.suite'].update(result='FAIL')), 'node.suite: FAIL is not PASS')
    run(edit(linux + '/job.json', lambda d: d['tests']['node.suite'].update(passed=1)), 'at least 139 are required')
    run(lambda e: (e / linux / 'node.suite.log').write_text('altered'), 'log of node.suite changed')
    run(edit('evidence-windows-2/job.json', lambda d: d.update(attempt=1)), 'run all jobs again')
    run(edit('evidence-windows-2/job.json', lambda d: d.update(commit='b' * 40)), 'another run or attempt')
    run(edit('evidence-windows-2/job.json', lambda d: d.update(environment='self-hosted')), 'did not run on Windows X64 of GitHub')
    run(lambda e: shutil.copytree(e / arm, e / 'evidence-again'), 'two results for job agent-arm64-1')
    run(edit(arm + '/packages.json', lambda d: d.update(f0='0' * 64)), 'the packages of two machines differ')
    run(lambda e: (e / arm / 'packages.json').unlink(), 'the packages of two machines differ')
    run(edit(linux + '/images/server-scan/summary.json', lambda d: d['severities'].update(LOW=1)), 'server image: findings')
    run(edit(linux + '/images/integration/corrected/summary.json', lambda d: d.update(accepted=False)), 'integration image: findings')
    run(edit(linux + '/images/integration/comparison.json', lambda d: d.update(accepted=False)), 'unplanned differences')
    run(lambda e: shutil.rmtree(e / linux / 'images'), 'image results')
    print(f'PASS: all {len(doc["tests"])} mandatory results of one run and attempt are assembled; {count} incomplete, altered, mixed or foreign sets are refused')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as t:
        for part in (recording, assembling):
            (Path(t) / part.__name__).mkdir()
            part(Path(t) / part.__name__)
