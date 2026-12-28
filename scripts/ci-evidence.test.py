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
ENV = dict(os.environ, GITHUB_REPOSITORY='example/patchplan-home', GITHUB_SHA='a' * 40, GITHUB_RUN_ID='77', GITHUB_RUN_ATTEMPT='2', GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_REF='refs/heads/main',
           RUNNER_ENVIRONMENT='github-hosted', ImageOS='fixture', ImageVersion='1')


def tool(folder, *args, **env):
    return subprocess.run([*TOOL, *map(str, args)], env=dict(ENV, CI_EVIDENCE=str(folder), **env), capture_output=True, text=True)


def refused(done, needle):
    assert done.returncode and needle in done.stdout + done.stderr, (needle, done)


def proof(test, wanted):
    """The log of a complete run, as the kind of test writes it."""
    n = wanted.get('minimum', 0)
    return {'tap': lambda: ''.join(f'ok {i} - t\n' for i in range(1, n + 1)) + summary(tests=n, **{'pass': n}),
            'go': lambda: ''.join(f'=== RUN   Test{i}\n--- PASS: Test{i} (0.00s)\n' for i in range(n)) + 'PASS\nok  \texample/x\t0.1s\n',
            'unittest': lambda: f'....\nRan {n} tests in 0.1s\n\nOK\n', 'marks': lambda: ''.join(f'PASS: {i}\n' for i in range(n)),
            'case': lambda: ''.join(f'ok   {i}\n' for i in range(n)) + 'CASE PASSED ' + test.split('.')[1] + '\n', 'exit': lambda: test}[wanted['count']]()


def summary(**k):
    return ''.join(f'# {n} {v}\n' for n, v in dict(dict(tests=3, fail=0, cancelled=0, skipped=0, todo=0, **{'pass': 3}), **k).items())


def recording(work):
    d = work / 'records'
    # The recorder with a contract of its own: the rules and the programs are those of the repository.
    root = work / 'root'
    for f in ('scripts/ci-evidence.py', 'scripts/release-gate.py', 'packaging/release_verify.py'):
        (root / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / f, root / f)
    (root / 'release').mkdir()
    entry = lambda kind, n=None: {'kind': 'fixture', 'groups': [], 'count': kind, **({'minimum': n} if n else {'reason': 'fixture'})}
    names = {**{f'tap.{i}': entry('tap', 3) for i in range(20)}, **{f'go.{i}': entry('go', 2) for i in range(20)}, **{f'marks.{i}': entry('marks', 2) for i in range(20)}, **{f'unittest.{i}': entry('unittest', 2) for i in range(20)},
             'exit.pass': entry('exit'), 'exit.modules': entry('exit'), 'marks.fail': entry('marks', 1), 'agent-x.one': entry('case', 2), 'agent-x.two': entry('case', 2), 'agent-x.cut': entry('case', 2)}
    (root / 'release/ci-contract.json').write_text(json.dumps({'schema': 'patchplan-home-ci-contract-v2', 'jobs': {'linux': {'tests': names}}}))

    def tool(folder, *args, **env):
        return subprocess.run([sys.executable, '-I', str(root / 'scripts/ci-evidence.py'), *map(str, args)], env=dict(ENV, CI_EVIDENCE=str(folder), **env), capture_output=True, text=True)
    record = lambda name: json.loads((d / (name + '.record.json')).read_text())
    done = tool(d, 'run', 'exit.pass', '--', 'sh', '-c', 'echo out; echo err >&2')
    assert done.returncode == 0 and record('exit.pass')['result'] == 'PASS' and record('exit.pass')['passed'] is None and (d / 'exit.pass.log').read_text() == 'out\nerr\n' == done.stdout, done
    done = tool(d, 'run', 'exit.modules', '--', 'sh', '-c', 'echo "[$PSModulePath][$KEPT]"', PSModulePath='of another PowerShell', KEPT='yes')
    assert done.stdout == '[][yes]\n', done
    done = tool(d, 'run', 'marks.fail', '--', 'sh', '-c', 'echo PASS; exit 7')
    assert done.returncode == 7 and record('marks.fail')['result'] == 'FAIL'  # what a program prints does not count
    refused(tool(d, 'run', 'marks.fail', '--', 'true'), 'a second result for marks.fail')
    refused(tool(d, 'run', '../a', '--', 'true'), 'invalid record')
    refused(tool(d, 'run', 'a.stranger', '--', 'sh', '-c', 'touch ' + str(work / 'started')), 'the contract has no test a.stranger')
    assert not (work / 'started').exists()
    # Every command below ends with the exit status zero. Only a complete, consistent result is PASS.
    pages = '=== RUN   TestA\n--- PASS: TestA (0.00s)\n=== RUN   TestB\n    --- PASS: TestB/b (0.00s)\n'
    tap = 'ok 1 - a\nok 2 - b\nok 3 - c\n'
    good, bad = 0, 0
    for i, (kind, log, passed) in enumerate((
            ('tap', tap + summary(), 3), ('tap', tap + summary().replace('\n', '\r\n'), 3), ('tap', summary(tests=139, fail=1, skipped=1, **{'pass': 139}), None), ('tap', summary(skipped=1, **{'pass': 2}), None), ('tap', summary(todo=1, **{'pass': 2}), None),
            ('tap', summary(cancelled=1), None), ('tap', 'no result', None), ('tap', '', None), ('tap', summary(tests=0, **{'pass': 0}), None), ('tap', summary(tests=2, **{'pass': 2}), None), ('tap', summary() + summary(), None),
            ('tap', summary().replace('# fail 0\n', ''), None), ('tap', 'not ok 1 - a\n' + summary(), None), ('tap', 'ok 1 - a # SKIP\n' + summary(), None),
            ('go', pages + 'PASS\nok  \tx/y\t0.1s\n', 2), ('go', pages, None), ('go', pages + '--- SKIP: TestC (0s)\nok  \tx/y\t0.1s\n', None), ('go', pages + '--- FAIL: TestC (0s)\nok  \tx/y\t0.1s\n', None), ('go', pages + 'FAIL\tx/z\t0.1s\nok  \tx/y\t0.1s\n', None),
            ('go', pages + '=== RUN   TestC\nok  \tx/y\t0.1s\n', None), ('go', 'ok  \tx/y\t0.1s\n', None), ('go', '=== RUN   TestA\n--- PASS: TestA (0.00s)\nok  \tx/y\t0.1s\n', None),
            ('unittest', '..\nRan 2 tests in 0.1s\n\nOK\n', 2), ('unittest', 'Ran 2 tests in 0.1s\n\nOK (skipped=1)\n', None), ('unittest', 'Ran 0 tests in 0.0s\n\nOK\n', None), ('unittest', 'Ran 2 tests in 0.1s\n\nFAILED (failures=1)\n', None), ('unittest', 'OK\n', None), ('unittest', '', None),
            ('marks', 'PASS: a\nPASS b\n', 2), ('marks', 'SKIPPED', None), ('marks', 'PASS: a\nPASS: b\n  SKIPPED: c\n', None), ('marks', 'PASS: a\nPASS: b\n[BLOCKED] c\n', None), ('marks', 'PASS: a\n', None), ('marks', '', None), ('marks', 'PASS: a\nPASS: b\nFAIL: c\n', None), ('marks', 'done\n', None))):
        done = tool(d, 'run', f'{kind}.{i % 20}' if kind != 'marks' else f'marks.{i - 20}', '--', sys.executable, '-c', f'import sys; sys.stdout.write({log!r})')
        r = record(f'{kind}.{i % 20}' if kind != 'marks' else f'marks.{i - 20}')
        assert (done.returncode, r['result']) == ((0, 'PASS') if passed else (1, 'FAIL')) and (passed is None or r['passed'] == passed) and (passed or 'NOT PASS: ' + r['id'] in done.stdout), (kind, log, done)
        good, bad = good + bool(passed), bad + (not passed)
    (d / 'exit.pass.log').write_text('altered')
    refused(tool(d, 'job', 'linux', RUNNER_OS='Linux', RUNNER_ARCH='X64'), 'log of exit.pass changed')
    # The cases of the agent test: every log is bound, PARTIAL is not PASS, and a case must reach its end.
    a = work / 'agent'
    a.mkdir()

    def case(name, result, log):
        (a / f'container.{name}.log').write_text(log)
        return dict(id='container.' + name, result=result, startedAt='2026-12-01T10:00:00Z', finishedAt='2026-12-01T10:01:00Z', logSha256=hashlib.sha256(log.encode()).hexdigest())
    (a / 'agent-container.json').write_text(json.dumps({'cases': [case('one', 'PASS', 'ok   a\nok   b\nCASE PASSED one\n'), case('two', 'PARTIAL', 'ok   a\nok   b\nCASE PARTIAL two\n'), case('cut', 'PASS', 'ok   a\nok   b\n')]}))
    assert tool(d, 'cases', 'agent-x', a / 'agent-container.json').returncode == 0
    assert [(record('agent-x.' + n)['result'], record('agent-x.' + n)['passed'], record('agent-x.' + n)['seconds']) for n in ('one', 'two', 'cut')] == [('PASS', 2, 60), ('FAIL', 2, 60), ('FAIL', 2, 60)]
    (a / 'container.one.log').write_text('altered')
    refused(tool(work / 'other', 'cases', 'agent-x', a / 'agent-container.json'), 'log of container.one changed')
    print(f'PASS: a record follows the exit status and the log: {good} complete results are accepted; {bad} skipped, empty, partial, failed or contradictory ones with the exit status zero are refused, and so are second results, strangers and altered logs')


def assembling(work):
    base = work / 'evidence'
    stamp = subprocess.run(['date', '-u', '+%Y-%m-%dT%H:%M:%SZ'], capture_output=True, text=True, check=True).stdout.strip()
    zero = dict.fromkeys(('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'), 0)
    for name, job in CONTRACT['jobs'].items():
        d = base / f'evidence-{name}-2'
        d.mkdir(parents=True)
        for test, wanted in job['tests'].items():
            log = proof(test, wanted)
            (d / (test + '.log')).write_text(log)
            (d / (test + '.record.json')).write_text(json.dumps(dict(id=test, result='PASS', startedAt=stamp, finishedAt=stamp, seconds=0, passed=wanted.get('minimum'), logSha256=hashlib.sha256(log.encode()).hexdigest())))
        system, arch = job['system'].split()
        done = tool(d, 'job', name, RUNNER_OS=system, RUNNER_ARCH=arch)
        assert done.returncode == 0, done
        if name in CONTRACT['reproducibleBuilds']:
            (d / 'packages.json').write_text(json.dumps({f'f{i}': hashlib.sha256(str(i).encode()).hexdigest() for i in range(16)}))
    images = base / 'evidence-linux-2/images'
    for folder, extra in (('integration/corrected', ('sbom.cdx.json', 'identity.json', 'packages.json', 'files.json', 'apk.txt', 'apk-hashes.txt', 'runtime.json')), ('server-scan', ('server-image.cdx.json', 'database.json', 'version.txt'))):
        (images / folder).mkdir(parents=True)
        for n in extra:
            (images / folder / n).write_text('{}')
        (images / folder / 'summary.json').write_text(json.dumps(dict(imageId='sha256:' + '1' * 64, scannedAt=stamp, severities=zero, accepted=True)))
    (images / 'integration/corrected/archive.sha256').write_text('2' * 64 + '\n')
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
    run(edit(linux + '/job.json', lambda d: d['tests']['node.suite'].update(passed=1)), 'node.suite: the log proves another number of results')

    def relogged(test, log, folder=linux):
        # Log, hash and record agree with each other; only the content does not prove the test.
        def change(e):
            (e / folder / (test + '.log')).write_text(log)
            edit(folder + '/job.json', lambda d: d['tests'][test].update(logSha256=hashlib.sha256(log.encode()).hexdigest()))(e)
        return change
    run(relogged('ps51.windows-upgrade-recovery', 'SKIPPED\n', 'evidence-windows-2'), 'a skipped or unfinished check: SKIPPED')
    run(relogged('ps7.windows-upgrade-recovery', '', 'evidence-windows-2'), '0 results, at least 2 are required')
    run(relogged('node.suite', summary(tests=139, fail=1, skipped=1, **{'pass': 139})), 'contradicts itself')
    run(relogged('go.guard', '=== RUN   TestA\n--- SKIP: TestA (0s)\nok  \tx\t0.1s\n'), 'go.guard: a skipped or unfinished check: --- SKIP')
    run(lambda e: (e / linux / 'images/integration/corrected/archive.sha256').write_text('none'), 'cannot be identified for a later scan')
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
