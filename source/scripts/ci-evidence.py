"""Machine-made results of CI: one record per mandatory test of release/ci-contract.json.

  ci-evidence.py run ID -- COMMAND ...                     run a test, keep its log, record what happened
  ci-evidence.py cases PREFIX FILE                         the cases of scripts/agent-container.test.py
  ci-evidence.py job NAME                                  close a job: all records of this run and attempt
  ci-evidence.py assemble DIRECTORY OUTPUT                 all jobs, the contract, two equal builds, two scans

Records are written to the directory $CI_EVIDENCE. PASS needs the exit status zero and a log that proves
the number of results in the contract; a skipped, empty, partial or contradictory run is FAIL. assemble
reads every log again. A log is no protection against a test that lies: the approved policy is.
"""
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import runpy
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / 'release/ci-contract.json'
ID = re.compile(r'[a-z0-9][a-z0-9.-]{0,79}')


def need(ok, message):
    if not ok:
        raise SystemExit('CI EVIDENCE REFUSED: ' + message)


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def folder():
    d = Path(os.environ['CI_EVIDENCE'])
    d.mkdir(parents=True, exist_ok=True)
    return d


def write(test, result, started, log, seconds, passed=None):
    need(ID.fullmatch(test) and result in ('PASS', 'FAIL'), 'invalid record ' + test)
    f = folder() / (test + '.record.json')
    need(not f.exists(), 'a second result for ' + test)
    f.write_text(json.dumps(dict(id=test, result=result, startedAt=started, finishedAt=now(), seconds=seconds, passed=passed, logSha256=hashlib.sha256(log).hexdigest())) + '\n')


def rules():
    """{test: its entry in the contract}. The rule itself is in the gate, which uses it again."""
    return {t: w for j in json.loads(CONTRACT.read_text())['jobs'].values() for t, w in j['tests'].items()}


def judge(test, text):
    w = rules().get(test)
    need(w, 'the contract has no test ' + test)
    return runpy.run_path(str(ROOT / 'scripts/release-gate.py'))['enough'](test, w['count'], w.get('minimum'), text)


def run(args):
    test, command = args[0], args[2:]
    need(args[1] == '--' and command, 'a command is needed')
    need(ID.fullmatch(test), 'invalid record ' + test)
    judge(test, '')  # an unknown test does not even start
    need(not (folder() / (test + '.record.json')).exists(), 'a second result for ' + test)
    started, t, data = now(), time.time(), bytearray()
    # The module path of the PowerShell 7 that calls this program hides the modules of Windows
    # PowerShell 5.1. Without the variable each of them finds its own.
    env = {k: v for k, v in os.environ.items() if k.upper() != 'PSMODULEPATH'}
    p = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    for chunk in iter(lambda: p.stdout.read1(65536), b''):
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
        data += chunk
    code = p.wait()
    passed, problem = judge(test, data.decode(errors='replace'))
    if code == 0 and problem:
        print('NOT PASS:', problem)
        code = 1
    (folder() / (test + '.log')).write_bytes(data)
    write(test, 'FAIL' if code else 'PASS', started, bytes(data), round(time.time() - t), passed)
    return code


def cases(prefix, file):
    for c in json.loads(Path(file).read_text())['cases']:
        need(re.fullmatch(r'container\.[a-z-]+', c['id']), 'unknown case')
        log = Path(file).with_name(c['id'] + '.log').read_bytes()
        need(hashlib.sha256(log).hexdigest() == c['logSha256'], 'log of ' + c['id'] + ' changed')
        test = prefix + '.' + c['id'].split('.')[1]
        (folder() / (test + '.log')).write_bytes(log)
        span = [datetime.datetime.fromisoformat(c[k]) for k in ('startedAt', 'finishedAt')]
        passed, problem = judge(test, log.decode(errors='replace'))
        if problem:
            print('NOT PASS:', problem)
        write(test, 'PASS' if c['result'] == 'PASS' and not problem else 'FAIL', c['startedAt'], log, round((span[1] - span[0]).total_seconds()), passed)


def identity():
    e = os.environ
    return dict(repository=e['GITHUB_REPOSITORY'], commit=e['GITHUB_SHA'], run=e['GITHUB_RUN_ID'], attempt=int(e['GITHUB_RUN_ATTEMPT']), event=e['GITHUB_EVENT_NAME'], ref=e['GITHUB_REF'])


def job(name):
    records = {}
    for f in sorted(folder().glob('*.record.json')):
        r = json.loads(f.read_text())
        log = (folder() / (r['id'] + '.log')).read_bytes()
        need(hashlib.sha256(log).hexdigest() == r['logSha256'], 'log of ' + r['id'] + ' changed')
        records[r.pop('id')] = r
    need(records, 'no results')
    doc = dict(identity(), job=name, system=os.environ['RUNNER_OS'] + ' ' + os.environ['RUNNER_ARCH'], environment=os.environ['RUNNER_ENVIRONMENT'],
               image=os.environ.get('ImageOS', '') + ' ' + os.environ.get('ImageVersion', ''), kernel=platform.release(), tests=records)
    (folder() / 'job.json').write_text(json.dumps(doc, indent=1, sort_keys=True) + '\n')
    print(f'{name}: {len(records)} results')


def scans(directory):
    """What the two scans of this run found. The scan steps have already refused every finding."""
    def one(folder_, extra=()):
        s = json.loads((folder_ / 'summary.json').read_text())
        return dict(imageId=s['imageId'], scannedAt=s['scannedAt'], severities=s['severities'], accepted=s['accepted'] is True,
                    files={n: hashlib.sha256((folder_ / n).read_bytes()).hexdigest() for n in ('summary.json', *extra)})
    integration = one(directory / 'integration/corrected', ('sbom.cdx.json', 'identity.json', 'packages.json', 'files.json', 'apk.txt', 'apk-hashes.txt', 'runtime.json'))
    integration['archive'] = (directory / 'integration/corrected/archive.sha256').read_text().strip()
    raw = (directory / 'integration/comparison.json').read_bytes()
    integration['comparison'] = dict(accepted=json.loads(raw)['accepted'] is True, sha256=hashlib.sha256(raw).hexdigest())
    return dict(integration=integration, server=one(directory / 'server-scan', ('server-image.cdx.json', 'database.json', 'version.txt')))


def assemble(directory, output):
    contract, me, jobs, tests, builds = json.loads(CONTRACT.read_text()), identity(), {}, {}, {}
    for d in sorted(p for p in directory.iterdir() if (p / 'job.json').is_file()):
        doc = json.loads((d / 'job.json').read_text())
        need({k: doc[k] for k in me} == me, f'{d.name} is from another run or attempt; run all jobs again, not only the failed ones')
        need(doc['job'] not in jobs, 'two results for job ' + doc['job'])
        jobs[doc['job']] = {k: doc[k] for k in ('system', 'environment', 'image', 'kernel')}
        for test, r in doc['tests'].items():
            need(test not in tests, 'two results for ' + test)
            log = (d / (test + '.log')).read_bytes()
            need(hashlib.sha256(log).hexdigest() == r['logSha256'], 'log of ' + test + ' changed')
            passed, problem = judge(test, log.decode(errors='replace'))
            need(not problem and passed == r['passed'], problem or test + ': the log proves another number of results')
            tests[test] = dict(r, job=doc['job'])
        if (d / 'packages.json').is_file():
            builds[doc['job']] = json.loads((d / 'packages.json').read_text())
    need(set(builds) == set(contract['reproducibleBuilds']) and len({json.dumps(b, sort_keys=True) for b in builds.values()}) == 1 and all(builds.values()), 'the packages of two machines differ')
    images = [d / 'images' for d in directory.iterdir() if (d / 'images').is_dir()]
    need(len(images) == 1, 'the image results of exactly one job are needed')
    doc = dict(me, schema=contract['resultSchema'], contractSha256=hashlib.sha256(CONTRACT.read_bytes()).hexdigest(), jobs=jobs, tests=tests, reproducedFiles=next(iter(builds.values())), scans=scans(images[0]), finishedAt=now())
    problems = []
    gate = runpy.run_path(str(ROOT / 'scripts/release-gate.py'))
    gate['check_ci'](doc, contract, {k: me[k] for k in ('repository', 'commit')}, lambda ok, message: ok or problems.append(message))
    need(not problems, '; '.join(problems))
    output.write_text(json.dumps(doc, indent=1, sort_keys=True) + '\n')
    slowest = sorted(tests, key=lambda t: -tests[t]['seconds'])[:12]
    print(f'{len(tests)} mandatory tests in {len(jobs)} jobs, slowest: ' + ', '.join(f"{t} {tests[t]['seconds']} s" for t in slowest))


if __name__ == '__main__':
    operation, args = sys.argv[1], sys.argv[2:]
    if operation == 'run':
        sys.exit(run(args))
    {'cases': cases, 'job': job, 'assemble': lambda d, o: assemble(Path(d), Path(o))}[operation](*args)
