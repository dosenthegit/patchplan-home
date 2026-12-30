#!/usr/bin/env python3
"""One entry point for the acceptance lab. Works with any hypervisor that lab/driver.py can drive.

  lab.py check   --lab lab.json                        verify configuration, machines, markers, packages and keys
  lab.py try     --lab lab.json --platform P [--tests a,b]     development run: prints results, writes no evidence
  lab.py run     --lab lab.json --evidence DIR --candidate candidate.json [--platform P]
                                                       record evidence through scripts/native-acceptance.py
  lab.py facts   --lab lab.json --platform P           what the running machine says it is, for the notes of a manual case
  lab.py summary --evidence DIR                        what is recorded and what is still missing

`run` uses only cases whose automation covers the whole criterion on that platform
(release/acceptance-catalogue.json); the others stay pending and are recorded by hand. Signing
stays with the owner of the acceptance key.
"""
import argparse, importlib.util, json, os, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lab'))
REQ = json.loads((ROOT / 'release/acceptance-requirements.json').read_text())
CATALOGUE = {t['id']: t for t in json.loads((ROOT / 'release/acceptance-catalogue.json').read_text())['tests']}
NATIVE = {p['id']: p for p in REQ['platforms'] if p['family'] != 'server'}
RUNNER = {'linux': ROOT / 'lab/linux/cases.py', 'windows': ROOT / 'lab/windows/cases.py'}


def load(path):
    doc = json.loads(Path(path).read_text())
    for name in ('lab', 'state', 'server', 'listen', 'real', 'stub_port', 'ca', 'tls_cert', 'tls_key', 'password_file', 'packages', 'key_id', 'next_key', 'next_key_id', 'next_version', 'server_image', 'must_not_reach', 'platforms'):
        if name not in doc: sys.exit('lab.json lacks ' + name)
    if not doc['lab'].startswith('pph-lab-'): sys.exit('The lab name must start with pph-lab-')
    unknown = set(doc['platforms']) - set(NATIVE)
    if unknown: sys.exit('Unknown platforms: ' + ', '.join(sorted(unknown)))
    return doc


def argv(lab, platform, test): return [sys.executable, '-I', str(RUNNER[NATIVE[platform]['family']]), '--lab', str(Path(lab).resolve()), '--platform', platform, test]


def automated(platform):
    """Cases that check their whole criterion on this platform. Everything else needs a person."""
    family = NATIVE[platform]['family']
    return {t for t in NATIVE[platform]['tests'] if CATALOGUE[t]['automation'].get(family, {}).get('coverage') == 'full'}


def machine(path, platform):
    family = NATIVE[platform]['family']  # both files are called cases.py
    spec = importlib.util.spec_from_file_location(family + '_cases', RUNNER[family]); module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return getattr(module, family.capitalize())(path, platform)


def check(path):
    lab, bad = load(path), []
    roots = json.loads((ROOT / 'release/trust-roots.json').read_text())['roots']
    if lab['next_key'] in {r['publicKey'] for r in roots.values()}: bad.append('next_key is a committed trust root; use a separate lab key')
    if lab['key_id'] != roots['production']['keyId']: print('NOTE: installed packages are not production-signed; results are development results only')
    for platform in lab['platforms']:
        guest = machine(path, platform)
        try:
            guest.vm('reset'); guest.wait_up(); guest.marker(); print('ok  ', platform, lab['platforms'][platform]['vm']['name'])
        except (SystemExit, subprocess.SubprocessError, OSError) as e: bad.append(f'{platform}: {e}')
        finally:
            try: guest.vm('poweroff')
            except (SystemExit, subprocess.SubprocessError, OSError): pass
    print('\n'.join('FAIL ' + b for b in bad)); return bool(bad)


def facts(path, platform):
    """Changes nothing: no reset, start or stop. Prints the identity, system, version and architecture."""
    load(path); machine(path, platform).marker(); return False


def attempt(path, platform, tests):
    lab = load(path); out = Path(lab['state']) / 'development'; out.mkdir(parents=True, exist_ok=True); rows = []
    for test in tests:
        t = time.time(); r = subprocess.run(argv(path, platform, test), capture_output=True, text=True)
        (out / f'{platform}-{test}.log').write_text(r.stdout + r.stderr)
        state = {0: 'PASS', 3: 'NOT RUN', 4: 'PARTIAL'}.get(r.returncode, 'FAIL')
        last = (r.stdout + r.stderr).strip().splitlines()[-1:]; rows.append(state)
        print(f'{state:8}{platform} {test} ({time.time() - t:.0f} s)' + ('' if state == 'PASS' else ' ' + ''.join(last)[:200]), flush=True)
    print('Development results. They are not release evidence.'); return any(x != 'PASS' for x in rows)


def run(a):
    lab = load(a.lab); commit = subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], text=True).strip(); failed = False
    work = Path(lab['state']) / 'harness'; work.mkdir(parents=True, exist_ok=True)
    key = work / 'production.pub'; key.write_text(json.loads((ROOT / 'release/trust-roots.json').read_text())['roots']['production']['publicKey'])
    for platform in [a.platform] if a.platform else lab['platforms']:
        auto = automated(platform); config = work / (platform + '.json')
        config.write_text(json.dumps({'platform': platform, 'commands': {t: argv(a.lab, platform, t) if t in auto else None for t in NATIVE[platform]['tests']}}))
        r = subprocess.run([sys.executable, '-I', str(ROOT / 'scripts/native-acceptance.py'), 'run', '--platform', platform, '--config', str(config), '--dir', str(a.evidence),
                            '--packages', lab['packages'], '--candidate', str(a.candidate), '--pubkey', str(key), '--commit', commit, '--disposable-lab', 'isolated-native-vm'])
        failed |= r.returncode != 0
    summary(a.evidence); return failed


def summary(evidence):
    total = done = 0; commit = subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], text=True).strip()
    for p in REQ['platforms']:
        missing = []
        for t in p['tests']:
            f = Path(evidence) / 'logs' / p['id'] / (t + '.result.json')
            ok = f.is_file() and json.loads(f.read_text())['result'] == 'PASS' and ('COMMIT ' + commit) in f.with_name(t + '.log').read_text(errors='replace').splitlines()
            if not ok: missing.append(t)
        total += len(p['tests']); done += len(p['tests']) - len(missing)
        print(f"{p['id']}: {len(p['tests']) - len(missing)}/{len(p['tests'])} PASS" + (' | missing: ' + ', '.join(missing) if missing else ''))
    print(f'TOTAL {done}/{total}'); return done != total


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); ap.add_argument('operation', choices=('check', 'try', 'run', 'summary', 'facts'))
    ap.add_argument('--lab'); ap.add_argument('--platform', choices=NATIVE); ap.add_argument('--tests'); ap.add_argument('--evidence', type=Path); ap.add_argument('--candidate', type=Path); a = ap.parse_args()
    if a.operation == 'summary': return summary(a.evidence)
    if a.operation == 'check': return check(a.lab)
    if a.operation == 'facts': return facts(a.lab, a.platform)
    if a.operation == 'run': return run(a)
    return attempt(a.lab, a.platform, a.tests.split(',') if a.tests else NATIVE[a.platform]['tests'])


if __name__ == '__main__': sys.exit(int(bool(main())))
