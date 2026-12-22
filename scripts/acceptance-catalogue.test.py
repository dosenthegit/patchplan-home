"""The traceability check really notices gaps."""
import copy
import runpy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
C = runpy.run_path(str(ROOT / 'scripts/acceptance-catalogue.py'))
assert C['problems']() == [], C['problems']()
assert (ROOT / 'ACCEPTANCE-MATRIX.md').read_text() == C['matrix'](), 'run scripts/acceptance-catalogue.py write'


def refused(message, edit):
    req, cat = copy.deepcopy(C['REQ']), copy.deepcopy(C['CAT'])
    edit(req, cat)
    assert any(message in p for p in C['problems'](req, cat)), (message, C['problems'](req, cat))


refused('not in the catalogue', lambda r, c: c['tests'].pop())
refused('not demanded by the gate', lambda r, c: [p['tests'].remove('rollback') for p in r['platforms'] if 'rollback' in p['tests']])
refused('must say what is missing', lambda r, c: c['tests'][0]['automation']['linux'].update(coverage='partial'))
refused('must say what is missing', lambda r, c: next(t for t in c['tests'] if t['id'] == 'browser')['automation']['server'].update(coverage='full'))
refused('has no', lambda r, c: c['tests'][0]['automation']['linux'].update(implementation='lab/linux/cases.py:missing'))
refused('real reason', lambda r, c: c['removed'][0].update(reason='CI is green'))
refused('without a case', lambda r, c: c['requirements'].update({'R-NEW': 'x'}))
refused('exactly the families', lambda r, c: c['tests'][0]['automation'].pop('windows'))
print('PASS: traceability from requirement to implementation; missing cases, unexplained removals and overstated coverage are refused')
