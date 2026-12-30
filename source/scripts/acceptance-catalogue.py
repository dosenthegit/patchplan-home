"""Traceability: requirement - acceptance case - criterion - implementation.

  acceptance-catalogue.py check     requirements, catalogue, lab code and ACCEPTANCE-MATRIX.md agree
  acceptance-catalogue.py write     writes ACCEPTANCE-MATRIX.md from the catalogue

These are the 272 cases of the extended validation on machines (lab/README.md). A release does not
depend on them: its mandatory tests are in release/ci-contract.json.

release/acceptance-requirements.json says which cases the extended scope of the gate wants on which platform.
release/acceptance-catalogue.json says why, what must be shown and what does it. A case that is
removed must be listed there with a reason.
"""
import ast
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQ = json.loads((ROOT / 'release/acceptance-requirements.json').read_text())
CAT = json.loads((ROOT / 'release/acceptance-catalogue.json').read_text())
FAMILIES = ('linux', 'windows', 'server')


def problems(req=REQ, cat=CAT, root=ROOT):
    bad = []
    tests = {t['id']: t for t in cat['tests']}
    components = {c['id'] for c in json.loads((root / 'release/risk-policy.json').read_text())['components']}
    demanded = {}
    for p in req['platforms']:
        for t in p['tests']:
            demanded.setdefault(t, set()).add(p['family'])
    if len(tests) != len(cat['tests']):
        bad.append('duplicate case in the catalogue')
    bad += [f'{t}: demanded by the gate but not in the catalogue' for t in sorted(set(demanded) - set(tests))]
    bad += [f'{t}: in the catalogue but not demanded by the gate' for t in sorted(set(tests) - set(demanded))]
    bad += [f'{r}: requirement without a case' for r in cat['requirements'] if not any(t['requirement'] == r for t in cat['tests'])]
    cases = {}
    for name in ('linux', 'windows'):
        tree = ast.parse((root / f'lab/{name}/cases.py').read_text())
        cases[f'lab/{name}/cases.py'] = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)} | \
            {k.slice.value for n in tree.body if isinstance(n, ast.Assign) for k in n.targets if isinstance(k, ast.Subscript) and isinstance(k.slice, ast.Constant)}
    for t in cat['tests']:
        where = t['id']
        if t['requirement'] not in cat['requirements'] or str(t['class']) not in cat['classes'] or t['class'] == 8:
            bad.append(where + ': unknown requirement or class')
        if len(t['procedure']) < 12 or len(t['criterion']) < 15 or not t['components'] or not set(t['components']) <= components:
            bad.append(where + ': procedure, criterion and known components are required')
        if set(t['automation']) != demanded.get(where, set()):
            bad.append(where + ': automation must be described for exactly the families that demand the case')
        for family, a in t['automation'].items():
            file, _, function = a['implementation'].partition(':')
            if a['coverage'] not in ('full', 'partial', 'manual') or (a['coverage'] == 'full') == bool(a.get('missing')):
                bad.append(f'{where}/{family}: coverage below full must say what is missing, full must not')
            if a['coverage'] != 'manual' and not (root / file).is_file():
                bad.append(f'{where}/{family}: {file} does not exist')
            if file in cases and function not in cases[file]:
                bad.append(f'{where}/{family}: {file} has no {function}')
    for r in cat['removed']:
        if r['id'] in demanded or len(r['reason']) < 80 or r['platforms'] < 1:
            bad.append(r['id'] + ': a removed case needs a real reason and must be gone')
    return bad


def matrix(req=REQ, cat=CAT):
    where = {}
    for p in req['platforms']:
        for t in p['tests']:
            where.setdefault(t, []).append(p)
    out = ['# Matrix of the extended validation', '', 'Generated from `release/acceptance-catalogue.json` and `release/acceptance-requirements.json` by `scripts/acceptance-catalogue.py write`. Do not edit.', '',
           f"{sum(len(p['tests']) for p in req['platforms'])} results: {len(cat['tests'])} cases on {len(req['platforms'])} platforms. **A release does not need them**: what every release must pass is in `release/ci-contract.json` and runs by itself (docs/RELEASE-ACCEPTANCE.md). "
           'This is the wider programme for real machines, for example before a large change of the agents. This file says what is tested, never that it was.', '',
           'Coverage: **full** means that the program checks the whole criterion; **partial** and **manual** cases never pass automatically, a person records them.', '', '## Classes', '']
    count = {k: 0 for k in cat['classes']}
    for t in cat['tests']:
        count[str(t['class'])] += len(where[t['id']])
    count['8'] = 0
    out += ['| Class | Meaning | Results |', '|---|---|---|'] + [f'| {k} | {v} | {count[k]} |' for k, v in cat['classes'].items()]
    out += ['', '## Platforms', '', '| Platform | System | Architecture | Cases |', '|---|---|---|---|'] + [f"| `{p['id']}` | {p['os']} | {p['arch']} | {len(p['tests'])} |" for p in req['platforms']]
    for r, text in cat['requirements'].items():
        out += ['', f'## {r}', '', text, '', '| Case | Class | Platforms | Procedure | Must be shown | Implementation |', '|---|---|---|---|---|---|']
        for t in cat['tests']:
            if t['requirement'] != r:
                continue
            families = [f'{n} {f}' for f in FAMILIES if (n := sum(p['family'] == f for p in where[t['id']]))]
            how = '<br>'.join(f"{f}: **{a['coverage']}**, `{a['implementation']}`" + (f" (missing: {a['missing']})" if a.get('missing') else '') for f, a in t['automation'].items())
            out.append(f"| `{t['id']}` | {t['class']} | {', '.join(families)} | {t['procedure']} | {t['criterion']} | {how} |")
    out += ['', '## Removed cases', '', '| Case | Results | Class | Reason |', '|---|---|---|---|'] + [f"| `{r['id']}` | {r['platforms']} | {r['class']} | {r['reason']} |" for r in cat['removed']]
    return '\n'.join(out) + '\n'


def main():
    if sys.argv[1:] == ['write']:
        (ROOT / 'ACCEPTANCE-MATRIX.md').write_text(matrix())
    elif sys.argv[1:] != ['check']:
        sys.exit(__doc__)
    bad = problems()
    if (ROOT / 'ACCEPTANCE-MATRIX.md').read_text() != matrix():
        bad.append('ACCEPTANCE-MATRIX.md is not generated from the catalogue; run write')
    print('\n'.join('FAIL ' + b for b in bad) or 'PASS: every mandatory case has a requirement, criterion and implementation; every removed case has a reason')
    sys.exit(bool(bad))


if __name__ == '__main__':
    main()
