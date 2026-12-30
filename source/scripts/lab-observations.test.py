#!/usr/bin/env python3
"""What a lab run says about the tested machine must be true: its system and its vulnerability result.
Fixtures only; no machine and no scanner is used, and nothing here is an acceptance result."""
import copy
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'lab'))
import common

# --- every platform of the requirements can be named by its own machine, and only by it
MACHINES = {'debian-12': ('debian', '12', 'x86_64'), 'debian-13': ('debian', '13', 'x86_64'), 'ubuntu-24.04': ('ubuntu', '24.04', 'x86_64'), 'ubuntu-24.04-arm64': ('ubuntu', '24.04', 'aarch64'),
            'rocky': ('rocky', '9.6', 'x86_64'), 'fedora': ('fedora', '43', 'x86_64'), 'alpine': ('alpine', '3.22.1', 'x86_64'), 'opensuse-leap': ('opensuse-leap', '15.6', 'x86_64'),
            'windows-11': ('Client', 26200, '25H2', 'X64'), 'windows-server-2022': ('Server', 20348, '21H2', 'X64'), 'windows-server-2025': ('Server', 26100, '24H2', 'X64')}
native = {k: v for k, v in common.REQUIRED.items() if v['family'] != 'server'}
assert set(MACHINES) == set(native), set(MACHINES) ^ set(native)


def named(machine):
    if len(machine) == 3: return common.LINUX.get(machine[0], machine[0]), machine[1], common.ARCH.get(machine[2], machine[2])
    return common.windows_name(machine[0], machine[1]), machine[2], common.ARCH[machine[3]]


for platform, required in native.items():
    for name, machine in {**MACHINES, 'windows-10': ('Client', 19045, '22H2', 'X64'), 'windows-server-2019': ('Server Core', 17763, '1809', 'X64'), 'armv7': ('debian', '12', 'armv7l')}.items():
        try: common.GATE['observed_guest'](common.GATE['guest_line'](*named(machine)).encode(), required); accepted = True
        except ValueError: accepted = False
        assert accepted == (name == platform), (platform, name)

# --- the vulnerability result describes this machine, or the case fails
packages = {'curl': ['8.5.0-2'], 'libc6': ['2.39-0', '2.39-0'], 'bash': ['5.2-1']}
finding = dict(id='CVE-2026-1000', package='curl', installed='8.5.0-2', fixed='8.5.0-3', severity='HIGH')
good = dict(received=200, os='ubuntu 24.04 x86_64', packages=4, status='completed', total=1, findings=[finding])
problems = lambda **change: common.vulnerability_problems({**copy.deepcopy(good), **change}, 100, 'ubuntu 24.04 x86_64', packages, {'curl'})
assert problems() == [], problems()
for text, change in (('older than this inventory', dict(received=99)), ('older than this inventory', dict(received=None)), ('the result is for', dict(os='ubuntu 22.04 x86_64')), ('the result is for', dict(os='ubuntu 24.04 aarch64')),
                     ('3 packages were assessed, 4 are installed', dict(packages=3)), ('status partial', dict(status='partial', reason='x')), ('status failed', dict(status='failed')), ('status unsupported', dict(status='unsupported')),
                     ('status None', dict(status=None)), ('no finding at all', dict(findings=[], total=0)), ('no finding at all', dict(total=0)), ('not installed', dict(findings=[dict(finding, installed='8.4.0-1')])), ('not installed', dict(findings=[dict(finding, package='nginx')])),
                     ('no valid identifier', dict(findings=[dict(finding, id='populated')])), ('no valid identifier', dict(findings=[dict(finding, severity='')])), ('matches an update', dict(findings=[dict(finding, fixed='')])),
                     ('matches an update', dict(findings=[dict(finding, package='bash', installed='5.2-1')]))):
    assert any(text in p for p in problems(**change)), (text, problems(**change))
assert common.vulnerability_problems(None, 100, 'x', packages, {'curl'}) == ['the server has no result for this host']
assert common.vulnerability_problems({**good, 'findings': [dict(finding, installed='0:8.5.0-2')]}, 100, 'ubuntu 24.04 x86_64', packages, {'curl'}) == []
fedora = lambda **change: common.vulnerability_problems({**good, 'status': 'unsupported', 'reason': 'Distribution is outside central scan coverage.', 'findings': [], **change}, 100, 'ubuntu 24.04 x86_64', packages, set(), covered=False)
assert fedora() == [] and all(fedora(**c) for c in (dict(status='completed'), dict(reason=''), dict(findings=[finding])))
for family in ('linux', 'windows'):  # the case uses the rule; a populated field is no longer enough
    source = (ROOT / f'lab/{family}/cases.py').read_text(); case = source[source.index('def inventory(L)'):]; case = case[:case.index('\ndef ')]
    assert 'L.vulnerabilities(' in case and "['system']" in case and not re.search(r"scannedAt|== 'ok'", case), family
print('PASS: a lab run names the real operating system, version and architecture, and a vulnerability result that is old, foreign, partial, empty or invented fails')
