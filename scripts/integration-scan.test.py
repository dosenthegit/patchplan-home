"""The zero rule of the integration image refuses everything but a complete, current, clean result.

All documents here are SYNTHETIC. They test scripts/check-integration-scan.py and say nothing about a
real image; CI scans that with scripts/integration-image.sh.
"""
import base64
import concurrent.futures
import copy
import datetime
import gzip
import hashlib
import io
import json
import os
import re
import runpy
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
C = runpy.run_path(str(ROOT / 'scripts/check-integration-scan.py'))
NOW = datetime.datetime(2026, 12, 23, 12, tzinfo=datetime.timezone.utc)
NODE = [('npm', '11.21.2', '/usr/local/lib/node_modules/npm/package.json'), ('@npmcli/fs', '5.0.0', '/usr/local/lib/node_modules/npm/node_modules/@npmcli/fs/package.json'),
        ('semver', '7.7.4', '/usr/local/lib/node_modules/npm/node_modules/semver/package.json'), ('semver', '7.7.4', '/usr/local/lib/node_modules/npm/node_modules/a/node_modules/semver/package.json')]
FIXED = {'busybox': '1.38.0-r13', 'busybox-binsh': '1.38.0-r13', 'ssl_client': '1.38.0-r13', 'musl': '1.2.6-r7', 'zlib': '1.4-r0', 'libssl3': '3.5.10-r0', 'libstdc++': '15.2.0-r9'}
LAYERS = ['sha256:' + c * 64 for c in 'ab']


def at(**delta):
    return (NOW - datetime.timedelta(**delta)).strftime('%Y-%m-%dT%H:%M:%SZ')


def sha1(name, version):
    return hashlib.sha1((name + version).encode()).hexdigest()


def q1(value):
    return 'Q1' + base64.b64encode(bytes.fromhex(value)).decode()


def documents(packages=FIXED, node=()):
    """A complete and consistent set; node: the packages of npm, as in the baseline."""
    purl = lambda n, v: f'pkg:apk/alpine/{n}@{v}?arch=x86_64&distro=3.25.1'
    npm = lambda n, v: f'pkg:npm/{n.replace("@", "%40")}@{v}'
    prop = lambda **k: [{'name': 'aquasecurity:trivy:' + a, 'value': b} for a, b in k.items()]
    results = [{'Target': 'synthetic (alpine 3.25.1)', 'Class': 'os-pkgs', 'Type': 'alpine', 'Packages': [
        {'Name': n, 'Version': v, 'Digest': 'sha1:' + sha1(n, v), 'Identifier': {'PURL': purl(n, v)}, 'Layer': {'DiffID': LAYERS[0]}} for n, v in packages.items()]}]
    components = [{'bom-ref': 'os', 'type': 'operating-system', 'name': 'alpine', 'version': '3.25.1'}] + [
        {'bom-ref': purl(n, v), 'type': 'library', 'name': n, 'version': v, 'purl': purl(n, v), 'hashes': [{'alg': 'SHA-1', 'content': sha1(n, v)}],
         'properties': prop(PkgType='alpine', LayerDiffID=LAYERS[0])} for n, v in packages.items()]
    if node:
        results.append({'Target': 'Node.js', 'Class': 'lang-pkgs', 'Type': 'node-pkg', 'Packages': [
            {'Name': n, 'Version': v, 'FilePath': p[1:], 'Identifier': {'PURL': npm(n, v)}, 'Layer': {'DiffID': LAYERS[1]}} for n, v, p in node]})
        for n, v, p in node:
            group, _, name = n.rpartition('/')
            components.append({'bom-ref': p, 'type': 'library', 'name': name, 'version': v, 'purl': npm(n, v), 'properties': prop(PkgType='node-pkg', FilePath=p[1:], LayerDiffID=LAYERS[1]), **({'group': group} if group else {})})
    return {
        'identity': {'imageId': 'sha256:' + 'c' * 64, 'localId': 'sha256:' + 'd' * 64, 'manifestDigest': 'sha256:' + 'e' * 64, 'buildDigest': 'sha256:' + 'e' * 64, 'diffIds': LAYERS, 'platform': 'linux/amd64', 'size': 1},
        'scanner': {'version': '0.77.0', 'sha256': 'e' * 64, 'startedAt': at(minutes=10), 'database': {'Version': 2, 'UpdatedAt': at(hours=5), 'NextUpdate': at(hours=-19), 'DownloadedAt': at(minutes=9)}},
        'report': {'SchemaVersion': 2, 'ArtifactType': 'container_image', 'Trivy': {'Version': '0.77.0'}, 'CreatedAt': '2026-12-23T11:55:00.123456789Z',
                   'Metadata': {'ImageID': 'sha256:' + 'c' * 64, 'DiffIDs': LAYERS, 'OS': {'Family': 'alpine', 'Name': '3.25.1'}, 'ImageConfig': {'env': 'private'}},
                   'Results': results},
        'sbom': {'bomFormat': 'CycloneDX', 'metadata': {'timestamp': '2026-12-23T11:56:00+00:00', 'tools': {'components': [{'name': 'trivy', 'version': '0.77.0'}]},
                                                        'component': {'properties': [{'name': 'aquasecurity:trivy:DiffID', 'value': x} for x in reversed(LAYERS)] + prop(ImageID='sha256:' + 'c' * 64)}},
                 'components': components},
        'apk': ''.join(f'{n}-{v}\n' for n, v in packages.items()),
        'hashes': ''.join(f'{n} {v} {q1(sha1(n, v))}\n' for n, v in packages.items()),
        'packages': {'apk': {n: {'version': v, 'sha1': sha1(n, v), 'files': {}} for n, v in packages.items()}, 'node': [list(x) for x in node], 'world': []},
        'archive': 'f' * 64 + '\n',
    }


def run(docs, record=False):
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        for name, file in (('identity', 'identity.json'), ('scanner', 'scanner.json'), ('report', 'raw.json'), ('sbom', 'sbom.cdx.json'), ('apk', 'apk.txt'), ('hashes', 'apk-hashes.txt'),
                           ('packages', 'packages.json'), ('archive', 'archive.sha256')):
            value = docs[name]
            if value is not None:
                (d / file).write_text(value if isinstance(value, str) else json.dumps(value))
        summary = C['verify'](d / 'raw.json', d, d / 'scanner.json', record, NOW)
        exported = (d / 'trivy.json').read_text()
        assert 'ImageConfig' not in exported and 'private' not in exported and summary == json.loads((d / 'summary.json').read_text())
        return summary


def refused(name, change, needle, record=False, docs=None):
    docs = docs or documents()
    replaced = change(docs)
    try:
        run(replaced if isinstance(replaced, dict) and 'report' in replaced else docs, record)
    except (C['Refused'], KeyError, TypeError, AttributeError, ValueError, OSError) as e:
        assert needle in str(e), (name, str(e))
    else:
        raise AssertionError('accepted: ' + name)


def finding(severity='LOW', **kw):
    return {'VulnerabilityID': 'CVE-0000-0001', 'PkgName': 'musl', 'InstalledVersion': '1.2.6-r7', 'Severity': severity, **kw}


def add(severity, target=0, **kw):
    def change(d):
        while len(d['report']['Results']) <= target:
            d['report']['Results'].append({'Target': 'x', 'Class': 'lang-pkgs', 'Type': 'node-pkg'})
        d['report']['Results'][target]['Vulnerabilities'] = [finding(severity, **kw)]
    return change


def put(document, *path, value):
    def change(d):
        node = d[document]
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
    return change


good = run(documents())
assert good['accepted'] and good['findings'] == 0 and good['systemPackages'] == 7
for severity in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN', 'NEGLIGIBLE', '', None):
    refused(f'finding {severity}', add(severity), '1 findings: CVE-0000-0001')
refused('finding without a correction', add('LOW', FixedVersion=''), '1 findings')
refused('finding in another group', add('HIGH', target=1), '1 findings')
refused('unreadable finding', put('report', 'Results', 0, 'Vulnerabilities', value=[{'Severity': 'LOW'}]), 'unreadable finding')
refused('unreadable findings', put('report', 'Results', 0, 'Vulnerabilities', value='none'), 'unreadable findings')
refused('suppressed finding', put('report', 'Results', 0, 'ExperimentalModifiedFindings', value=[{'Status': 'ignored'}]), 'suppressed')
print('PASS (synthetic): a finding of any or no severity, in any group, with or without a correction, is refused')

for name, value in (('no report', None), ('empty file', ''), ('not JSON', '{'), ('empty object', {}), ('list', []), ('duplicate key', '{"SchemaVersion":2,"SchemaVersion":2}')):
    refused(name, lambda d, value=value: d.__setitem__('report', value), '')
for name, change, needle in (
        ('no results', put('report', 'Results', value=[]), 'empty report'),
        ('no package list', put('report', 'Results', 0, 'Packages', value=[]), 'scanned packages differ'),
        ('system not scanned', put('report', 'Results', 0, 'Class', value='lang-pkgs'), 'were not scanned'),
        ('one package missing', lambda d: d['report']['Results'][0]['Packages'].pop(), 'scanned packages differ'),
        ('another version', put('report', 'Results', 0, 'Packages', 3, 'Version', value='9-r0'), 'scanned packages differ'),
        ('another package hash', put('report', 'Results', 0, 'Packages', 0, 'Digest', value='sha1:' + '0' * 40), 'scanned packages differ'),
        ('another image', put('report', 'Metadata', 'ImageID', value='sha256:' + '0' * 64), 'another image'),
        ('other layers', put('report', 'Metadata', 'DiffIDs', value=LAYERS[:1]), 'another image'),
        ('another system', put('report', 'Metadata', 'OS', value={'Family': 'debian', 'Name': '13'}), 'unexpected or unsupported'),
        ('unsupported system', put('report', 'Metadata', 'OS', 'EOSL', value=True), 'unexpected or unsupported'),
        ('another scanner', put('report', 'Trivy', 'Version', value='0.76.0'), 'reviewed scanner'),
        ('other scanner file', put('scanner', 'version', value='0.76.0'), 'another scanner'),
        ('old scan', put('report', 'CreatedAt', value=at(hours=2)), 'not from this run'),
        ('future scan', put('report', 'CreatedAt', value='2027-01-01T00:00:00Z'), 'not from this run'),
        ('no time', put('report', 'CreatedAt', value=None), 'invalid time'),
        ('old database', put('scanner', 'database', 'UpdatedAt', value=at(hours=100)), 'not current'),
        ('database not loaded now', put('scanner', 'database', 'DownloadedAt', value=at(hours=1)), 'not from this run'),
        ('no database', put('scanner', 'database', value=None), 'database is missing'),
        ('no bill of materials', lambda d: d.__setitem__('sbom', None), 'sbom.cdx.json'),
        ('bill of materials of another image', put('sbom', 'metadata', 'component', 'properties', value=[]), 'bill of materials of another image'),
        ('incomplete bill of materials', lambda d: d['sbom']['components'].pop(), 'bill of materials differs'),
        ('old bill of materials', put('sbom', 'metadata', 'timestamp', value=at(days=1)), 'not from this run'),
        ('no package list from the image', lambda d: d.__setitem__('apk', ''), 'missing or unreadable'),
        ('package database differs', lambda d: d.__setitem__('hashes', d['hashes'].replace('1.2.6-r7', '1.2.6-r8')), 'differs from apk'),
        ('unplanned component', lambda d: d['report']['Results'].append({'Target': 'Node.js', 'Class': 'lang-pkgs', 'Type': 'node-pkg', 'Packages': [{'Name': 'npm', 'Version': '1', 'FilePath': 'x/package.json', 'Identifier': {'PURL': 'pkg:npm/npm@1'}, 'Layer': {'DiffID': LAYERS[0]}}]}), 'unplanned'),
        ('unplanned library', lambda d: d['sbom']['components'].append({'bom-ref': 'x', 'type': 'library', 'name': 'npm', 'version': '1', 'purl': 'pkg:npm/npm@1'}), 'unplanned')):
    refused(name, change, needle)
for version in ('1.38.0-r9', '1.38.0-r12', '1.37.9-r40'):
    refused('old BusyBox ' + version, lambda d: d, 'not the corrected ones', docs=documents(FIXED | {'busybox-binsh': version}))
assert run(documents(FIXED | {n: '1.38.1-r0' for n in C['FAMILY']}))['accepted']
print('PASS (synthetic): empty, malformed, old, foreign, incomplete and exchanged documents are refused')


def properties(change):
    def apply(d):
        c = d['sbom']['metadata']['component']
        c['properties'] = change(c['properties'])
    return apply


# G01: the bill of materials names exactly this image.
image_id = {'name': 'aquasecurity:trivy:ImageID', 'value': 'sha256:' + 'c' * 64}
for name, change in (('no image ID', lambda p: [x for x in p if not x['name'].endswith('ImageID')]), ('another image ID', lambda p: [x for x in p if x != image_id] + [image_id | {'value': 'sha256:' + '0' * 64}]),
                     ('the local ID instead', lambda p: [x for x in p if x != image_id] + [image_id | {'value': 'sha256:' + 'd' * 64}]), ('two image IDs', lambda p: p + [image_id | {'value': 'sha256:' + '0' * 64}]),
                     ('the image ID twice', lambda p: p + [image_id]), ('an empty image ID', lambda p: [x for x in p if x != image_id] + [image_id | {'value': ''}])):
    refused(name, properties(change), 'without the image ID of this image')
print('PASS (synthetic, G01): a missing, other, repeated or empty image ID in the bill of materials is refused')


def again(document, *path, index=0, last=False, **other):
    """The entry a second time, unchanged or with another value."""
    def change(d):
        rows = d[document]
        for key in path:
            rows = rows[key]
        rows.append(copy.deepcopy(rows[index]) | other)
        if last and document == 'sbom':
            rows[-1]['bom-ref'] = 'second'
    return change


# G02: a repeated entry is never merged, wherever it is.
for name, change, needle, node in (
        ('report', again('report', 'Results', 0, 'Packages'), 'duplicate package in the scanned packages', ()),
        ('report, other layer', again('report', 'Results', 0, 'Packages', Layer={'DiffID': LAYERS[1]}), 'duplicate package in the scanned packages', ()),
        ('report, whole group', again('report', 'Results'), 'duplicate result group', ()),
        ('bill of materials', again('sbom', 'components', index=1, last=True), 'duplicate package in the bill of materials', ()),
        ('bill of materials, reference', again('sbom', 'components', index=1), 'duplicate component reference', ()),
        ('package list', lambda d: d.__setitem__('apk', d['apk'] + 'musl-1.2.6-r7\n'), 'duplicate package', ()),
        ('package list, other version', lambda d: d.__setitem__('apk', d['apk'] + 'musl-1.2.6-r6\n'), 'duplicate package', ()),
        ('package database', lambda d: d.__setitem__('hashes', d['hashes'] + d['hashes'].splitlines()[3] + '\n'), 'duplicate package in the package database', ()),
        ('npm in the report', again('report', 'Results', 1, 'Packages'), 'duplicate package in the scanned packages', NODE),
        ('npm in the bill of materials', again('sbom', 'components', index=8, last=True), 'duplicate package in the bill of materials', NODE),
        ('npm in the image', again('packages', 'node'), '', NODE)):
    if name == 'npm in the image':
        change, needle = (lambda d: d['packages']['node'].append(d['packages']['node'][0])), 'duplicate package file'
    refused('duplicate in ' + name, change, needle, record=bool(node), docs=documents(node=node))
print('PASS (synthetic, G02): repeated packages, groups and references are refused in every list')

# G03: the times of the vulnerability database.
stamp = lambda name, value: put('scanner', 'database', name, value=value)
for name, change, needle in (
        ('built in the future', stamp('UpdatedAt', at(minutes=-5)), 'time in the future'), ('loaded in the future', stamp('DownloadedAt', at(minutes=-5)), 'time in the future'),
        ('one second in the future', stamp('DownloadedAt', at(seconds=-1)), 'time in the future'), ('built after it was loaded', stamp('UpdatedAt', at(minutes=8)), 'loaded before it was built'),
        ('next update before this one', stamp('NextUpdate', at(hours=6)), 'inconsistent next update'), ('next update at the same time', stamp('NextUpdate', at(hours=5)), 'inconsistent next update'),
        ('next update in a month', stamp('NextUpdate', at(days=-30)), 'inconsistent next update'),
        ('no next update', stamp('NextUpdate', None), 'invalid time'), ('no loading time', stamp('DownloadedAt', '0001-01-01T00:00:00Z'), 'loaded before it was built'),
        ('no time zone', stamp('UpdatedAt', '2026-12-23T07:00:00'), 'invalid time'), ('impossible date', stamp('UpdatedAt', '2026-12-32T07:00:00Z'), ''), ('a number', stamp('UpdatedAt', 1798012773), 'invalid time'),
        ('another format', stamp('Version', 1), 'another format'), ('the scan starts in the future', put('scanner', 'startedAt', value=at(minutes=-1)), 'started in the future'),
        ('report older than the database', put('report', 'CreatedAt', value=at(minutes=9, seconds=30)), 'not from this run'),
        ('bill of materials older than the database', put('sbom', 'metadata', 'timestamp', value=at(minutes=9, seconds=30)), 'not from this run'),
        ('report one second in the future', put('report', 'CreatedAt', value=at(seconds=-1)), 'not from this run')):
    refused('database: ' + name, change, needle)


def outdated(d):
    d['scanner']['database'].update(UpdatedAt=at(hours=97), NextUpdate=at(hours=73))


refused('database: 97 hours old', outdated, 'not current')
print('PASS (synthetic, G03): future, inconsistent and outdated database times are refused')

# G04: every group of packages in all three lists, npm of the baseline included.
baseline = lambda: documents(FIXED | {n: '1.38.0-r9' for n in C['FAMILY']}, NODE)
assert run(baseline(), True)['otherPackages'] == 4
extra = {'Name': 'other', 'Version': '1', 'FilePath': 'usr/lib/x', 'Identifier': {'PURL': 'pkg:pypi/other@1'}, 'Layer': {'DiffID': LAYERS[0]}}
for name, change, needle in (
        ('npm missing in the report', lambda d: d['report']['Results'].pop(), 'scanned packages differ'),
        ('one npm package missing in the report', lambda d: d['report']['Results'][1]['Packages'].pop(), 'scanned packages differ'),
        ('npm missing in the bill of materials', lambda d: d['sbom'].__setitem__('components', d['sbom']['components'][:8]), 'bill of materials differs'),
        ('one npm package missing in the bill of materials', lambda d: d['sbom']['components'].pop(), 'bill of materials differs'),
        ('npm missing in the image', lambda d: d['packages'].__setitem__('node', []), 'scanned packages differ'),
        ('one more npm package in the image', lambda d: d['packages']['node'].append(['left-pad', '1.3.0', '/opt/package.json']), 'scanned packages differ'),
        ('another version of an npm package', put('report', 'Results', 1, 'Packages', 0, 'Version', value='1'), 'scanned packages differ'),
        ('another place of an npm package', put('report', 'Results', 1, 'Packages', 0, 'FilePath', value='opt/package.json'), 'scanned packages differ'),
        ('a group only in the report', lambda d: d['report']['Results'].append({'Target': 'Python', 'Class': 'lang-pkgs', 'Type': 'python-pkg', 'Packages': [extra]}), 'unplanned or missing in python-pkg'),
        ('a kind only in the bill of materials', lambda d: d['sbom']['components'].append({'bom-ref': 'x', 'type': 'library', 'name': 'other', 'version': '1', 'purl': 'pkg:pypi/other@1', 'properties': [
            {'name': 'aquasecurity:trivy:' + a, 'value': b} for a, b in (('PkgType', 'python-pkg'), ('FilePath', 'usr/lib/x'), ('LayerDiffID', LAYERS[0]))]}), 'unplanned or missing in python-pkg'),
        ('a program in the bill of materials', lambda d: d['sbom']['components'].append({'bom-ref': 'x', 'type': 'application', 'name': 'usr/bin/tool'}), 'unplanned component'),
        ('another system in the bill of materials', put('sbom', 'components', 0, 'version', value='3.24.0'), 'another system'),
        ('another hash in the bill of materials', put('sbom', 'components', 1, 'hashes', value=[{'alg': 'SHA-1', 'content': '0' * 40}]), 'bill of materials differs'),
        ('another package name for the scanner', put('sbom', 'components', 8, 'purl', value='pkg:npm/other@1'), 'differently'),
        ('another layer in the bill of materials', put('sbom', 'components', 1, 'properties', value=[{'name': 'aquasecurity:trivy:' + a, 'value': b} for a, b in (('PkgType', 'alpine'), ('LayerDiffID', LAYERS[1]))]), 'differently'),
        ('an unknown layer', put('report', 'Results', 0, 'Packages', 0, 'Layer', value={'DiffID': 'sha256:' + '0' * 64}), 'unknown layer'),
        ('other packages in the layers than in the container', put('packages', 'apk', 'musl', 'version', value='1.2.6-r8'), 'other packages than the running image'),
        ('a finding for an absent package', lambda d: d['report']['Results'][1].__setitem__('Vulnerabilities', [finding(PkgName='left-pad')]), 'not in the image')):
    refused(name, change, needle, True, baseline())
refused('npm left in the corrected image, consistently in all lists', lambda d: d, 'unplanned components', docs=documents(node=NODE))
print('PASS (synthetic, G04): every group must be the same in the image, the report and the bill of materials; npm of the baseline included')

# The baseline is recorded with its findings, but only from a genuine and complete scan.
old = baseline()
add('HIGH')(old)
old['report']['Results'][1]['Vulnerabilities'] = [finding('ODD', PkgName='npm', InstalledVersion='11.21.2')]
summary = run(copy.deepcopy(old), True)
assert not summary['accepted'] and summary['findings'] == 2 and summary['severities'] == {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 0, 'LOW': 0, 'UNKNOWN': 0, 'ODD': 1} and summary['otherPackages'] == 4
assert summary['sha256']['archive'] == 'f' * 64 and all(len(x) == 64 for x in summary['sha256'].values()) and summary['image']['manifestDigest'] == 'sha256:' + 'e' * 64
refused('scanned archive not recorded', lambda d: d.__setitem__('archive', ''), 'archive is not recorded', True, copy.deepcopy(old))
refused('baseline of another image', put('report', 'Metadata', 'ImageID', value='x'), 'another image', True, copy.deepcopy(old))
print('PASS (synthetic): the baseline is recorded with every finding and never accepted')



# --- G06: from the build to the files, with small real archives in the format of `docker save` -------

def sha(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def tar(entries):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w', format=tarfile.PAX_FORMAT) as t:
        for name, value, *more in entries:
            info = tarfile.TarInfo(name)
            for key, x in (more[0] if more else {}).items():
                setattr(info, key, x)
            if value is None:
                info.type = tarfile.DIRTYPE
                t.addfile(info)
            elif isinstance(value, bytes):
                info.size = len(value)
                t.addfile(info, io.BytesIO(value))
            else:
                info.type, info.linkname = value
                t.addfile(info)
    return out.getvalue()


# The six account files before and after BusyBox adds klogd. Every line is SYNTHETIC: other accounts and
# another order than in Alpine, no real password field.
DAY = 20811  # 2026-12-24: not the day of the review, as in every later run of CI
USERS = 'root:x:0:0:root:/root:/bin/sh\nsample:x:7:7:sample:/:/sbin/nologin\n'
GROUPS = 'root:x:0:root\nsample:x:7:sample\nwheel:x:10:root\nusers:x:100:\n'
SECRETS = 'root:*::0:::::\nsample:!::0:::::\n'
NODE_USER, NODE_SECRET = 'node:x:1000:1000::/home/node:/bin/sh\n', 'node:!:20000:0:99999:7:::\n'
BEFORE = {'/etc/passwd': USERS + NODE_USER, '/etc/passwd-': USERS, '/etc/group': GROUPS + 'node:x:1000:node\n', '/etc/group-': GROUPS + 'node:x:1000:\n',
          '/etc/shadow': SECRETS + NODE_SECRET, '/etc/shadow-': SECRETS}


def after(day=DAY):
    return {'/etc/passwd': BEFORE['/etc/passwd'] + 'klogd:x:100:101:klogd:/dev/null:/sbin/nologin\n', '/etc/passwd-': BEFORE['/etc/passwd'],
            '/etc/group': BEFORE['/etc/group'] + 'klogd:x:101:klogd\n', '/etc/group-': BEFORE['/etc/group'] + 'klogd:x:101:\n',
            '/etc/shadow': BEFORE['/etc/shadow'] + f'klogd:!:{day}:0:99999:7:::\n', '/etc/shadow-': BEFORE['/etc/shadow']}


def account_layer(files, **other):
    """The files as entries of a layer; other: more attributes for all of them."""
    return [(path[1:], text.encode(), ({'mode': 0o640, 'gid': 42} if 'shadow' in path else {'mode': 0o644}) | other) for path, text in files.items()]


SYSTEM = FIXED | {'alpine-baselayout-data': '3.8.0-r0', 'alpine-release': '3.25.1-r0'}
OLD = {n: '1.38.0-r9' for n in C['FAMILY']}
WORLD = b'alpine-baselayout\nbusybox=1.38.0-r13\nbusybox-binsh=1.38.0-r13\nssl_client=1.38.0-r13\n'
PLACE = {'busybox': 'bin/busybox', 'busybox-binsh': 'bin/sh', 'ssl_client': 'usr/bin/ssl_client'}


def database(packages, files):
    out = []
    for n, v in packages.items():
        block = f'C:{q1(sha1(n, v))}\nP:{n}\nV:{v}\n'
        if n in PLACE:
            folder, name = PLACE[n].split('/')[:-1], PLACE[n].split('/')[-1]
            block += f'F:{"/".join(folder)}\nM:0:0:755\nR:{name}\na:0:0:755\nZ:{q1(hashlib.sha1(files[PLACE[n]]).hexdigest())}\n'
        out.append(block)
    return '\n'.join(out).encode()


def side(rev, log=b'1', day=DAY):
    """The layers of an image: the base with npm and, if corrected, the step that corrects it."""
    old, new = SYSTEM | OLD, SYSTEM
    content = lambda v: {'bin/busybox': b'busybox ' + v.encode(), 'bin/sh': b'/bin/busybox', 'usr/bin/ssl_client': b'client ' + v.encode()}
    sh = (tarfile.SYMTYPE, '/bin/busybox')
    x = {'mode': 0o755}
    first = content('r9')
    layers = [[('bin', None, x), ('bin/busybox', first['bin/busybox'], x), ('bin/sh', sh), ('bin/ls', sh), ('usr/bin', None, x), ('usr/bin/ssl_client', first['usr/bin/ssl_client'], x),
               ('lib/apk/db/installed', database(old, first)), ('etc/apk/world', b'alpine-baselayout\nbusybox\n'), ('usr/local/bin/node', b'node', x),
               ('usr/local/bin/npm', (tarfile.SYMTYPE, '../lib/node_modules/npm/bin/npm-cli.js')), ('etc', None, x), *account_layer(BEFORE), ('etc/issue', b'root'), ('etc/hard', (tarfile.LNKTYPE, 'etc/issue')), ('usr/local/lib/node_modules', None, x),
               ('usr/local/lib/node_modules/npm', None, x), ('usr/local/lib/node_modules/npm/package.json', b'{"name":"npm","version":"11.21.2"}'),
               ('usr/local/lib/node_modules/npm/docs/package.json', b'{"type":"module"}')]]
    if rev:
        second = content('r13')
        layers += [[('bin/busybox', second['bin/busybox'], x), ('usr/bin/ssl_client', second['usr/bin/ssl_client'], x), ('lib/apk/db/installed', database(new, second)),
                    ('etc/apk/world', WORLD), ('var/log/apk.log', log), *account_layer(after(day))],
                   [('usr/local/lib/node_modules/.wh.npm', b''), ('usr/local/bin/.wh.npm', b'')]]
    return layers + [[('app', None, x), ('app/service.mjs', b'service'), ('app/sbom.mjs', b'sbom')]]


class Image:
    """layers -> blobs, configuration, manifest, optional index -> archive, inspect and build metadata."""

    def __init__(self, layers, packed=False, index=False):
        raw = [tar(x) for x in layers]
        stored = [gzip.compress(x, mtime=0) if packed else x for x in raw]
        self.blobs = {sha(x): x for x in stored}
        self.config = {'os': 'linux', 'architecture': 'amd64', 'config': {'User': 'node', 'Cmd': ['node', 'service.mjs']}, 'rootfs': {'type': 'layers', 'diff_ids': [sha(x) for x in raw]}}
        self.layers = [{'digest': sha(x), 'size': len(x)} for x in stored]
        self.index = index
        self.seal()

    def add(self, value):
        data = json.dumps(value).encode()
        self.blobs[sha(data)] = data
        return {'digest': sha(data), 'size': len(data)}

    def seal(self):
        config = self.add(self.config)
        self.manifest = {'schemaVersion': 2, 'config': config, 'layers': self.layers}
        top = self.add(self.manifest)
        if self.index:
            top = self.add({'manifests': [top | {'platform': {'os': 'linux', 'architecture': 'amd64'}},
                                          {'digest': 'sha256:' + '9' * 64, 'size': 1, 'platform': {'os': 'unknown', 'architecture': 'unknown'}, 'annotations': {'vnd.docker.reference.type': 'attestation-manifest'}}]})
        self.top = {'manifests': [top]}
        self.old = [{'Config': 'blobs/sha256/' + config['digest'][7:], 'Layers': ['blobs/sha256/' + x['digest'][7:] for x in self.layers]}]
        self.inspect = [{'Id': top['digest'] if self.index else config['digest'], 'Os': 'linux', 'Architecture': 'amd64', 'RootFS': {'Layers': self.config['rootfs']['diff_ids']}, 'Size': 5}]
        tag, base = C['REFERENCE']['base']
        self.build = {'buildx.build.provenance': {'materials': [{'uri': f"pkg:docker/{tag.replace(':', '@')}?digest={base}&platform=linux%2Famd64", 'digest': {'sha256': base[7:]}}],
                                                  'metadata': {'buildStartedOn': '2026-12-24T09:25:50.777439892Z', 'buildFinishedOn': '2026-12-24T09:25:53.015933928Z'}},
                      'containerimage.digest': self.inspect[0]['Id'], **({} if self.index else {'containerimage.config.digest': config['digest']})}

    def read(self, extra=(), keep=None):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            files = [('index.json', json.dumps(self.top).encode()), ('manifest.json', json.dumps(self.old).encode())] + [('blobs/sha256/' + k[7:], v) for k, v in self.blobs.items()]
            (d / 'image.tar').write_bytes(tar([*files, *extra]))
            (d / 'inspect.json').write_text(json.dumps(self.inspect))
            (d / 'build.json').write_text(json.dumps(self.build))
            if keep:
                (keep.parent / (keep.name + '.tar')).write_bytes((d / 'image.tar').read_bytes())
                (keep / 'build-metadata.json').write_text(json.dumps(self.build))
            return C['image'](d / 'image.tar', d / 'inspect.json', d / 'build.json')


errors = (C['Refused'], KeyError, TypeError, AttributeError, ValueError, OSError, tarfile.TarError)
for packed, index in ((False, False), (True, True)):  # Docker's own store and containerd's
    good_image = Image(side(True), packed, index)
    identity, packages, entries = good_image.read()
    assert identity['imageId'] == good_image.manifest['config']['digest'] and identity['localId'] == good_image.inspect[0]['Id'] and len(identity['digestChain']) == 1 + index
    assert packages['node'] == [] and packages['apk']['busybox']['version'] == '1.38.0-r13' and not [p for p in entries if 'npm' in p or '.wh.' in p]
    assert entries['/etc/hard'] == entries['/etc/issue'] == ['file', '0o644', 0, 0, hashlib.sha256(b'root').hexdigest(), hashlib.sha1(b'root').hexdigest(), {}] and entries['/bin/sh'][:1] == ['link'] and entries['/usr/local/lib/node_modules'][0] == 'dir'
assert Image(side(False)).read()[1]['node'] == [['npm', '11.21.2', '/usr/local/lib/node_modules/npm/package.json']]


def blob(name):
    """The stored content changes, its name does not."""
    def change(i):
        digest = {'layer': i.layers[0]['digest'], 'config': i.manifest['config']['digest'], 'manifest': i.top['manifests'][0]['digest']}[name]
        i.blobs[digest] += b' '
    return change


def replaced(field, value):
    return lambda i: i.inspect[0].__setitem__(field, value)


def another_layer(i):
    i.layers = [{'digest': sha(b'x'), 'size': 1}, *i.layers[1:]]
    i.blobs[sha(b'x')] = b'x'
    i.seal()


other_image = Image(side(False))
for name, change, needle in (
        ('changed layer', blob('layer'), 'content differs from its digest'), ('changed configuration', blob('config'), 'content differs from its digest'), ('changed manifest', blob('manifest'), 'content differs from its digest'),
        ('missing layer', lambda i: i.blobs.pop(i.layers[0]['digest']), 'missing in the archive'), ('layer that the configuration does not name', another_layer, 'layer differs from the image configuration'),
        ('one layer too few', lambda i: (i.layers.pop(), i.seal()), 'layers differ'), ('another size', lambda i: i.top['manifests'][0].__setitem__('size', 1), 'differs from its size'),
        ('two images', lambda i: i.top['manifests'].append(i.top['manifests'][0]), 'one image expected'), ('no image', lambda i: i.top.__setitem__('manifests', []), 'one image expected'),
        ('two entries in the older list', lambda i: i.old.append(i.old[0]), 'one image expected'), ('another configuration in the older list', lambda i: i.old[0].__setitem__('Config', 'blobs/sha256/' + '0' * 64), 'two manifests of the archive differ'),
        ('other layers in the older list', lambda i: i.old[0]['Layers'].reverse(), 'two manifests of the archive differ'),
        ('another local image', replaced('Id', 'sha256:' + '0' * 64), 'local image ID is not in the archive'), ('other local layers', replaced('RootFS', {'Layers': LAYERS}), 'not the inspected image'),
        ('another platform', replaced('Architecture', 'arm64'), 'linux/amd64 expected'), ('two local images', lambda i: i.inspect.append(i.inspect[0]), 'one inspected image'),
        ('another build', lambda i: i.build.__setitem__('containerimage.digest', other_image.inspect[0]['Id']), 'the build made another image'),
        ('another configuration of the build', lambda i: i.build.__setitem__('containerimage.config.digest', 'sha256:' + '0' * 64), 'the build made another image'),
        ('no digest from the build', lambda i: i.build.clear(), 'the build made another image')):
    i = Image(side(True))
    change(i)
    try:
        i.read()
    except errors as e:
        assert needle in str(e), (name, str(e))
    else:
        raise AssertionError('accepted: ' + name)
for name, extra, needle in (('repeated archive entry', [('index.json', b'{}')], 'duplicate archive entry'),):
    try:
        Image(side(True)).read(extra)
    except errors as e:
        assert needle in str(e), (name, str(e))
    else:
        raise AssertionError('accepted: ' + name)
for name, layer, needle in (
        ('package twice in the database', [('lib/apk/db/installed', database(FIXED, {p: b'' for p in PLACE.values()}) + b'\n' + database({'musl': '1'}, {}))], 'duplicate package in the package database'),
        ('no database', [('lib/apk/db/.wh.installed', b'')], 'no package database'), ('two databases', [('usr/lib/apk/db/installed', b'other')], 'two different package databases'),
        ('account file twice in a layer', [('etc/passwd', b'a'), ('etc/passwd', b'b')], 'duplicate account file in a layer'),
        ('account file twice under two spellings', [('etc/shadow', b'a'), ('./etc//shadow', b'b')], 'duplicate account file in a layer'),
        ('second name of an account file', [('etc/other', (tarfile.LNKTYPE, 'etc/shadow'))], 'hard link to an account file'),
        ('account file is a hard link', [('etc/group-', (tarfile.LNKTYPE, 'etc/issue'))], 'hard link to an account file'),
        ('path outside', [('../etc/passwd', b'x')], 'unsafe path'), ('unknown checksum', [('lib/apk/db/installed', b'C:Q2AAAA\nP:musl\nV:1-r0\n')], 'unknown checksum')):
    try:
        Image([*side(True), layer]).read()
    except errors as e:
        assert needle in str(e), (name, str(e))
    else:
        raise AssertionError('accepted: ' + name)
print('PASS (synthetic, G06): build, local image, index, manifest, configuration and layers must name each other; every exchanged part is refused')

# --- G05: the comparison of the complete file systems ------------------------------------------------
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)

    def write(name, layers, change=None):
        (d / name).mkdir(exist_ok=True)
        made = Image(layers)
        if change:
            change(made)
        identity, packages, entries = made.read(keep=d / name)
        for file, value in (('identity', identity), ('packages', packages), ('files', entries), ('versions', {'node': '26.15.1'}), ('runtime', {'queue': 1})):
            (d / name / (file + '.json')).write_text(json.dumps(value))
        (d / name / 'apk.txt').write_text(''.join(f"{n}-{p['version']}\n" for n, p in packages['apk'].items()))
        (d / name / 'apk-hashes.txt').write_text(''.join(f"{n} {p['version']} {q1(p['sha1'])}\n" for n, p in packages['apk'].items()))

    def compared():
        return C['compare'](d / 'a', d / 'b', d / 'c', d)

    def reset(new=(), again=None, base=()):
        """More layers on top of the baseline, the corrected image or its second build."""
        write('a', side(False) + ([list(base)] if base else []))
        write('b', side(True) + ([list(new)] if new else []))
        write('c', side(True, b'2') + ([list(new if again is None else again)] if (new if again is None else again) else []))
    # The rule itself has the reviewed digests of the real image. They are fixed: changing one is a new review.
    G = C['compare'].__globals__
    REAL = G['REFERENCE']
    assert hashlib.sha256(json.dumps(REAL, sort_keys=True).encode()).hexdigest() == 'e8f603579c3c1335711441965cfb9d12fc4bb7c96b2154e9e1aa2dd5622572c7', 'the reviewed reference changed'
    assert len(REAL['files']) == 6 and len({x for f in REAL['files'].values() for x in (f['before'][0], f['after'][0])}) == 10  # two backups are the previous files
    # These synthetic images need a reference of their own, made from the constants above and never from an image.
    reset()
    try:
        compared()
    except C['Refused'] as e:
        assert 'another base image' in str(e), str(e)
    else:
        raise AssertionError('accepted: synthetic image with the real reference')

    def reference(old=BEFORE, new=None, **other):
        twice = lambda text: (hashlib.sha256(text.encode()).hexdigest(), hashlib.sha1(text.encode()).hexdigest())
        new = new or after(REAL['day'])
        return copy.deepcopy(REAL) | {'diffIds': [sha(tar(side(False)[0]))], 'files': {p: {k: REAL['files'][p][k] for k in ('type', 'mode', 'uid', 'gid')} | {'before': twice(old[p]), 'after': twice(new[p])} for p in BEFORE},
                                      'packages': {s: {n: (v[n], sha1(n, v[n])) for n in ('alpine-baselayout-data', *C['FAMILY'])} for s, v in (('before', SYSTEM | OLD), ('after', SYSTEM))}} | other
    G['REFERENCE'] = reference()
    result = compared()
    assert result['npmRemoved'] == 4 and result['differencesBetweenTwoBuilds'] == ['/var/log/apk.log'] and result['checkedPackageFiles'] == 2
    assert result['differences'] == {'files of the corrected packages': ['changed /bin/busybox', 'changed /usr/bin/ssl_client'], 'package pins': ['changed /etc/apk/world'],
                                     'records of apk': ['changed /lib/apk/db/installed', 'added /var/log/apk.log'],
                                     'account klogd of the BusyBox package': ['changed ' + p for p in sorted(BEFORE)]}, result['differences']
    applet = (tarfile.SYMTYPE, '/bin/busybox')
    reset([('bin/new', applet), ('bin/.wh.ls', b'')])
    assert compared()['differences']['BusyBox commands'] == ['removed /bin/ls', 'added /bin/new']
    for name, layer in (
            ('added file', [('etc/new', b'x')]), ('added program', [('usr/bin/new', b'x', {'mode': 0o755})]), ('added directory', [('opt', None)]), ('added link', [('etc/link', (tarfile.SYMTYPE, '/etc/passwd'))]),
            ('link to a program that is not BusyBox', [('bin/new', (tarfile.SYMTYPE, '/usr/local/bin/node'))]), ('BusyBox link outside the program folders', [('etc/new', applet)]),
            ('removed file', [('etc/.wh.passwd', b'')]), ('changed file', [('etc/passwd', b'root2')]), ('changed mode', [('etc/issue', b'root', {'mode': 0o666})]), ('changed owner', [('etc/issue', b'root', {'uid': 1000})]),
            ('changed mode of a folder', [('usr/bin', None, {'mode': 0o777})]), ('set-user-ID on a corrected program', [('bin/busybox', b'busybox r13', {'mode': 0o4755})]),
            ('file capability', [('usr/local/bin/node', b'node', {'mode': 0o755, 'pax_headers': {'SCHILY.xattr.security.capability': 'x'}})]),
            ('file becomes a link', [('etc/passwd', (tarfile.SYMTYPE, '/tmp/x'))]), ('device', [('dev/x', (tarfile.CHRTYPE, ''))]), ('emptied folder', [('etc/.wh..wh..opq', b''), ('etc/apk/world', WORLD), *account_layer(after())]),
            ('left in the temporary folder', [('tmp/x', b'x')]), ('foreign file beside the records', [('lib/apk/db/other', b'x')]), ('configuration copy of apk', [('etc/passwd.apk-new', b'x')])):
        reset(layer)
        try:
            compared()
        except C['Refused'] as e:
            assert 'unplanned differences' in str(e) or 'changed file: /usr/local/bin/node' in str(e), (name, str(e))
        else:
            raise AssertionError('accepted: ' + name)
    print('PASS (synthetic, G05): added, removed and changed files, folders, links, devices, modes, owners and capabilities need a documented reason')

    def file(side_, name, change):
        def apply():
            path = d / side_ / name
            value = json.loads(path.read_text())
            change(value)
            path.write_text(json.dumps(value))
        return apply
    for name, layers, change, needle in (
            ('another package', {}, lambda: write('b', [*side(True), [('lib/apk/db/installed', database(SYSTEM | {'musl': '1.2.6-r8'}, {'bin/busybox': b'', 'bin/sh': b'', 'usr/bin/ssl_client': b''}))]]), 'other packages changed'),
            ('nothing corrected', {}, lambda: write('a', side(True)), 'other packages changed'),
            ('npm remains', {'new': [('usr/local/lib/node_modules/npm/package.json', b'{"name":"npm","version":"11.21.2"}')]}, None, 'npm must be in the baseline'),
            ('npm was not in the baseline', {'base': [('usr/local/lib/node_modules/.wh.npm', b''), ('usr/local/bin/.wh.npm', b'')]}, None, 'npm must be in the baseline'),
            ('two builds differ in packages', {}, lambda: write('c', side(False)), 'two builds have different packages'),
            ('changed service', {'new': [('app/service.mjs', b'service2')]}, None, 'changed file: /app/service.mjs'), ('changed Node.js', {'new': [('usr/local/bin/node', b'node2', {'mode': 0o755})]}, None, 'changed file: /usr/local/bin/node'),
            ('removed Node.js file', {'base': [('usr/local/lib/other', b'x')]}, None, 'unplanned differences'),
            ('two builds differ in a file', {'again': [('etc/passwd', b'root2')]}, None, 'two builds differ'), ('one build has one more file', {'again': [('tmp/x', b'x')]}, None, 'two builds differ'),
            ('corrected program is not the one of the package', {'new': [('bin/busybox', b'busybox other', {'mode': 0o755})]}, None, 'busybox: changed file'),
            ('corrected program is missing', {'new': [('usr/bin/.wh.ssl_client', b'')]}, None, 'ssl_client: missing file'),
            ('no recorded pin', {'new': [('etc/apk/world', b'alpine-baselayout\nbusybox\n')]}, None, 'other requested packages'), ('one more requested package', {'new': [('etc/apk/world', WORLD + b'curl\n')]}, None, 'other requested packages'),
            ('other behaviour', {}, file('b', 'runtime.json', lambda x: x.update(queue=2)), 'behave differently'), ('test not run', {}, file('a', 'runtime.json', lambda x: x.clear()), 'behave differently'),
            ('another Node.js version', {}, file('b', 'versions.json', lambda x: x.update(node='26.16.0')), 'bundled library changed')):
        reset(**layers)
        if change:
            change()
        try:
            compared()
        except C['Refused'] as e:
            assert needle in str(e), (name, str(e))
        else:
            raise AssertionError('accepted: ' + name)
    print('PASS (synthetic): exchanged image and every unplanned difference between the images are refused')

    # --- G05: the account klogd ---------------------------------------------------------------------
    reset()
    account = compared()['accountTransition']
    assert account['added'] == {'name': 'klogd', 'uid': 100, 'gid': 101, 'home': '/dev/null', 'shell': '/sbin/nologin', 'interactive': False, 'locked': True, 'usablePassword': False, 'memberOf': ['klogd']}
    assert account['unchanged'] == {'accounts': 3, 'groups': 5, 'root': '0:0', 'node': '1000:1000'} and account['dayOfBuild'] == '2026-12-24'
    assert [p for p, f in account['files'].items() if not f['equalToReviewed']] == ['/etc/shadow'] and set(account['files']) == set(BEFORE)
    assert not [x for x in ('99999', 'sample', '/bin/sh', ':!:', ':*:') if x in json.dumps(compared())], 'the result has a line of an account file'

    def built(start, end):
        return lambda i: i.build['buildx.build.provenance']['metadata'].update(buildStartedOn=start, buildFinishedOn=end)

    def everywhere(day, start, end):
        write('a', side(False))
        write('b', side(True, day=day), built(start, end))
        write('c', side(True, b'2', day), built(start, end))
    everywhere(REAL['day'], '2026-12-23T09:25:50Z', '2026-12-23T09:25:53Z')
    assert all(f['equalToReviewed'] for f in compared()['accountTransition']['files'].values())
    for day in (20811, 20812):
        everywhere(day, '2026-12-24T23:59:50Z', '2026-12-25T00:00:20Z')
        assert compared()['accepted']
    print('PASS (synthetic, G05): the complete reviewed change is accepted, on the day of the review and on the day of another build')

    def must(name, needle):
        try:
            compared()
        except C['ERRORS'] as e:
            assert needle in str(e), (name, str(e))
        else:
            raise AssertionError('accepted: ' + name)
        reset()

    # The day is that of the build and no other value.
    for name, day, start, end, needle in (
            ('the day before', 20810, '2026-12-24T09:00:00Z', '2026-12-24T09:01:00Z', "['changed /etc/shadow']"), ('the day after', 20812, '2026-12-24T09:00:00Z', '2026-12-24T09:01:00Z', "['changed /etc/shadow']"),
            ('no day', '', '2026-12-24T09:00:00Z', '2026-12-24T09:01:00Z', "['changed /etc/shadow']"), ('the end before the start', DAY, '2026-12-24T09:01:00Z', '2026-12-24T09:00:00Z', 'impossible time'),
            ('a build of many days', DAY, '2026-12-01T00:00:00Z', '2026-12-24T09:00:00Z', 'impossible time'), ('no time of the build', DAY, None, None, 'invalid time')):
        everywhere(day, start, end)
        must('shadow has ' + name, needle)
    write('b', side(True), built('2026-12-24T23:59:50Z', '2026-12-25T00:00:20Z'))
    write('c', side(True, b'2', 20812), built('2026-12-24T23:59:50Z', '2026-12-25T00:00:20Z'))
    must('two builds with different days', 'two builds differ')

    # The base image, the packages and the images themselves.
    reset()
    for name, change, needle in (
            ('another base layer', {'diffIds': LAYERS[:1]}, 'another base image'), ('another base image in the build', {'base': ('node:26.15.1-alpine3.25', 'sha256:' + '1' * 64)}, 'another base image'),
            ('another tag', {'base': ('node:26.15.2-alpine3.25', REAL['base'][1])}, 'another base image'), ('another architecture', {'platform': 'linux/arm64'}, 'another base image'),
            ('another version of Alpine', {'system': ('alpine-release', '3.25.2-r0')}, 'another version of Alpine')):
        G['REFERENCE'] = reference(**change)
        must(name, needle)
    for side_, package in (('before', 'busybox'), ('before', 'alpine-baselayout-data'), ('after', 'busybox'), ('after', 'busybox-binsh'), ('after', 'ssl_client'), ('after', 'alpine-baselayout-data')):
        for part, value in ((0, '1.38.0-r14'), (1, '0' * 40)):
            other = reference()
            entry = list(other['packages'][side_][package])
            entry[part] = value
            other['packages'][side_][package] = tuple(entry)
            G['REFERENCE'] = other
            must(f'another {package} {side_}', 'another package: ' + package)
    G['REFERENCE'] = reference()
    write('a', [*side(False), [('lib/apk/db/installed', database(SYSTEM | OLD | {'alpine-baselayout-data': '3.8.0-r1'}, {p: b'' for p in PLACE.values()}))]])
    must('changed alpine-baselayout-data', 'other packages changed')
    for target in 'bc':
        for name, change, needle in (
                ('no record of the base', lambda i: i.build['buildx.build.provenance'].update(materials=[]), 'the build used another base image'),
                ('one more image in the build', lambda i: i.build['buildx.build.provenance']['materials'].append(i.build['buildx.build.provenance']['materials'][0]), 'the build used another base image'),
                ('no provenance', lambda i: i.build.pop('buildx.build.provenance'), 'provenance')):
            write(target, side(True, b'2' if target == 'c' else b'1'), change)
            must(f'{name} ({target})', needle)
        (d / (target + '.tar')).write_bytes((d / 'a.tar').read_bytes())
        must(f'account files read from another image ({target})', 'archive of another image')
        (d / (target + '.tar')).unlink()
        must(f'no archive ({target})', target + '.tar')
        file(target, 'files.json', lambda x: x['/etc/passwd'].__setitem__(4, REAL['files']['/etc/passwd']['after'][0]))()
        must(f'digest in the evidence is not that of the image ({target})', 'files.json is not from this image')
        file(target, 'build-metadata.json', lambda x: x.update({'containerimage.digest': 'sha256:' + '0' * 64}))()
        must(f'metadata of another build ({target})', 'build metadata of another image')

        def root(i):
            i.config['config']['User'] = ''
            i.seal()
        write(target, side(True), root)
        must(f'image starts as root ({target})', 'another program or user')

    # Every file: missing, changed by one byte, in its old state, of another type or with other rights.
    for target in 'bc':
        def layered(layer):
            write(target, [*side(True, b'2' if target == 'c' else b'1'), layer])
        for path in BEFORE:
            short, now = path[1:], after()[path]
            folder, base = short.rsplit('/', 1)
            normal = {'mode': 0o640, 'gid': 42} if 'shadow' in path else {'mode': 0o644}
            for name, layer in (
                    ('missing', [(f'{folder}/.wh.{base}', b'')]), ('one byte more', account_layer({path: now + ' '})), ('one letter changed', account_layer({path: now.replace('o', 'O', 1)})), ('empty', account_layer({path: ''})),
                    ('not changed', account_layer({path: BEFORE[path]})), ('content of another file', account_layer({path: after()['/etc/group' if 'group' not in path else '/etc/passwd']})),
                    ('link', [(short, (tarfile.SYMTYPE, 'issue'))]), ('device', [(short, (tarfile.CHRTYPE, ''))]), ('folder', [(short, None)]),
                    ('mode', [(short, now.encode(), normal | {'mode': 0o666})]), ('set-user-ID', [(short, now.encode(), normal | {'mode': 0o4644})]), ('owner', [(short, now.encode(), normal | {'uid': 100})]),
                    ('group', [(short, now.encode(), normal | {'gid': 101})]), ('capability', [(short, now.encode(), normal | {'pax_headers': {'SCHILY.xattr.security.capability': 'x'}})]),
                    ('attribute', [(short, now.encode(), normal | {'pax_headers': {'SCHILY.xattr.user.x': 'x'}})])):
                layered(layer)
                must(f'{path} {name} ({target})', 'unplanned differences' if target == 'b' and name != 'not changed' else 'two builds differ')
        for name, layer in (('file owned by klogd', [('etc/new', b'x', {'uid': 100})]), ('new account copy', [('etc/passwd.bak', b'x')]), ('new program', [('app/tool', b'x', {'mode': 0o755})]),
                            ('set-group-ID program', [('usr/bin/new', b'x', {'mode': 0o2755})]), ('new service', [('etc/init.d/klogd', b'x', {'mode': 0o755})])):
            layered(layer)
            must(f'{name} ({target})', 'unplanned differences' if target == 'b' else 'two builds differ')
    for path in BEFORE:  # five of six, the same in both builds
        for name, text in (('without change', BEFORE[path]), ('with one letter changed', after()[path].replace('o', 'O', 1))):
            write('b', [*side(True), account_layer({path: text})])
            write('c', [*side(True, b'2'), account_layer({path: text})])
            must(f'{path} {name}, in both builds', 'did not change as reviewed' if text == BEFORE[path] else 'unplanned differences')
    write('a', [*side(False), [('etc/.wh.passwd-', b'')]])
    must('account file made from nothing', 'unplanned differences')
    write('a', [*side(False), account_layer({'/etc/passwd': BEFORE['/etc/passwd'].replace('sample', 'simple')})])
    must('another state before', 'unplanned differences')
    write('a', side(True, b'0')[:1] + [account_layer(after())] + side(False)[1:])
    must('account already in the baseline', 'did not change as reviewed')
    for part in ('before', 'after'):
        for path in BEFORE:
            for k in (0, 1):
                other = reference()
                digests = list(other['files'][path][part])
                digests[k] = ('0' if digests[k][0] != '0' else '1') + digests[k][1:]  # one character
                other['files'][path][part] = tuple(digests)
                G['REFERENCE'] = other
                must(f'one character of the reference, {path} {part}', 'reference of /etc/shadow is inconsistent' if (path, part) == ('/etc/shadow', 'after') else 'unplanned differences')
    G['REFERENCE'] = reference()
    print('PASS (synthetic, G05): another base, package, image, day, content, type, mode, owner or attribute of an account file is refused, in both builds')

    # The meaning, separately from every digest: the function gets the bytes only.
    raw = lambda files: {p: t.encode() for p, t in files.items()}
    assert C['accounts'](raw(BEFORE), raw(after()), DAY)['added']['locked']

    def swap(*changes, old=False):
        """(path, text, other text)...: the change must hit exactly one place."""
        def apply(before, now):
            for path, a, b in changes:
                files = before if old else now
                assert files[path].count(a) == 1, (path, a)
                files[path] = files[path].replace(a, b)
        return apply

    def both(path, a, b):
        return lambda before, now: [files.__setitem__(path, files[path].replace(a, b)) for files in (before, now)]
    PASSWD, GROUP, SHADOW = '/etc/passwd', '/etc/group', '/etc/shadow'
    K = 'klogd:x:100:101:klogd:/dev/null:/sbin/nologin'
    meaning = (
        ('klogd is root', swap((PASSWD, K, K.replace('100:101', '0:101'))), 'duplicate user ID'), ('user ID of node', swap((PASSWD, K, K.replace('100:', '1000:'))), 'duplicate user ID'),
        ('user ID of another account', swap((PASSWD, K, K.replace('100:', '7:'))), 'duplicate user ID'), ('group root', swap((PASSWD, K, K.replace(':101:', ':0:'))), 'no ID of a system account'),
        ('no system account', swap((PASSWD, K, K.replace('100:', '1001:'))), 'no ID of a system account'), ('existing group', swap((PASSWD, K, K.replace(':101:', ':100:'))), 'no group of its own'),
        ('group ID of another group', swap((GROUP, 'klogd:x:101:', 'klogd:x:100:'), (PASSWD, K, K.replace(':101:', ':100:'))), 'duplicate group ID'),
        ('unreadable user ID', swap((PASSWD, K, K.replace('100:', '0100:'))), 'unreadable user or group ID'), ('another free ID', swap((PASSWD, K, K.replace('100:', '102:'))), 'not the reviewed account'),
        ('/bin/sh', swap((PASSWD, K, K.replace('/sbin/nologin', '/bin/sh'))), 'has a shell'), ('no shell given, which means /bin/sh', swap((PASSWD, K, K.replace('/sbin/nologin', ''))), 'has a shell'),
        ('another home', swap((PASSWD, K, K.replace('/dev/null', '/root'))), 'not the reviewed account'), ('another comment', swap((PASSWD, K, K.replace(':klogd:', ':log:'))), 'not the reviewed account'),
        ('empty password field in passwd', swap((PASSWD, K, K.replace(':x:', '::'))), 'password field outside shadow'), ('password field of the group', swap((GROUP, 'klogd:x:', 'klogd::')), 'password field outside shadow'),
        ('empty password', swap((SHADOW, 'klogd:!:', 'klogd::')), 'not locked'), ('usable password', swap((SHADOW, 'klogd:!:', 'klogd:synthetic:')), 'not locked'), ('locked password that can be opened', swap((SHADOW, 'klogd:!:', 'klogd:!synthetic:')), 'not locked'),
        ('another day', swap((SHADOW, f':{DAY}:', f':{DAY - 1}:')), 'other times in shadow'), ('expiry', swap((SHADOW, f'{DAY}:0:99999:7:::', f'{DAY}:0:99999:7::1:')), 'other times in shadow'),
        ('member of wheel', swap((GROUP, 'wheel:x:10:root', 'wheel:x:10:root,klogd')), 'existing account changed'), ('member of root', swap((GROUP, 'root:x:0:root', 'root:x:0:root,klogd')), 'existing account changed'),
        ('member of wheel before and after', both(GROUP, 'wheel:x:10:root', 'wheel:x:10:root,klogd'), 'another membership'), ('another member in its group', swap((GROUP, 'klogd:x:101:klogd', 'klogd:x:101:klogd,node')), 'another membership'),
        ('no member in its group', swap((GROUP, 'klogd:x:101:klogd', 'klogd:x:101:')), 'another membership'),
        ('another name', swap((PASSWD, K, 'other' + K[5:])), 'not the only new one'), ('second new account', swap((PASSWD, K, 'other:x:102:102::/:/sbin/nologin\n' + K)), 'existing account changed'),
        ('second new group', swap((GROUP, 'klogd:x:101', 'other:x:102:\nklogd:x:101')), 'existing account changed'), ('klogd first', lambda b, n: n.__setitem__(PASSWD, K + '\n' + b[PASSWD]), 'existing account changed'),
        ('other order', swap((PASSWD, USERS, ''.join(reversed(USERS.splitlines(True))))), 'existing account changed'), ('removed account', swap((PASSWD, 'sample:x:7:7:sample:/:/sbin/nologin\n', '')), 'existing account changed'),
        ('repeated account', swap((PASSWD, K, K + '\n' + K)), 'duplicate name'), ('repeated group', swap((GROUP, 'klogd:x:101:klogd', 'klogd:x:101:klogd\nroot:x:9:')), 'duplicate name'),
        ('user ID of root changed', swap((PASSWD, 'root:x:0:0', 'root:x:1:0')), 'existing account changed'), ('node becomes root', swap((PASSWD, 'node:x:1000:1000', 'node:x:0:1000')), 'existing account changed'),
        ('group of node changed', swap((PASSWD, 'node:x:1000:1000', 'node:x:1000:0')), 'existing account changed'), ('shell changed', swap((PASSWD, 'sample:/:/sbin/nologin', 'sample:/:/bin/sh')), 'existing account changed'),
        ('home changed', swap((PASSWD, '/home/node', '/tmp')), 'existing account changed'), ('password of root removed', swap((SHADOW, 'root:*:', 'root::')), 'existing account changed'), ('node unlocked', swap((SHADOW, 'node:!:', 'node::')), 'existing account changed'),
        ('age of a password changed', swap((SHADOW, 'node:!:20000', 'node:!:20001')), 'existing account changed'), ('password field of a group', swap((GROUP, 'wheel:x:', 'wheel::')), 'existing account changed'),
        ('group ID changed', swap((GROUP, 'wheel:x:10:', 'wheel:x:11:')), 'existing account changed'), ('klogd was there before', lambda b, n: b.update({PASSWD: n[PASSWD]}), 'is not new'),
        ('second account with user ID 0, before and after', both(PASSWD, 'sample:x:7:', 'sample:x:0:'), 'duplicate user ID'), ('node with another identity, before and after', both(PASSWD, 'node:x:1000:1000', 'node:x:1001:1000'), 'node has another identity'),
        ('node in wheel, before and after', both(GROUP, 'wheel:x:10:root', 'wheel:x:10:root,node'), 'node has another membership'), ('usable password of root, before and after', both(SHADOW, 'root:*:', 'root::'), 'usable password'),
        ('root without user ID 0, before and after', both(PASSWD, 'root:x:0:0', 'root:x:9:0'), 'root is not the only account'), ('root with another group, before and after', both(PASSWD, 'root:x:0:0', 'root:x:0:7'), 'root is not the only account'),
        ('account without a shadow line, before and after', both(SHADOW, 'sample:!::0:::::\n', ''), 'passwd and shadow have different accounts'),
        ('no secret line', swap((SHADOW, f'klogd:!:{DAY}:0:99999:7:::\n', '')), 'existing account changed'), ('line with too few fields', swap((PASSWD, K, K.replace(':klogd:', ':'))), 'unreadable line'),
        ('empty line', swap((PASSWD, K, K + '\n')), 'unreadable line'), ('last line without an end', swap((PASSWD, K + '\n', K)), 'last line is incomplete'), ('NIS line', swap((PASSWD, K, '+' + K[5:])), 'unreadable line'),
        ('backup of passwd is the new file', lambda b, n: n.update({'/etc/passwd-': n[PASSWD]}), 'backup is not the previous file'), ('backup of passwd did not rotate', lambda b, n: n.update({'/etc/passwd-': b['/etc/passwd-']}), 'backup is not the previous file'),
        ('backup of shadow did not rotate', lambda b, n: n.update({'/etc/shadow-': b['/etc/shadow-']}), 'backup is not the previous file'), ('backup of shadow unlocked', swap(('/etc/shadow-', 'node:!:', 'node::')), 'backup is not the previous file'),
        ('one more account in a backup', swap(('/etc/passwd-', NODE_USER, NODE_USER + 'other:x:102:102::/:/bin/sh\n')), 'backup is not the previous file'), ('backup of group is the previous file', lambda b, n: n.update({'/etc/group-': b[GROUP]}), 'not the state between'),
        ('backup of group is the new file', lambda b, n: n.update({'/etc/group-': n[GROUP]}), 'not the state between'), ('membership in the backup of group', swap(('/etc/group-', 'wheel:x:10:root', 'wheel:x:10:root,klogd')), 'not the state between'),
        ('older backup of passwd with another account', swap(('/etc/passwd-', 'sample:/:', 'other:/:'), old=True), '/etc/passwd-: unplanned change'), ('older backup of shadow with another field', swap(('/etc/shadow-', 'sample:!:', 'sample:*:'), old=True), '/etc/shadow-: unplanned change'),
        ('older backup of group with another member', swap(('/etc/group-', 'wheel:x:10:root', 'wheel:x:10:'), old=True), '/etc/group-: unplanned change'), ('older backup of group had node already', swap(('/etc/group-', 'node:x:1000:', 'node:x:1000:node'), old=True), '/etc/group-: unplanned change'),
        ('missing file', lambda b, n: n.pop('/etc/group-'), 'missing or unplanned'), ('one more file', lambda b, n: n.update({'/etc/gshadow': ''}), 'missing or unplanned'))
    for name, change, needle in meaning:
        old, now = dict(BEFORE), after()
        change(old, now)
        try:
            C['accounts'](raw(old), raw(now), DAY)
        except C['ERRORS'] as e:
            assert needle in str(e), (name, str(e))
            assert not [x for x in ('synthetic', '99999', '/home/node', ':!:') if x in str(e)], 'the refusal shows a line: ' + name
        else:
            raise AssertionError('accepted: ' + name)
    print(f'PASS (synthetic, G05): {len(meaning)} unsafe or unplanned accounts are refused by their meaning, without a digest')

    # Matching digests are not enough: with a reference made for an unsafe account the meaning still refuses.
    for name, path, a, b, needle in (('a shell', PASSWD, K, K.replace('/sbin/nologin', '/bin/sh'), 'klogd has a shell'), ('root', PASSWD, K, K.replace('100:', '0:'), 'duplicate user ID'),
                                     ('wheel', GROUP, 'wheel:x:10:root', 'wheel:x:10:root,klogd', 'existing account changed')):
        unsafe = lambda day: after(day) | {path: after(day)[path].replace(a, b)}
        G['REFERENCE'] = reference(new=unsafe(REAL['day']))
        write('b', [*side(True), account_layer(unsafe(DAY))])
        write('c', [*side(True, b'2'), account_layer(unsafe(DAY))])
        must('reference and image agree on ' + name, needle)
    G['REFERENCE'] = reference()
    owned = [('etc/new', b'x', {'gid': 101})]
    for target, base_ in (('a', side(False)), ('b', side(True)), ('c', side(True, b'2'))):
        write(target, [*base_, owned])
    must('a file that belongs to the new group, in all images', 'files belong to klogd')

    # The command that CI runs: a refusal is recorded, without the content of an account file, and fails.
    command = [sys.executable, '-I', str(ROOT / 'scripts/check-integration-scan.py'), 'compare', *(str(d / x) for x in 'abc'), str(d), str(d / 'comparison.json')]
    ran = subprocess.run(command, capture_output=True, text=True)
    recorded = json.loads((d / 'comparison.json').read_text())
    assert ran.returncode == 1 and ran.stderr.startswith('REFUSED: ') and recorded['accepted'] is False and 'another base image' in recorded['refused'], (ran, recorded)
    assert subprocess.run(command[:-2] + command[-1:], capture_output=True).returncode == 1, 'the archives are mandatory'
print('PASS (synthetic, G05): a matching reference does not replace the meaning, and the command records its refusal')


# --- the database of a group of scans (scripts/vulnerability-database.py) ----------------------------
# The program, the two scripts and the rule are the real ones. Trivy, its registries, Docker and the images are SIMULATED:
# nothing here says that a registry or the real Trivy behaves like this. Times are relative to the clock of this machine.
D = runpy.run_path(str(ROOT / 'scripts/vulnerability-database.py'))
ms, hours, days = (lambda n: datetime.timedelta(microseconds=n)), (lambda n: datetime.timedelta(hours=n)), (lambda n: datetime.timedelta(days=n))
iso = lambda t: t.isoformat()
GOOD = {'Version': 2, 'UpdatedAt': iso(NOW - hours(3)), 'DownloadedAt': iso(NOW - ms(5)), 'NextUpdate': iso(NOW + hours(3))}
START = NOW - datetime.timedelta(seconds=9)


def judged(change=None, now=NOW, start=START):
    try:
        C['current_database']({**GOOD, **(change or {})}, start, now)
        return 'current'
    except C['Refused'] as e:
        return ('outdated: ' if isinstance(e, C['Outdated']) else 'refused: ') + str(e)


OLD = 'outdated: vulnerability database is not current: older than 96 hours'
INCIDENT = {'DownloadedAt': '2027-01-01T21:10:18.456740262Z', 'NextUpdate': '2027-01-01T07:08:14.1435781Z', 'UpdatedAt': '2026-12-31T07:08:14.143578721Z', 'Version': 2}
assert judged(INCIDENT, C['moment']('2027-01-01T21:10:22.601143283Z'), C['moment']('2027-01-01T21:10:13Z')) == 'current'  # DB01: CI run 53193360049, attempt 2, was refused for its next update
for now, expected in (('2027-01-04T07:08:14.143578Z', 'current'), ('2027-01-04T07:08:14.143579Z', OLD)):  # that copy is good for 96 hours
    assert judged({**INCIDENT, 'DownloadedAt': now}, C['moment'](now), C['moment'](now)) == expected, now
for name, change, expected in (
        ('DB02', {}, 'current'), ('DB03 exactly', {'NextUpdate': iso(NOW)}, 'current'), ('DB03 past', {'NextUpdate': iso(NOW - ms(1))}, 'current'),
        ('DB04 exactly', {'UpdatedAt': iso(NOW - hours(96))}, 'current'), ('DB04 past', {'UpdatedAt': iso(NOW - hours(96) - ms(1))}, OLD), ('DB04 both', {'UpdatedAt': iso(NOW - hours(96)), 'NextUpdate': iso(NOW - hours(72))}, 'current'),
        ('DB05', {'UpdatedAt': iso(NOW - hours(98)), 'NextUpdate': iso(NOW - hours(74))}, OLD),
        ('DB06 equal', {'NextUpdate': GOOD['UpdatedAt']}, 'refused: '), ('DB06 before', {'NextUpdate': iso(NOW - hours(4))}, 'refused: '),
        ('DB07 exactly', {'NextUpdate': iso(NOW - hours(3) + days(7))}, 'current'), ('DB07 longer', {'NextUpdate': iso(NOW - hours(3) + days(7) + ms(1))}, 'refused: '),
        ('DB08 after the download', {'UpdatedAt': iso(NOW - ms(4))}, 'refused: '), ('DB08 future', {'UpdatedAt': iso(NOW + ms(1))}, 'refused: '),
        ('DB09 future', {'DownloadedAt': iso(NOW + ms(1))}, 'refused: '), ('DB09 before the start', {'DownloadedAt': iso(START - ms(1))}, 'refused: '),
        ('DB11 offset', {'NextUpdate': (NOW + hours(3)).astimezone(datetime.timezone(hours(-5))).isoformat()}, 'current'), ('DB11 offset, past', {'NextUpdate': (NOW - ms(1)).astimezone(datetime.timezone(hours(5))).isoformat()}, 'current'),
        ('DB11 offset, old', {'UpdatedAt': (NOW - hours(96) - ms(1)).astimezone(datetime.timezone(hours(5))).isoformat()}, OLD),
        ('DB11 nanoseconds', {'DownloadedAt': NOW.strftime('%Y-%m-%dT%H:%M:%S.000000999Z')}, 'current'),
        ('DB12 no zone', {'NextUpdate': '2026-12-23T15:00:00'}, 'refused: '), ('DB12 no day', {'NextUpdate': '2026-02-30T15:00:00Z'}, None), ('DB12 missing', {'NextUpdate': None}, 'refused: '),
        ('DB13 version', {'Version': 1}, 'refused: '), ('DB13 type', {'Version': '2'}, 'refused: '),
        # Another fault beside the age: never a reason to ask another source.
        ('old and from another run', {'UpdatedAt': iso(NOW - hours(98)), 'DownloadedAt': iso(START - ms(1))}, 'refused: '), ('old and seven days', {'UpdatedAt': iso(NOW - hours(98)), 'NextUpdate': iso(NOW + days(6))}, 'refused: ')):
    try:
        found = judged(change)
    except ValueError:
        found = None  # a day that does not exist; every caller treats it as a refusal
    assert found == expected or (expected == 'refused: ' and found.startswith(expected)), (name, found)
print('PASS (G03, DB01-DB13): the recorded incident and every limit of the rule, to the microsecond; 96 hours are the limit, a passed next update is none, and only age alone is called outdated')

FAKE = '#!' + sys.executable + r''' -I
import datetime, json, os, signal, subprocess, sys, time
from pathlib import Path
home = Path(__file__).resolve().parent; plan = json.loads((home / 'plan.json').read_text()); a = sys.argv[1:]; log = home / 'calls.jsonl'
opt = lambda n: a[a.index(n) + 1]
note = lambda **k: log.open('a').write(json.dumps({'argv': a, 'env': dict(os.environ), 'cwd': os.getcwd(), 'dir': os.listdir(), **k}) + '\n')
if a == ['--version']: print('Version: 0.77.0'); sys.exit()
now = datetime.datetime.now(datetime.timezone.utc); z = lambda h: (now + datetime.timedelta(hours=h)).strftime('%Y-%m-%dT%H:%M:%S.%f') + '123Z'
if '--download-db-only' in a:
    cache = Path(opt('--cache-dir')); n = 1 + sum('--download-db-only' in json.loads(l)['argv'] for l in log.read_text().splitlines()) if log.exists() else 1
    note(kind='database', cacheEmpty=not any(cache.iterdir()), mode=oct(cache.stat().st_mode & 0o777))
    what = plan['database'][n - 1]; print('SECRET-MARKER 429 toomanyrequests'); print('SECRET-MARKER', file=sys.stderr)
    times = {'current': (-3, 3, 0), 'passed': (-38.04, -14.04, 0), 'late': (-110.04, -86.04, 0), 'old': (-98, 40, 0), 'early': (-110, -86, -2), 'future': (-3, 3, 1), 'order': (-3, -4, 0)}
    if isinstance(what, int): sys.exit(what)
    if what == 'hang':
        child = subprocess.Popen(['/bin/sleep', '60']); (home / 'child').write_text(str(child.pid)); time.sleep(60)
    db = cache / 'db'
    if what == 'nothing': sys.exit()
    if what == 'link': (home / 'other').mkdir(); db.symlink_to(home / 'other'); db = home / 'other'
    else: db.mkdir()
    updated, following, loaded = times.get(what, times['current']); meta = json.dumps({'Version': 2, 'UpdatedAt': z(updated), 'NextUpdate': z(following), 'DownloadedAt': z(loaded)})
    texts = {'broken': '{"Version": 2,', 'twice': meta[:-1] + ', "Version": 2}', 'word': meta.replace(z(3), 'SECRET-MARKER'), 'day': meta.replace(z(3), '2027-02-30T00:00:00Z'), 'far': meta.replace(z(-3), '9999-12-31T00:00:00Z'), 'list': '[]', 'void': ''}
    if what != 'no metadata': (db / 'metadata.json').write_text(texts.get(what, meta))
    if what != 'no file': (db / 'trivy.db').write_text('' if what == 'empty file' else f'SIMULATED database {n}')
    sys.exit()
assert '--skip-db-update' in a and '--db-repository' not in a, a
db = Path(opt('--cache-dir')) / 'db'; kind = opt('--format'); note(kind=kind, database=(db / 'trivy.db').read_text() if db.exists() else None)
if plan.get('change') == kind: (db / plan['changed']).write_text('SIMULATED other')
if plan.get('fails') == kind: sys.exit(1)
Path(opt('--output')).write_text('SIMULATED ' + kind)
'''


class Scans:
    """A group of scans with the simulated Trivy."""

    def __init__(self, base, *database, **plan):
        self.base = Path(base); self.scanner, self.work = self.base / 'scanner', self.base / 'work'
        for d in (self.scanner, self.work, self.work / 'empty'):
            d.mkdir(mode=0o700)
        self.trivy = self.scanner / 'trivy'; self.trivy.write_text(FAKE); self.trivy.chmod(0o700)
        (self.scanner / 'plan.json').write_text(json.dumps({'database': database, **plan}))

    def calls(self, kind=None):
        f = self.scanner / 'calls.jsonl'
        found = [json.loads(line) for line in f.read_text().splitlines()] if f.exists() else []
        return [c for c in found if kind in (None, c['kind'])]

    def load(self, started=None, env=None, program=ROOT / 'scripts/vulnerability-database.py', **kw):
        started = started or datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        r = subprocess.run([sys.executable, '-I', str(program), 'load', str(self.trivy), str(self.work), started], capture_output=True, text=True, env={**os.environ, **(env or {})}, **kw)
        self.said = r.stdout + r.stderr
        assert 'SECRET-MARKER' not in self.said and 'Traceback' not in self.said, self.said
        return r.returncode


MIRROR, SOURCE = 'mirror.gcr.io/aquasec/trivy-db:2', 'ghcr.io/aquasecurity/trivy-db:2'
WHY = 'vulnerability database is not current: '
with tempfile.TemporaryDirectory() as tmp:
    # name, what each download gives, accepted, downloads, words of the reason
    table = (('DB14', ['current'], True, 1, 'accepted after 1 download,'), ('DB03 in a download', ['passed', 'current'], True, 1, 'accepted after 1 download,'), ('DB15', ['late', 'current'], True, 2, WHY + 'older than 96 hours'), ('DB16', ['old', 'current'], True, 2, WHY + 'older than 96 hours'),
             ('second one passed', ['late', 'passed', 'current'], True, 2, 'accepted after 2 downloads,'), ('DB17 DB19', ['late', 'late', 'current'], False, 2, WHY + 'older than 96 hours'), ('DB18', ['late', 1, 'current'], False, 2, 'the download failed (Trivy ended with 1)'),
             ('DB21 DB24', [1, 'current'], False, 1, 'the download failed (Trivy ended with 1)'), ('DB23', [75, 'current'], False, 1, 'ended with 75'), ('DB10', ['early', 'current'], False, 1, 'not from this run'),
             ('DB09', ['future', 'current'], False, 1, 'time in the future'), ('DB06', ['order', 'current'], False, 1, 'inconsistent next update'), ('DB25 nothing', ['nothing', 'current'], False, 1, 'incomplete'),
             ('DB25 no metadata', ['no metadata', 'current'], False, 1, 'incomplete'), ('DB25 no file', ['no file', 'current'], False, 1, 'incomplete'), ('DB25 empty file', ['empty file', 'current'], False, 1, 'incomplete'), ('DB25 void', ['void', 'current'], False, 1, 'incomplete'),
             ('DB25 link', ['link', 'current'], False, 1, 'no ordinary file'), ('DB13 broken', ['broken', 'current'], False, 1, 'no readable times or format'), ('DB13 twice', ['twice', 'current'], False, 1, 'no readable times or format'),
             ('DB12 DB31', ['word', 'current'], False, 1, 'no readable times or format'), ('DB12 day', ['day', 'current'], False, 1, 'no readable times or format'), ('far', ['far', 'current'], False, 1, 'REFUSED'), ('DB13 list', ['list', 'current'], False, 1, 'another format'), ('second one broken', ['late', 'broken', 'current'], False, 2, 'no readable times or format'))
    for number, (name, gives, accepted, downloads, words) in enumerate(table):
        base = Path(tmp) / str(number); base.mkdir(); s = Scans(base, *gives)
        code = s.load('2026-01-01T00:00:00Z' if name == 'DB10' else None)
        assert (code == 0) is accepted and len(s.calls()) == downloads and words in s.said, (name, code, len(s.calls()), s.said)
        assert [[v for i, v in enumerate(c['argv']) if c['argv'][i - 1] == '--db-repository'] for c in s.calls()] == [[MIRROR, SOURCE], [SOURCE]][:downloads], name
        assert all(c['cacheEmpty'] and c['mode'] == '0o700' for c in s.calls()) and len({c['argv'][3] for c in s.calls()}) == downloads
        assert (s.work / 'cache').exists() is accepted, name
        if accepted:
            assert (s.work / 'cache/db/trivy.db').read_text() == f'SIMULATED database {downloads}' and not list(s.work.glob('database-*')), name
            assert len(re.findall(r'^Vulnerability database, attempt \d:', s.said, re.M)) == downloads
        else:
            assert 'REFUSED: ' in s.said and 'accepted after' not in s.said, name
            assert sorted(x.name for x in s.work.iterdir()) == ['empty'], name  # DB27: nothing of a refusal is left
    # The log of the incident: each time, the age and the two sources, and no guess which of them has answered.
    s = Scans(Path(tempfile.mkdtemp(dir=tmp)), 'late', 'late'); summary = s.base / 'summary.md'
    s.load(env={'GITHUB_STEP_SUMMARY': str(summary)}); first, second = summary.read_text().strip().split('\n\n')
    assert f'Sources in this order: {MIRROR}, {SOURCE}; used: unknown.' in first and f'Sources in this order: {SOURCE}; used: {SOURCE}.' in second and re.search(r'age 4 days, 14:02:\d\d, past its next update by 3 days, 14:02:\d\d\.$', first), first
    # DB30: no variable, configuration or credential of the runner reaches the program.
    s = Scans(Path(tempfile.mkdtemp(dir=tmp)), 'current')
    assert s.load(env={'TRIVY_DB_REPOSITORY': 'example.org/x', 'TRIVY_INSECURE': 'true', 'DOCKER_CONFIG': '/secret', 'HTTPS_PROXY': 'http://example.org'}) == 0
    c, = s.calls(); assert set(c['env']) - {'LC_CTYPE'} == {'PATH', 'HOME'} and c['env']['HOME'] == c['cwd'] == str((s.work / 'empty').resolve()) and c['dir'] == [], c
    # DB27: a database that is already there is never used.
    assert s.load() == 1 and 'database of an earlier scan' in s.said and len(s.calls()) == 1
    # DB22: each download has its own limit, and nothing that it has started is left.
    quick = Path(tmp) / 'quick'; quick.mkdir()
    for f in ('vulnerability-database.py', 'check-integration-scan.py'):
        text = (ROOT / 'scripts' / f).read_text(); assert f[0] == 'c' or text.count('\nSECONDS = 120 ') == 1
        (quick / f).write_text(text.replace('\nSECONDS = 120 ', '\nSECONDS = 1 '))
    gone = lambda s: not Path('/proc', (s.scanner / 'child').read_text()).exists() or 'Z' in Path('/proc', (s.scanner / 'child').read_text(), 'stat').read_text()
    for gives in (['hang', 'current'], ['late', 'hang', 'current']):
        s = Scans(Path(tempfile.mkdtemp(dir=tmp)), *gives)
        assert s.load(program=quick / 'vulnerability-database.py') == 1 and 'did not end within 1 seconds' in s.said and len(s.calls()) == len(gives) - 1 and not (s.work / 'cache').exists(), s.said
        time.sleep(0.2); assert gone(s)
    # DB29: stopped in the middle of a download.
    s = Scans(Path(tempfile.mkdtemp(dir=tmp)), 'hang')
    p = subprocess.Popen([sys.executable, '-I', str(ROOT / 'scripts/vulnerability-database.py'), 'load', str(s.trivy), str(s.work), '2026-01-01T00:00:00Z'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    while not (s.scanner / 'child').exists(): time.sleep(0.05)
    time.sleep(0.2); p.send_signal(signal.SIGTERM); said = p.communicate(timeout=10)[0]
    assert p.returncode == 143 and 'attempt 1: stopped' in said and not (s.work / 'cache').exists(), said
    time.sleep(0.2); assert gone(s)
    # DB26: the database cannot be stored.
    s = Scans(Path(tempfile.mkdtemp(dir=tmp)), 'current'); (s.work / 'database.sha256').mkdir()
    assert s.load() == 1 and 'an error of the system (IsADirectoryError)' in s.said and not (s.work / 'cache').exists(), s.said
    # DB28: two groups at the same moment.
    pair = [Scans(Path(tempfile.mkdtemp(dir=tmp)), *g) for g in (['late', 'current'], ['current'])]
    with concurrent.futures.ThreadPoolExecutor() as pool: assert list(pool.map(Scans.load, pair)) == [0, 0]
    assert [len(s.calls()) for s in pair] == [2, 1] and all(str(s.base) in c['argv'][3] for s in pair for c in s.calls())
print('PASS (simulated, DB14-DB31): at most two downloads, the second only for age and only from the source; every other fault, limit or stop ends it without a database')

# The two scripts themselves. Docker, git and the other programs of the rule are SIMULATED here; the order, the number of
# downloads and what a failure does are those of the scripts.
SHIM = r'''#!/usr/bin/env bash
case "$(basename "$0") $*" in
  "git rev-parse --show-toplevel") pwd -P ;;
  "docker buildx build "*) for a in "$@"; do case "$a" in type=local,dest=*) mkdir -p "${a#type=local,dest=}"; cp -a "$SIM/scanner/." "${a#type=local,dest=}/"; ln -sf "$SIM/scanner/plan.json" "${a#type=local,dest=}/"; : > "$SIM/scanner/calls.jsonl.new"; rm "$SIM/scanner/calls.jsonl.new"; ln -sf "$SIM/scanner/calls.jsonl" "${a#type=local,dest=}/calls.jsonl" ;; esac; done ;;
  "docker save -o "*) echo "SIMULATED $4" > "$3" ;;
  "docker image inspect "*) echo "SIMULATED inspect" ;;
  "python3 -I scripts/check-integration-scan.py image "*) for f in identity packages files; do printf '{"localId": "%s"}' "$(basename "$7")" > "$7/$f.json"; done ;;
  "python3 -I scripts/check-integration-scan.py verify "*) echo "verify $*" >> "$SIM/steps"; [[ "${REFUSE:-}" != "$(basename "$5")" ]] ;;
  "python3 -I scripts/production-pipeline.py "*) echo "$3 $4" >> "$SIM/steps"; [[ "${REFUSE:-}" != "$3" ]] ;;
  "python3 "*) exec "$PYTHON" "$@" ;;
  *) echo "unexpected $0 $*" >&2; exit 9 ;;
esac
'''


def script(name, args, gives, prepare=None, **plan):
    refuse = plan.pop('refuse', '')
    s = Scans(Path(tempfile.mkdtemp(dir=tmp)), *gives, **plan); bin_ = s.base / 'bin'; bin_.mkdir(); (s.scanner / 'calls.jsonl').touch()
    for tool in ('docker', 'git', 'python3'):
        (bin_ / tool).write_text(SHIM); (bin_ / tool).chmod(0o755)
    (s.base / 'tmp').mkdir()
    if prepare: prepare(s.base)
    r = subprocess.run(['bash', 'scripts/' + name, *(a.replace('%', str(s.base)) for a in args)], cwd=ROOT, capture_output=True, text=True,
                       env={'PATH': f'{bin_}:/usr/bin:/bin', 'SIM': str(s.base), 'PYTHON': sys.executable, 'RUNNER_TEMP': str(s.base / 'tmp'), 'REFUSE': refuse, 'HOME': str(s.base), **({'INTEGRATION_IMAGE': str(s.base / 'kept')} if 'scan' in args else {})})
    s.code, s.said, s.steps = r.returncode, r.stdout + r.stderr, (s.base / 'steps').read_text().splitlines() if (s.base / 'steps').exists() else []
    assert not any((s.base / 'tmp').iterdir()), 'the working directory is removed'
    return s


def built(base):
    for image_ in ('baseline', 'corrected'):
        (base / 'out' / image_).mkdir(parents=True)
        for f in ('identity', 'packages', 'files'): (base / 'out' / image_ / (f + '.json')).write_text('{"localId": "%s"}' % image_)
        for f in ('apk.txt', 'apk-hashes.txt'): (base / 'out' / image_ / f).write_text('x')


def kept(base):
    (base / 'image').mkdir()
    for f in ('image.tar', 'identity.json', 'packages.json', 'files.json', 'apk.txt', 'apk-hashes.txt'): (base / 'image' / f).write_text('x')


SERVER = ('scan-image.sh', ['local', 'image', '%/out'], None, 1)
REMOTE = ('scan-image.sh', ['remote', 'registry.example/image@sha256:' + 'a' * 64, '%/out'], None, 1)
BOTH_IMAGES = ('integration-image.sh', ['scan', '%/out'], built, 2)
AGAIN = ('integration-image.sh', ['rescan', '%/out', '%/image'], kept, 1)
with tempfile.TemporaryDirectory() as tmp:
    for name, args, prepare, images in (SERVER, REMOTE, BOTH_IMAGES, AGAIN):
        # DB32-DB35: one group, one database, also after a change of the source; the report and the bill of materials of each image read it.
        for gives in (['current'], ['late', 'current']):
            s = script(name, args, gives, prepare)
            assert s.code == 0, (name, args, s.said)
            assert [c['kind'] for c in s.calls()] == ['database'] * len(gives) + ['json', 'cyclonedx'] * images, (args, s.calls())
            assert {c['database'] for c in s.calls() if c['kind'] != 'database'} == {f'SIMULATED database {len(gives)}'} and 'unchanged by the scans' in s.said
            assert len(s.steps) == 2 if name == 'scan-image.sh' else len(s.steps) == images, s.steps
        # DB17 DB19 DB24: no current database, no scan and no result.
        for gives in (['late', 'late', 'current'], [1, 'current'], ['late', 1, 'current'], ['broken', 'current']):
            s = script(name, args, gives, prepare)
            assert s.code and not s.steps and {c['kind'] for c in s.calls()} == {'database'} and 'REFUSED: ' in s.said and not [*s.base.rglob('database.json'), *s.base.rglob('scanner.json'), *s.base.rglob('*.cdx.json')], (args, gives, s.said)
        # DB36: the database or its description changes between the scans. DB41 DB42 DB43: a scan fails.
        for kind in ('json', 'cyclonedx'):
            for file in ('trivy.db', 'metadata.json'):
                s = script(name, args, ['current', 'current'], prepare, change=kind, changed=file)
                assert s.code and not s.steps and 'has changed during the scans' in s.said and len(s.calls('database')) == 1, (args, s.said)
            s = script(name, args, ['current', 'current'], prepare, fails=kind)
            assert s.code and not s.steps and len(s.calls('database')) == 1, (args, kind, s.said)
    # DB39 DB40: a refusal of the rule is the end; no other database is asked for. Both images of a scan are judged, and only the baseline is recorded.
    for (name, args, prepare, images), refuse in ((SERVER, 'scan-check'), (REMOTE, 'scan-check'), (BOTH_IMAGES, 'corrected'), (BOTH_IMAGES, 'baseline'), (AGAIN, 'out')):
        s = script(name, args, ['current', 'current'], prepare, refuse=refuse)
        assert s.code == 1 and len(s.calls('database')) == 1 and len(s.steps) == (2 if name == 'scan-image.sh' else images) and not (s.base / 'kept').exists(), (args, refuse, s.said)
    s = script(*BOTH_IMAGES[:2], ['current'], built); assert [('--record-findings' in x, 'corrected' in x) for x in s.steps] == [(True, False), (False, True)] and (s.base / 'kept/image.tar').exists()
print('PASS (simulated, DB32-DB43): one accepted database for all scans of a group, in both scripts; a failure or finding never leads to another database')
