"""The zero rule of the integration image refuses everything but a complete, current, clean result.

All documents here are SYNTHETIC. They test scripts/check-integration-scan.py and say nothing about a
real image; CI scans that with scripts/integration-image.sh.
"""
import base64
import copy
import datetime
import hashlib
import io
import json
import runpy
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
C = runpy.run_path(str(ROOT / 'scripts/check-integration-scan.py'))
NOW = datetime.datetime(2026, 12, 23, 12, tzinfo=datetime.timezone.utc)
FIXED = {'busybox': '1.38.0-r13', 'busybox-binsh': '1.38.0-r13', 'ssl_client': '1.38.0-r13', 'musl': '1.2.6-r7', 'zlib': '1.4-r0', 'libssl3': '3.5.10-r0', 'libstdc++': '15.2.0-r9'}
LAYERS = ['sha256:' + c * 64 for c in 'ab']


def at(**delta):
    return (NOW - datetime.timedelta(**delta)).strftime('%Y-%m-%dT%H:%M:%SZ')


def sha1(name, version):
    return hashlib.sha1((name + version).encode()).hexdigest()


def documents(packages=FIXED):
    rows = [{'Name': n, 'Version': v, 'Digest': 'sha1:' + sha1(n, v)} for n, v in packages.items()]
    return {
        'identity': {'imageId': 'sha256:' + 'c' * 64, 'localId': 'sha256:' + 'd' * 64, 'diffIds': LAYERS, 'platform': 'linux/amd64', 'size': 1},
        'scanner': {'version': '0.77.0', 'sha256': 'e' * 64, 'startedAt': at(minutes=10), 'database': {'UpdatedAt': at(hours=5), 'DownloadedAt': at(minutes=9)}},
        'report': {'SchemaVersion': 2, 'ArtifactType': 'container_image', 'Trivy': {'Version': '0.77.0'}, 'CreatedAt': '2026-12-23T11:55:00.123456789Z',
                   'Metadata': {'ImageID': 'sha256:' + 'c' * 64, 'DiffIDs': LAYERS, 'OS': {'Family': 'alpine', 'Name': '3.25.1'}, 'ImageConfig': {'env': 'private'}},
                   'Results': [{'Target': 'synthetic (alpine 3.25.1)', 'Class': 'os-pkgs', 'Type': 'alpine', 'Packages': rows}]},
        'sbom': {'bomFormat': 'CycloneDX', 'metadata': {'timestamp': '2026-12-23T11:56:00+00:00', 'component': {'properties': [{'name': 'aquasecurity:trivy:DiffID', 'value': x} for x in reversed(LAYERS)]}},
                 'components': [{'type': 'operating-system', 'name': 'alpine'}] + [{'type': 'library', 'name': n, 'version': v, 'purl': f'pkg:apk/alpine/{n}@{v}',
                                'hashes': [{'alg': 'SHA-1', 'content': sha1(n, v)}]} for n, v in packages.items()]},
        'apk': ''.join(f'{n}-{v}\n' for n, v in packages.items()),
        'hashes': ''.join(f'{n} {v} Q1{base64.b64encode(bytes.fromhex(sha1(n, v))).decode()}\n' for n, v in packages.items()),
    }


def run(docs, record=False):
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        for name, file in (('identity', 'identity.json'), ('scanner', 'scanner.json'), ('report', 'raw.json'), ('sbom', 'sbom.cdx.json'), ('apk', 'apk.txt'), ('hashes', 'apk-hashes.txt')):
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
    return {'VulnerabilityID': 'CVE-0000-0001', 'PkgName': 'musl', 'InstalledVersion': '1', 'Severity': severity, **kw}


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
        ('old database', put('scanner', 'database', 'UpdatedAt', value=at(hours=80)), 'not current'),
        ('database not loaded now', put('scanner', 'database', 'DownloadedAt', value=at(hours=1)), 'not current'),
        ('no database', put('scanner', 'database', value=None), 'invalid time'),
        ('no bill of materials', lambda d: d.__setitem__('sbom', None), 'sbom.cdx.json'),
        ('bill of materials of another image', put('sbom', 'metadata', 'component', 'properties', value=[]), 'bill of materials of another image'),
        ('incomplete bill of materials', lambda d: d['sbom']['components'].pop(), 'bill of materials differs'),
        ('old bill of materials', put('sbom', 'metadata', 'timestamp', value=at(days=1)), 'not from this run'),
        ('no package list from the image', lambda d: d.__setitem__('apk', ''), 'missing or unreadable'),
        ('package database differs', lambda d: d.__setitem__('hashes', d['hashes'].replace('1.2.6-r7', '1.2.6-r8')), 'differs from apk'),
        ('unplanned component', lambda d: d['report']['Results'].append({'Target': 'Node.js', 'Class': 'lang-pkgs', 'Type': 'node-pkg', 'Packages': [{'Name': 'npm', 'Version': '1'}]}), 'unplanned'),
        ('unplanned library', lambda d: d['sbom']['components'].append({'type': 'library', 'name': 'npm', 'version': '1', 'purl': 'pkg:npm/npm@1'}), 'unplanned')):
    refused(name, change, needle)
for version in ('1.38.0-r9', '1.38.0-r12', '1.37.9-r40'):
    refused('old BusyBox ' + version, lambda d: d, 'not the corrected ones', docs=documents(FIXED | {'busybox-binsh': version}))
assert run(documents(FIXED | {n: '1.38.1-r0' for n in C['FAMILY']}))['accepted']
print('PASS (synthetic): empty, malformed, old, foreign, incomplete and exchanged documents are refused')

# The baseline is recorded with its findings, but only from a genuine and complete scan.
old = documents(FIXED | {n: '1.38.0-r9' for n in C['FAMILY']})
add('HIGH')(old)
old['report']['Results'].append({'Target': 'Node.js', 'Class': 'lang-pkgs', 'Type': 'node-pkg', 'Packages': [{'Name': 'npm', 'Version': '1'}], 'Vulnerabilities': [finding('ODD')]})
summary = run(copy.deepcopy(old), True)
assert not summary['accepted'] and summary['findings'] == 2 and summary['severities'] == {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 0, 'LOW': 0, 'UNKNOWN': 0, 'ODD': 1} and summary['otherPackages'] == 1
refused('baseline of another image', put('report', 'Metadata', 'ImageID', value='x'), 'another image', True, copy.deepcopy(old))
print('PASS (synthetic): the baseline is recorded with every finding and never accepted')

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    config = json.dumps({'os': 'linux', 'architecture': 'amd64', 'rootfs': {'diff_ids': LAYERS}}).encode()
    digest = hashlib.sha256(config).hexdigest()

    def archive(name, content=config):
        with tarfile.open(d / 'image.tar', 'w') as tar:
            for file, data in (('manifest.json', json.dumps([{'Config': name}]).encode()), (name, content)):
                info = tarfile.TarInfo(file)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))

    def identify(**local):
        (d / 'inspect.json').write_text(json.dumps([{'Id': 'sha256:' + 'd' * 64, 'Os': 'linux', 'Architecture': 'amd64', 'RootFS': {'Layers': LAYERS}, 'Size': 5, **local}]))
        return C['identity'](d / 'image.tar', d / 'inspect.json')
    archive('blobs/sha256/' + digest)
    assert identify()['imageId'] == 'sha256:' + digest
    for name, content, local in (('another local image', config, {'RootFS': {'Layers': LAYERS[::-1]}}), ('another platform', config, {'Architecture': 'arm64'}), ('changed configuration', config + b' ', {})):
        archive('blobs/sha256/' + digest, content)
        try:
            identify(**local)
        except C['Refused']:
            continue
        raise AssertionError('accepted: ' + name)

    # The comparison of the images allows the three packages, the removed npm and apk's own records.
    def side(name, packages, npm, log='1'):
        (d / name).mkdir(exist_ok=True)
        docs = documents(packages)
        (d / name / 'apk.txt').write_text(docs['apk'])
        (d / name / 'apk-hashes.txt').write_text(docs['hashes'])
        (d / name / 'versions.json').write_text('{"node":"26.15.1"}')
        (d / name / 'identity.json').write_text('{"size":1}')
        (d / name / 'runtime.json').write_text('{"queue":1}')
        rows = {'/app/service.mjs': '1', '/app/sbom.mjs': '1', '/usr/local/bin/node': '1', '/var/log/apk.log': log, **{f'/lib/{i}': '1' for i in range(8)}}
        if npm:
            rows['/usr/local/lib/node_modules/npm/index.js'] = '1'
        (d / name / 'files.txt').write_text(''.join(f'{v}  {k}\n' for k, v in rows.items()))

    def compared():
        return C['compare'](d / 'a', d / 'b', d / 'c')
    before = FIXED | {n: '1.38.0-r9' for n in C['FAMILY']}

    def reset():
        side('a', before, True)
        side('b', FIXED, False)
        side('c', FIXED, False, '2')
    reset()
    result = compared()
    assert result['npmFilesRemoved'] == 1 and result['differencesBetweenTwoBuilds'] == ['/var/log/apk.log'] and not result['otherFilesRemoved']
    for name, change in (('another package', lambda: side('b', FIXED | {'musl': '1.2.6-r8'}, False)), ('nothing corrected', lambda: side('a', FIXED, True)),
                         ('npm remains', lambda: side('b', FIXED, True)), ('two builds differ in packages', lambda: side('c', FIXED | {'zlib': '1.4-r1'}, False)),
                         ('changed service', lambda: (d / 'b/files.txt').write_text((d / 'b/files.txt').read_text().replace('1  /app/service.mjs', '2  /app/service.mjs'))),
                         ('removed Node.js file', lambda: (d / 'a/files.txt').write_text((d / 'a/files.txt').read_text() + '1  /usr/local/lib/other\n')),
                         ('two builds differ in a file', lambda: (d / 'c/files.txt').write_text((d / 'c/files.txt').read_text().replace('1  /lib/3', '2  /lib/3'))),
                         ('other behaviour', lambda: (d / 'b/runtime.json').write_text('{"queue":2}')), ('test not run', lambda: (d / 'a/runtime.json').write_text('{}')),
                         ('another Node.js', lambda: (d / 'b/versions.json').write_text('{"node":"26.16.0"}'))):
        reset()
        change()
        try:
            compared()
        except C['Refused']:
            continue
        raise AssertionError('accepted: ' + name)
print('PASS (synthetic): exchanged image and every unplanned difference between the images are refused')
