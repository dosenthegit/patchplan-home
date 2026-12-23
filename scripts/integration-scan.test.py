"""The zero rule of the integration image refuses everything but a complete, current, clean result.

All documents here are SYNTHETIC. They test scripts/check-integration-scan.py and say nothing about a
real image; CI scans that with scripts/integration-image.sh.
"""
import base64
import copy
import datetime
import gzip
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
        ('old database', put('scanner', 'database', 'UpdatedAt', value=at(hours=80)), 'not current'),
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
        ('next update in a month', stamp('NextUpdate', at(days=-30)), 'inconsistent next update'), ('outdated by its own measure', stamp('NextUpdate', at(minutes=1)), 'not current'),
        ('no next update', stamp('NextUpdate', None), 'invalid time'), ('no loading time', stamp('DownloadedAt', '0001-01-01T00:00:00Z'), 'loaded before it was built'),
        ('no time zone', stamp('UpdatedAt', '2026-12-23T07:00:00'), 'invalid time'), ('impossible date', stamp('UpdatedAt', '2026-12-32T07:00:00Z'), ''), ('a number', stamp('UpdatedAt', 1798012773), 'invalid time'),
        ('another format', stamp('Version', 1), 'another format'), ('the scan starts in the future', put('scanner', 'startedAt', value=at(minutes=-1)), 'started in the future'),
        ('report older than the database', put('report', 'CreatedAt', value=at(minutes=9, seconds=30)), 'not from this run'),
        ('bill of materials older than the database', put('sbom', 'metadata', 'timestamp', value=at(minutes=9, seconds=30)), 'not from this run'),
        ('report one second in the future', put('report', 'CreatedAt', value=at(seconds=-1)), 'not from this run')):
    refused('database: ' + name, change, needle)


def outdated(d):
    d['scanner']['database'].update(UpdatedAt=at(hours=49), NextUpdate=at(hours=-1))


refused('database: 49 hours old', outdated, 'not current')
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


def side(rev, log=b'1'):
    """The layers of an image: the base with npm and, if corrected, the step that corrects it."""
    before, after = FIXED | OLD, FIXED
    content = lambda v: {'bin/busybox': b'busybox ' + v.encode(), 'bin/sh': b'/bin/busybox', 'usr/bin/ssl_client': b'client ' + v.encode()}
    sh = (tarfile.SYMTYPE, '/bin/busybox')
    x = {'mode': 0o755}
    first = content('r9')
    layers = [[('bin', None, x), ('bin/busybox', first['bin/busybox'], x), ('bin/sh', sh), ('bin/ls', sh), ('usr/bin', None, x), ('usr/bin/ssl_client', first['usr/bin/ssl_client'], x),
               ('lib/apk/db/installed', database(before, first)), ('etc/apk/world', b'alpine-baselayout\nbusybox\n'), ('usr/local/bin/node', b'node', x),
               ('usr/local/bin/npm', (tarfile.SYMTYPE, '../lib/node_modules/npm/bin/npm-cli.js')), ('etc/passwd', b'root'), ('etc/hard', (tarfile.LNKTYPE, 'etc/passwd')), ('usr/local/lib/node_modules', None, x),
               ('usr/local/lib/node_modules/npm', None, x), ('usr/local/lib/node_modules/npm/package.json', b'{"name":"npm","version":"11.21.2"}'),
               ('usr/local/lib/node_modules/npm/docs/package.json', b'{"type":"module"}')]]
    if rev:
        second = content('r13')
        layers += [[('bin/busybox', second['bin/busybox'], x), ('usr/bin/ssl_client', second['usr/bin/ssl_client'], x), ('lib/apk/db/installed', database(after, second)),
                    ('etc/apk/world', WORLD), ('var/log/apk.log', log)],
                   [('usr/local/lib/node_modules/.wh.npm', b''), ('usr/local/bin/.wh.npm', b'')]]
    return layers + [[('app', None, x), ('app/service.mjs', b'service'), ('app/sbom.mjs', b'sbom')]]


class Image:
    """layers -> blobs, configuration, manifest, optional index -> archive, inspect and build metadata."""

    def __init__(self, layers, packed=False, index=False):
        raw = [tar(x) for x in layers]
        stored = [gzip.compress(x, mtime=0) if packed else x for x in raw]
        self.blobs = {sha(x): x for x in stored}
        self.config = {'os': 'linux', 'architecture': 'amd64', 'rootfs': {'type': 'layers', 'diff_ids': [sha(x) for x in raw]}}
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
        self.build = {'containerimage.digest': self.inspect[0]['Id'], **({} if self.index else {'containerimage.config.digest': config['digest']})}

    def read(self, extra=()):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            files = [('index.json', json.dumps(self.top).encode()), ('manifest.json', json.dumps(self.old).encode())] + [('blobs/sha256/' + k[7:], v) for k, v in self.blobs.items()]
            (d / 'image.tar').write_bytes(tar([*files, *extra]))
            (d / 'inspect.json').write_text(json.dumps(self.inspect))
            (d / 'build.json').write_text(json.dumps(self.build))
            return C['image'](d / 'image.tar', d / 'inspect.json', d / 'build.json')


errors = (C['Refused'], KeyError, TypeError, AttributeError, ValueError, OSError, tarfile.TarError)
for packed, index in ((False, False), (True, True)):  # Docker's own store and containerd's
    good_image = Image(side(True), packed, index)
    identity, packages, entries = good_image.read()
    assert identity['imageId'] == good_image.manifest['config']['digest'] and identity['localId'] == good_image.inspect[0]['Id'] and len(identity['digestChain']) == 1 + index
    assert packages['node'] == [] and packages['apk']['busybox']['version'] == '1.38.0-r13' and not [p for p in entries if 'npm' in p or '.wh.' in p]
    assert entries['/etc/hard'] == entries['/etc/passwd'] and entries['/bin/sh'][:1] == ['link'] and entries['/usr/local/lib/node_modules'][0] == 'dir'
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

    def write(name, layers):
        (d / name).mkdir(exist_ok=True)
        identity, packages, entries = Image(layers).read()
        for file, value in (('identity', identity), ('packages', packages), ('files', entries), ('versions', {'node': '26.15.1'}), ('runtime', {'queue': 1})):
            (d / name / (file + '.json')).write_text(json.dumps(value))
        (d / name / 'apk.txt').write_text(''.join(f"{n}-{p['version']}\n" for n, p in packages['apk'].items()))
        (d / name / 'apk-hashes.txt').write_text(''.join(f"{n} {p['version']} {q1(p['sha1'])}\n" for n, p in packages['apk'].items()))

    def compared():
        return C['compare'](d / 'a', d / 'b', d / 'c')

    def reset(new=(), again=None, base=()):
        """More layers on top of the baseline, the corrected image or its second build."""
        write('a', side(False) + ([list(base)] if base else []))
        write('b', side(True) + ([list(new)] if new else []))
        write('c', side(True, b'2') + ([list(new if again is None else again)] if (new if again is None else again) else []))
    reset()
    result = compared()
    assert result['npmRemoved'] == 4 and result['differencesBetweenTwoBuilds'] == ['/var/log/apk.log'] and result['checkedPackageFiles'] == 2
    assert result['differences'] == {'files of the corrected packages': ['changed /bin/busybox', 'changed /usr/bin/ssl_client'], 'package pins': ['changed /etc/apk/world'],
                                     'records of apk': ['changed /lib/apk/db/installed', 'added /var/log/apk.log']}, result['differences']
    applet = (tarfile.SYMTYPE, '/bin/busybox')
    reset([('bin/new', applet), ('bin/.wh.ls', b'')])
    assert compared()['differences']['BusyBox commands'] == ['removed /bin/ls', 'added /bin/new']
    for name, layer in (
            ('added file', [('etc/new', b'x')]), ('added program', [('usr/bin/new', b'x', {'mode': 0o755})]), ('added directory', [('opt', None)]), ('added link', [('etc/link', (tarfile.SYMTYPE, '/etc/passwd'))]),
            ('link to a program that is not BusyBox', [('bin/new', (tarfile.SYMTYPE, '/usr/local/bin/node'))]), ('BusyBox link outside the program folders', [('etc/new', applet)]),
            ('removed file', [('etc/.wh.passwd', b'')]), ('changed file', [('etc/passwd', b'root2')]), ('changed mode', [('etc/passwd', b'root', {'mode': 0o666})]), ('changed owner', [('etc/passwd', b'root', {'uid': 1000})]),
            ('changed mode of a folder', [('usr/bin', None, {'mode': 0o777})]), ('set-user-ID on a corrected program', [('bin/busybox', b'busybox r13', {'mode': 0o4755})]),
            ('file capability', [('usr/local/bin/node', b'node', {'mode': 0o755, 'pax_headers': {'SCHILY.xattr.security.capability': 'x'}})]),
            ('file becomes a link', [('etc/passwd', (tarfile.SYMTYPE, '/tmp/x'))]), ('device', [('dev/x', (tarfile.CHRTYPE, ''))]), ('emptied folder', [('etc/.wh..wh..opq', b''), ('etc/apk/world', WORLD)]),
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
            ('another package', {}, lambda: write('b', [*side(True), [('lib/apk/db/installed', database(FIXED | {'musl': '1.2.6-r8'}, {'bin/busybox': b'', 'bin/sh': b'', 'usr/bin/ssl_client': b''}))]]), 'other packages changed'),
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
