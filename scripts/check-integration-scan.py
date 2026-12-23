#!/usr/bin/env python3
"""Strict rule for the separate integration image: zero reported findings of any severity.

Independent of the server image and its release gate; this result never replaces release evidence.

  identity ARCHIVE INSPECT OUT     the image in a `docker save` archive is the inspected local image
  verify   REPORT DIRECTORY SCANNER [--record-findings]
  compare  BASELINE CORRECTED REBUILT OUT

verify reads the raw REPORT and, in DIRECTORY, identity.json, apk.txt, apk-hashes.txt and
sbom.cdx.json. It writes trivy.json (without the raw image configuration) and summary.json there.
--record-findings is for the baseline only: every other check still applies, but findings and
packages are listed instead of refused.
"""
import base64
import collections
import datetime
import hashlib
import json
import re
import sys
import tarfile
from pathlib import Path

TRIVY = '0.77.0'
FAMILY = ('busybox', 'busybox-binsh', 'ssl_client')
CORRECTED = (1, 38, 0, 13)
DATABASE_AGE = datetime.timedelta(hours=72)
SHA = re.compile(r'sha256:[0-9a-f]{64}')
APK_RECORDS = re.compile(r'/(var/log/apk\.log|(usr/)?lib/apk/db/[a-z.]+|var/cache/(apk|misc)/.*)')


class Refused(Exception):
    pass


def need(condition, message):
    if not condition:
        raise Refused(message)


def load(path):
    def pairs(items):
        need(len({k for k, _ in items}) == len(items), f'{path.name}: duplicate key')
        return dict(items)
    try:
        return json.loads(path.read_bytes(), object_pairs_hook=pairs)
    except (OSError, ValueError) as e:
        raise Refused(f'{path.name}: missing or malformed: {e}') from None


def moment(value):
    m = re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)', value) if isinstance(value, str) else None
    need(m, f'invalid time: {value!r}')
    return datetime.datetime.fromisoformat(m[1] + '.' + (m[2] or '0')[:6].ljust(6, '0') + m[3].replace('Z', '+00:00'))


def identity(archive, inspect):
    local = load(inspect)
    need(isinstance(local, list) and len(local) == 1, 'one inspected image expected')
    local = local[0]
    with tarfile.open(archive) as tar:
        manifest = json.loads(tar.extractfile('manifest.json').read())
        need(len(manifest) == 1, 'one image expected in the archive')
        name = manifest[0]['Config']
        raw = tar.extractfile(name).read()
    digest = hashlib.sha256(raw).hexdigest()
    need(digest in name, 'image configuration differs from its digest')
    config = json.loads(raw)
    layers = config['rootfs']['diff_ids']
    need(layers and layers == local['RootFS']['Layers'], 'the archive is not the inspected image')
    need((config['os'], config['architecture']) == ('linux', 'amd64') == (local['Os'], local['Architecture']), 'linux/amd64 expected')
    return {'imageId': 'sha256:' + digest, 'localId': local['Id'], 'diffIds': layers, 'platform': 'linux/amd64', 'size': local['Size']}


def installed(directory):
    """name -> (version, SHA-1), from apk in the running image."""
    rows = [re.fullmatch(r'(\S+)-(\d[^-\s]*-r\d+)', line) for line in (directory / 'apk.txt').read_text().splitlines()]
    need(len(rows) > 5 and all(rows), 'package list of the image is missing or unreadable')
    versions = {m[1]: m[2] for m in rows}
    need(len(versions) == len(rows), 'duplicate package')
    hashes = {}
    for line in (directory / 'apk-hashes.txt').read_text().splitlines():
        name, version, value = line.split(' ')
        need(versions.get(name) == version and value.startswith('Q1'), 'package database differs from apk: ' + name)
        hashes[name] = base64.b64decode(value[2:], validate=True).hex()
    need(set(hashes) == set(versions) and all(len(h) == 40 for h in hashes.values()), 'package database is incomplete')
    return {name: (version, hashes[name]) for name, version in versions.items()}


def corrected(version):
    m = re.fullmatch(r'(\d+)\.(\d+)\.(\d+)-r(\d+)', version)
    return bool(m) and tuple(map(int, m.groups())) >= CORRECTED


def verify(raw, directory, scanner_file, record=False, now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc)
    window = datetime.timedelta(minutes=1)
    image, scanner = load(directory / 'identity.json'), load(scanner_file)
    report, sbom, packages = load(raw), load(directory / 'sbom.cdx.json'), installed(directory)
    need(SHA.fullmatch(image['imageId']) and image['diffIds'], 'image identity')

    # The scanner and its database.
    need(scanner.get('version') == TRIVY and re.fullmatch(r'[0-9a-f]{64}', scanner.get('sha256', '')), 'another scanner')
    started, database = moment(scanner.get('startedAt')), scanner.get('database') or {}
    updated = moment(database.get('UpdatedAt'))
    need(now - DATABASE_AGE <= updated <= now and moment(database.get('DownloadedAt')) >= started, 'vulnerability database is not current')

    def fresh(value, what):
        need(started - window <= moment(value) <= now + window, what + ' is not from this run')

    # The report: this image, complete, nothing suppressed.
    need(isinstance(report, dict) and report.get('SchemaVersion') == 2 and report.get('ArtifactType') == 'container_image'
         and (report.get('Trivy') or {}).get('Version') == TRIVY, 'not a report of the reviewed scanner')
    fresh(report.get('CreatedAt'), 'scan')
    meta = report.get('Metadata') or {}
    need(meta.get('ImageID') == image['imageId'] and meta.get('DiffIDs') == image['diffIds'], 'report of another image')
    system = meta.get('OS') or {}
    need(system.get('Family') == 'alpine' and re.fullmatch(r'3\.25\.\d+', str(system.get('Name'))) and not system.get('EOSL'),
         f'unexpected or unsupported system: {system}')
    results = report.get('Results')
    need(isinstance(results, list) and results and all(isinstance(r, dict) for r in results), 'empty report')
    need('ModifiedFindings' not in json.dumps(report), 'the report has suppressed findings')
    systems = [r for r in results if r.get('Class') == 'os-pkgs' and r.get('Type') == 'alpine']
    need(len(systems) == 1, 'operating system packages were not scanned')
    scanned = systems[0].get('Packages') or []
    seen = {p['Name']: (p['Version'], str(p.get('Digest', '')).removeprefix('sha1:')) for p in scanned}
    need(len(seen) == len(scanned) and seen == packages, 'scanned packages differ from the packages in the image')
    other = [(r.get('Target'), p.get('Name'), p.get('Version')) for r in results if r is not systems[0] for p in r.get('Packages') or []]
    findings = []
    for r in results:
        need(not any(r.get(k) for k in ('Secrets', 'Misconfigurations', 'Licenses')), 'unexpected result class')
        rows = r.get('Vulnerabilities')
        need(rows is None or isinstance(rows, list), 'unreadable findings')
        for v in rows or []:
            need(isinstance(v, dict) and v.get('VulnerabilityID') and v.get('PkgName'), 'unreadable finding')
            findings.append({'id': v['VulnerabilityID'], 'severity': str(v.get('Severity') or 'UNKNOWN'), 'package': v['PkgName'],
                             'installed': v.get('InstalledVersion'), 'fixed': v.get('FixedVersion'), 'target': r.get('Target')})

    # The bill of materials: the same image and the same packages.
    need(isinstance(sbom, dict) and sbom.get('bomFormat') == 'CycloneDX' and isinstance(sbom.get('components'), list), 'not a CycloneDX document')
    fresh(sbom['metadata'].get('timestamp'), 'bill of materials')
    layers = [p['value'] for p in sbom['metadata']['component'].get('properties', []) if p['name'] == 'aquasecurity:trivy:DiffID']
    need(sorted(layers) == sorted(image['diffIds']), 'bill of materials of another image')
    listed, foreign = {}, []
    for c in sbom['components']:
        if str(c.get('purl', '')).startswith('pkg:apk/alpine/'):
            listed[c['name']] = (c['version'], next((h['content'] for h in c.get('hashes', []) if h['alg'] == 'SHA-1'), ''))
        elif c.get('type') not in ('operating-system', 'application'):
            foreign.append((c.get('name'), c.get('version')))
    need(listed == packages, 'bill of materials differs from the packages in the image')

    counts = collections.Counter({s: 0 for s in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')})
    counts.update(f['severity'] for f in findings)
    summary = {'imageId': image['imageId'], 'localId': image['localId'], 'platform': image['platform'], 'scannedAt': report['CreatedAt'], 'system': system,
               'scanner': scanner, 'systemPackages': len(packages), 'otherPackages': len(other), 'findings': len(findings), 'severities': dict(counts),
               'distinct': sorted({f['id'] for f in findings}), 'list': findings, 'accepted': False}
    meta.pop('ImageConfig', None)  # environment and history are not needed; no finding or package is removed
    (directory / 'trivy.json').write_text(json.dumps(report, indent=1, sort_keys=True) + '\n')
    try:
        if not record:
            need(not findings, f'{len(findings)} findings: ' + ', '.join(f"{f['id']} {f['severity']} {f['package']}" for f in findings[:20]))
            need(all(name in packages and corrected(packages[name][0]) for name in FAMILY), 'BusyBox packages are not the corrected ones')
            need(not other and not foreign, f'unplanned components: {(other or foreign)[:5]}')
            summary['accepted'] = True
    finally:
        (directory / 'summary.json').write_text(json.dumps(summary, indent=1) + '\n')
    return summary


def files(directory):
    rows = {}
    for line in (directory / 'files.txt').read_text().splitlines():
        digest, name = line.split('  ', 1)
        rows[name] = digest
    need(len(rows) > 10, 'file list is missing')
    return rows


def compare(base, new, again):
    a, b, c = (installed(d) for d in (base, new, again))
    changed = {n: [a.get(n, (None,))[0], b.get(n, (None,))[0]] for n in sorted(a.keys() | b.keys()) if a.get(n) != b.get(n)}
    need(set(changed) == set(FAMILY) and all(all(v) for v in changed.values()), f'other packages changed: {changed}')
    need(b == c, 'two builds have different packages')
    versions = [load(d / 'versions.json') for d in (base, new, again)]
    need(versions[0] == versions[1] == versions[2], 'Node.js or a bundled library changed')
    fa, fb, fc = (files(d) for d in (base, new, again))
    for name in ('/app/service.mjs', '/app/sbom.mjs', '/usr/local/bin/node'):
        need(name in fa and fa[name] == fb.get(name) == fc.get(name), 'changed file: ' + name)
    npm = [n for n in fa if n not in fb and n.startswith('/usr/local/lib/node_modules/npm/')]
    lost = [n for n in fa if n not in fb and n not in npm]
    need(npm and not [n for n in fb if '/node_modules/' in n], 'npm must be in the baseline and in no corrected image')
    need(not [n for n in lost if n.startswith(('/app/', '/usr/local/'))], f'removed files: {lost[:10]}')
    rebuilt = sorted(n for n in fb.keys() | fc.keys() if fb.get(n) != fc.get(n))
    need(all(APK_RECORDS.fullmatch(n) for n in rebuilt), f'two builds differ: {rebuilt[:10]}')
    first, second = load(base / 'runtime.json'), load(new / 'runtime.json')
    need(first and all(second.get(k) == v for k, v in first.items()), 'the images behave differently')
    sizes = {k: load(d / 'identity.json')['size'] for k, d in (('baseline', base), ('corrected', new), ('rebuilt', again))}
    return {'packages': changed, 'versions': versions[1], 'npmFilesRemoved': len(npm), 'otherFilesRemoved': lost,
            'filesAdded': sorted(set(fb) - set(fa)), 'filesChanged': sorted(n for n in fa if n in fb and fa[n] != fb[n]),
            'differencesBetweenTwoBuilds': rebuilt, 'sizes': sizes, 'sameBehaviour': sorted(first), 'onlyCorrected': sorted(set(second) - set(first))}


def main(args):
    if args[:1] == ['identity'] and len(args) == 4:
        Path(args[3]).write_text(json.dumps(identity(Path(args[1]), Path(args[2])), indent=1) + '\n')
    elif args[:1] == ['verify'] and (len(args) == 4 or args[4:] == ['--record-findings']):
        s = verify(Path(args[1]), Path(args[2]), Path(args[3]), len(args) == 5)
        print('PASS: zero findings' if s['accepted'] else 'RECORDED:', json.dumps({k: s[k] for k in ('imageId', 'scannedAt', 'systemPackages', 'otherPackages', 'severities', 'distinct')}))
    elif args[:1] == ['compare'] and len(args) == 5:
        result = compare(*map(Path, args[1:4]))
        Path(args[4]).write_text(json.dumps(result, indent=1) + '\n')
        print('PASS: only the planned differences', json.dumps({k: result[k] for k in ('packages', 'npmFilesRemoved', 'otherFilesRemoved', 'differencesBetweenTwoBuilds', 'sizes')}))
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except (Refused, KeyError, TypeError, AttributeError, ValueError, OSError, tarfile.TarError) as e:
        sys.exit(f'REFUSED: {type(e).__name__}: {e}')
