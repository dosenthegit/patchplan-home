#!/usr/bin/env python3
"""Strict rule for the separate integration image: zero reported findings of any severity.

Independent of the server image and its release gate; this result never replaces release evidence.

  image    ARCHIVE INSPECT BUILD-METADATA DIRECTORY
  verify   REPORT DIRECTORY SCANNER [--record-findings]
  compare  BASELINE CORRECTED REBUILT ARCHIVES OUT

image follows every digest in a `docker save` archive (index, manifest, configuration, layers), ties
them to the inspected local image and to the build, and reads the packages and the complete file
system from the verified layers. It writes identity.json, packages.json and files.json.
verify compares the raw REPORT and sbom.cdx.json with these and with apk.txt and apk-hashes.txt, which
apk in the running image wrote. It writes trivy.json (without the raw image configuration) and
summary.json. --record-findings is for the baseline only: every other check still applies, but
findings are listed instead of refused.
compare needs a documented reason for every difference between the files of BASELINE and CORRECTED.
For the account files it reads the bytes from the archives of the three images again (ARCHIVES has
one for each, with the name of its directory) and accepts one reviewed transition only: see REFERENCE.
"""
import base64
import collections
import datetime
import gzip
import hashlib
import json
import posixpath
import re
import sys
import tarfile
import urllib.parse
from pathlib import Path

TRIVY = '0.77.0'
FAMILY = ('busybox', 'busybox-binsh', 'ssl_client')
CORRECTED = (1, 38, 0, 13)
# The owner's decision of 2 January 2027, after Trivy published no database for days: the age decides. Its own next update
# (a day after it was built) is checked for sense and shown in the log, and no longer makes it too old.
DATABASE_AGE = datetime.timedelta(hours=96)
SHA = re.compile(r'sha256:[0-9a-f]{64}')
PROPERTY = 'aquasecurity:trivy:'
APK_DATABASE = ('/lib/apk/db/installed', '/usr/lib/apk/db/installed')
WORLD = '/etc/apk/world'
# apk's own records. Their content may differ between two builds: the log has the time of the build.
APK_RECORDS = re.compile(r'/(var/log/apk\.log|(usr/)?lib/apk/db/(installed|scripts\.tar(\.gz)?|triggers|lock))')
NPM = re.compile(r'/usr/local/lib/node_modules/npm(/.*)?|/usr/local/bin/np[mx]|/root/\.npm(/.*)?')
APPLET = re.compile(r'/(usr/)?s?bin/[^/]+')
# The upgrade of BusyBox runs the script of its package, which adds the system account klogd. This is
# the reviewed observation of CI run 51295535132, repeated by the owner in a separate container. It
# is a fixed reference: it is never made from an image that is checked. Another base image, package
# revision or file content is refused and needs a new review.
# One value depends on the clock: adduser writes the day of the build into the new line of /etc/shadow.
# 'day' is the day of the observation; expected_accounts() explains how another day is checked.
REFERENCE = {
    'base': ('node:26.15.1-alpine3.25', 'sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33'),
    'platform': 'linux/amd64',
    'system': ('alpine-release', '3.25.1-r0'),
    'diffIds': [
        'sha256:192ef72f2d77ba1ab2ecf129e48326122398b53a3b67f8b5301e97c807a02eb3',
        'sha256:d931432ffed1eed79f93209c0bd5f5558e9f2166e766ec62c6903b0dbc31cafd',
        'sha256:35c37da18b187e42ce28bdbb82efbf1bfe812115545da5bd479b851b4ddd9bab',
    ],
    'packages': {
        'before': {
            'alpine-baselayout-data': ('3.8.0-r0', '83e56390c6f4cc5b6dedbe3f5b3692a251f7adda'),
            'busybox': ('1.38.0-r9', '071cc2f73a3806b39164a0ec20cc0143a2c71570'),
            'busybox-binsh': ('1.38.0-r9', '4521e08428d375636b2152f5084285521928db0b'),
            'ssl_client': ('1.38.0-r9', '6c74b2455e5effb43542644fb78a1269f38d39d9'),
        },
        'after': {
            'alpine-baselayout-data': ('3.8.0-r0', '83e56390c6f4cc5b6dedbe3f5b3692a251f7adda'),
            'busybox': ('1.38.0-r13', '5ac4d0a4ada869d49931e04c33f9d80aafa2641a'),
            'busybox-binsh': ('1.38.0-r13', '392703ad570e4158d19f32f0b7623ccb84298aeb'),
            'ssl_client': ('1.38.0-r13', '1fa989c73cce50439385edede52e2125a3eac213'),
        },
    },
    'files': {
        '/etc/group': {
            'type': 'file', 'mode': '0o644', 'uid': 0, 'gid': 0,
            'before': ('ceddf0da7d501f51486190fb2a1d44dca4be170f7371abfa6ae221090c1ec4f1', 'a9f5c38b891f5c251d4ab5e8c647487146a2947e'),
            'after': ('01380fa2499d05606a3f789c4ed73f1812b13de4794faf00b4edf6ac30601bd7', 'bbdd0755a0d4117e671c87919b3c77eae0b1be69')},
        '/etc/group-': {
            'type': 'file', 'mode': '0o644', 'uid': 0, 'gid': 0,
            'before': ('86b5f8f657fe6b3ec407b15e6897a8f699633a9241406699c90ca31b7f4ea355', 'b30a64043cf34d2de7088c0a76dc0f5cae375e85'),
            'after': ('2041cae6c144d0fa68c6d718505d7d70f3742a295ff8ad53f4b3f4e51cfc707b', '0e6161fb4136edf008a2d1b8db39244e6cce4fd8')},
        '/etc/passwd': {
            'type': 'file', 'mode': '0o644', 'uid': 0, 'gid': 0,
            'before': ('17dd1d5ea465c04d1318b3e0c8d8bc22ea02527dd7d3a2be7887dd4a804ab519', '37b96afad772733480c87f586a56bc47c2f30ab6'),
            'after': ('4711b95fb18f97dbc05b5f2714c6eb6730c5e2bb9b3221dd220e2f924b5cb6bf', '9d5afe94fb442e21f74691c973946f9c99d31455')},
        '/etc/passwd-': {
            'type': 'file', 'mode': '0o644', 'uid': 0, 'gid': 0,
            'before': ('31a94f06f17bc3b9085fccab1d0fa6ee9e79c4a1e4d91f617fa5de95863be015', 'afe6cba27664032062c7f1cb812783b1ecf6d99b'),
            'after': ('17dd1d5ea465c04d1318b3e0c8d8bc22ea02527dd7d3a2be7887dd4a804ab519', '37b96afad772733480c87f586a56bc47c2f30ab6')},
        '/etc/shadow': {
            'type': 'file', 'mode': '0o640', 'uid': 0, 'gid': 42,
            'before': ('5af4c7539ca1c34845d73d9721bbfb5bc7a5033e3ea732530825216a3ad839c9', '7a98a62beaa6875afd1eef2b50b85514e8abd123'),
            'after': ('0baba898bc9ad9b7fc773c1fc0c3fe4c9e42bd4ee6b39cff4e41a2e979e778ea', '6e8a56c7530a8d1ff7fc02120eb47ddc63c25f06')},
        '/etc/shadow-': {
            'type': 'file', 'mode': '0o640', 'uid': 0, 'gid': 42,
            'before': ('d5992a27f05f380fc5faeb82a3359e2f230fd1d6ea6517b45892b771a2194ddb', 'fdcce813d9a3aa27fffcf07126d2deabf17cb057'),
            'after': ('5af4c7539ca1c34845d73d9721bbfb5bc7a5033e3ea732530825216a3ad839c9', '7a98a62beaa6875afd1eef2b50b85514e8abd123')},
    },
    'account': {'name': 'klogd', 'uid': 100, 'gid': 101, 'comment': 'klogd', 'home': '/dev/null', 'shell': '/sbin/nologin'},
    'day': 20810,
}
ACCOUNT_FILES = tuple(REFERENCE['files'])


class Refused(Exception):
    pass


class Outdated(Refused):
    """Everything about the vulnerability database is in order but its age."""


ERRORS = (Refused, KeyError, IndexError, TypeError, AttributeError, ValueError, OSError, EOFError, tarfile.TarError)


def need(condition, message):
    if not condition:
        raise Refused(message)


def parse(raw, name):
    def pairs(items):
        need(len({k for k, _ in items}) == len(items), f'{name}: duplicate key')
        return dict(items)
    try:
        return json.loads(raw, object_pairs_hook=pairs)
    except ValueError as e:
        raise Refused(f'{name}: missing or malformed: {e}') from None


def load(path):
    try:
        return parse(path.read_bytes(), path.name)
    except OSError as e:
        raise Refused(f'{path.name}: missing or malformed: {e}') from None


def moment(value):
    m = re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)', value) if isinstance(value, str) else None
    need(m, f'invalid time: {value!r}')
    return datetime.datetime.fromisoformat(m[1] + '.' + (m[2] or '0')[:6].ljust(6, '0') + m[3].replace('Z', '+00:00'))


def unique(rows, what):
    """The rows as a set; a repeated one is an error and never silently merged."""
    repeated = [r for r, n in collections.Counter(rows).items() if n > 1]
    need(not repeated, f'duplicate {what}: {repeated[:5]}')
    return set(rows)


# --- the image itself -------------------------------------------------------------------------------

def digest_of(stream):
    h = hashlib.sha256()
    while block := stream.read(1 << 20):
        h.update(block)
    return 'sha256:' + h.hexdigest()


class Archive:
    def __init__(self, path):
        self.tar = tarfile.open(path)
        members = self.tar.getmembers()
        unique([m.name for m in members if not m.isdir()], 'archive entry')
        self.members = {m.name: m for m in members}

    def open(self, name):
        m = self.members.get(name)
        need(m is not None and m.isfile(), 'missing in the archive: ' + name)
        return self.tar.extractfile(m)

    def blob(self, descriptor):
        """A stream on the content that the descriptor names, after checking its digest and size."""
        digest = descriptor['digest']
        need(SHA.fullmatch(digest), f'unexpected digest: {digest}')
        name = 'blobs/sha256/' + digest[7:]
        need(digest_of(self.open(name)) == digest, 'content differs from its digest: ' + digest)
        need(self.members[name].size == descriptor['size'], 'content differs from its size: ' + digest)
        return self.open(name)


def follow(archive):
    """index.json -> (index ->) manifest -> configuration and layers. Exactly one runnable image."""
    chain, found = [], []

    def visit(descriptor, parents):
        platform = descriptor.get('platform') or {}
        if descriptor.get('annotations', {}).get('vnd.docker.reference.type') == 'attestation-manifest' or platform.get('os') == 'unknown':
            return  # build attestations are no image
        document = parse(archive.blob(descriptor).read(), 'manifest')
        if 'manifests' in document:
            for child in document['manifests']:
                visit(child, [*parents, descriptor['digest']])
        else:
            found.append((document, descriptor['digest'], [*parents, descriptor['digest']]))
    index = parse(archive.open('index.json').read(), 'index.json')
    for descriptor in index['manifests']:
        visit(descriptor, [])
    need(len(found) == 1, f'one image expected in the archive, found {len(found)}')
    manifest, digest, chain = found[0]
    return manifest, digest, chain


def filesystem(layers, diff_ids):
    """The files that a container sees: path -> [type, mode, uid, gid, content, sha1, attributes]."""
    entries, texts = {}, {}
    wanted = {*APK_DATABASE, WORLD, *ACCOUNT_FILES}

    def drop(path, keep=()):
        for name in [n for n in entries if (n == path or n.startswith(path.rstrip('/') + '/')) and n not in keep]:
            del entries[name]
            texts.pop(name, None)

    for stream, diff_id in zip(layers, diff_ids, strict=True):
        packed = stream.read(2) == b'\x1f\x8b'
        stream.seek(0)
        need(digest_of(gzip.open(stream) if packed else stream) == diff_id, 'layer differs from the image configuration: ' + diff_id)
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode='r:*') as tar:
            members = []
            for m in tar.getmembers():
                path = posixpath.normpath('/' + m.name)
                need('..' not in m.name.split('/'), 'unsafe path in a layer: ' + m.name)
                members.append((path, m))
            # An account file has one meaning only: no second entry in the same layer and no second name.
            unique([path for path, _ in members if path in ACCOUNT_FILES], 'account file in a layer')
            for path, m in members:
                need(not m.islnk() or not {path, posixpath.normpath('/' + m.linkname)} & {*ACCOUNT_FILES}, 'hard link to an account file: ' + path)
            for path, m in members:  # removals concern the layers below only
                parent, name = posixpath.split(path)
                if name == '.wh..wh..opq':
                    drop(parent, keep=(parent,))
                elif name.startswith('.wh.'):
                    drop(posixpath.join(parent, name[4:]))
            for path, m in members:
                if posixpath.basename(path).startswith('.wh.'):
                    continue
                if path in entries and not (m.isdir() and entries[path][0] == 'dir'):
                    drop(path)
                attributes = {k: hashlib.sha256(v.encode('utf-8', 'surrogateescape')).hexdigest() for k, v in sorted(m.pax_headers.items()) if k.startswith('SCHILY.xattr.')}
                kind, content, sha1 = None, '', ''
                if m.isdir():
                    kind = 'dir'
                elif m.issym():
                    kind, content = 'link', m.linkname
                elif m.islnk():
                    target = posixpath.normpath('/' + m.linkname)
                    need(entries.get(target, [''])[0] == 'file', 'hard link without its file: ' + path)
                    entries[path] = list(entries[target])
                    if target in texts:
                        texts[path] = texts[target]
                    continue
                elif m.isfile():
                    data = tar.extractfile(m).read()
                    kind, content, sha1 = 'file', hashlib.sha256(data).hexdigest(), hashlib.sha1(data).hexdigest()
                    if path in wanted or posixpath.basename(path) == 'package.json':
                        texts[path] = data
                else:
                    kind, content = 'special', f'{m.type!r} {m.devmajor}:{m.devminor}'
                entries[path] = [kind, oct(m.mode & 0o7777), m.uid, m.gid, content, sha1, attributes]
    return entries, texts


def q1(value, what):
    need(value.startswith('Q1'), f'unknown checksum of {what}: {value[:4]}')
    digest = base64.b64decode(value[2:], validate=True).hex()
    need(len(digest) == 40, 'invalid checksum of ' + what)
    return digest


def apk_database(raw):
    """name -> version, sha1 and files of every installed package."""
    packages = {}
    for block in raw.decode().strip().split('\n\n'):
        fields, files, folder, path = {}, {}, '', None
        for line in block.split('\n'):
            key, _, value = line.partition(':')
            if key == 'F':
                folder = value
            elif key == 'R':
                path = posixpath.join('/', folder, value)
                need(path not in files, 'duplicate file in the package database: ' + path)
                files[path] = None
            elif key == 'Z':
                files[path] = value
            elif key in ('C', 'P', 'V'):
                need(key not in fields, f'duplicate field {key} in the package database')
                fields[key] = value
        need(set(fields) == set('CPV'), 'incomplete entry in the package database')
        name = fields['P']
        need(name not in packages, 'duplicate package in the package database: ' + name)
        packages[name] = {'version': fields['V'], 'sha1': q1(fields['C'], name), 'files': files}
    return packages


def node_packages(texts):
    """Every package.json with a name and a version, wherever it is: what a scanner must report."""
    rows = []
    for path, raw in sorted(texts.items()):
        if posixpath.basename(path) == 'package.json':
            try:
                document = json.loads(raw)
            except ValueError:
                continue
            if isinstance(document, dict) and all(isinstance(document.get(k), str) and document[k] for k in ('name', 'version')):
                rows.append([document['name'], document['version'], path])
    return rows


def image(path, inspect, metadata, now=None):
    local, build = load(inspect), load(metadata)
    need(isinstance(local, list) and len(local) == 1, 'one inspected image expected')
    local = local[0]
    archive = Archive(path)
    manifest, digest, chain = follow(archive)
    descriptor = manifest['config']
    config = parse(archive.blob(descriptor).read(), 'image configuration')
    need((config['os'], config['architecture']) == ('linux', 'amd64') == (local['Os'], local['Architecture']), 'linux/amd64 expected')
    # The older list in the same archive must describe the same image: the scanner reads that one.
    listed = parse(archive.open('manifest.json').read(), 'manifest.json')
    need(len(listed) == 1, 'one image expected in the archive')
    blobs = ['blobs/sha256/' + layer['digest'][7:] for layer in manifest['layers']]
    need(listed[0]['Config'] == 'blobs/sha256/' + descriptor['digest'][7:] and listed[0]['Layers'] == blobs, 'the two manifests of the archive differ')
    diff_ids = config['rootfs']['diff_ids']
    need(diff_ids and len(diff_ids) == len(blobs), 'layers differ from the image configuration')
    need(diff_ids == local['RootFS']['Layers'], 'the archive is not the inspected image')
    known = {descriptor['digest'], *chain}
    need(local['Id'] in known, 'the local image ID is not in the archive')
    # The build names the image it made: the same configuration or manifest.
    built = {k: build.get('containerimage.' + k) for k in ('digest', 'config.digest')}
    need(built['digest'] in known and built['config.digest'] in (None, descriptor['digest']), f'the build made another image: {built}')
    entries, texts = filesystem([archive.blob(layer) for layer in manifest['layers']], diff_ids)
    databases = [p for p in APK_DATABASE if p in texts]
    need(databases, 'no package database in the image')
    need(len({texts[p] for p in databases}) == 1, 'two different package databases in the image')
    identity = {'imageId': descriptor['digest'], 'localId': local['Id'], 'manifestDigest': digest, 'digestChain': chain, 'buildDigest': built['digest'], 'diffIds': diff_ids,
                'layers': [layer['digest'] for layer in manifest['layers']], 'platform': 'linux/amd64', 'size': local['Size']}
    packages = {'apk': apk_database(texts[databases[0]]), 'node': node_packages(texts), 'world': sorted(texts.get(WORLD, b'').decode().split())}
    return identity, packages, entries


# --- the scan ---------------------------------------------------------------------------------------

def installed(directory):
    """name -> (version, SHA-1): the layers of the image and apk in the running image must agree."""
    rows = [re.fullmatch(r'(\S+)-(\d[^-\s]*-r\d+)', line) for line in (directory / 'apk.txt').read_text().splitlines()]
    need(len(rows) > 5 and all(rows), 'package list of the image is missing or unreadable')
    unique([m[1] for m in rows], 'package')
    versions = {m[1]: m[2] for m in rows}
    lines = [line.split(' ') for line in (directory / 'apk-hashes.txt').read_text().splitlines()]
    unique([name for name, _, _ in lines], 'package in the package database')
    hashes = {}
    for name, version, value in lines:
        need(versions.get(name) == version, 'package database differs from apk: ' + name)
        hashes[name] = q1(value, name)
    need(set(hashes) == set(versions), 'package database is incomplete')
    packages = {name: (version, hashes[name]) for name, version in versions.items()}
    stored = {name: (p['version'], p['sha1']) for name, p in load(directory / 'packages.json')['apk'].items()}
    need(stored == packages, 'the layers of the image have other packages than the running image')
    return packages


def corrected(version):
    m = re.fullmatch(r'(\d+)\.(\d+)\.(\d+)-r(\d+)', version)
    return bool(m) and tuple(map(int, m.groups())) >= CORRECTED


def current_database(database, started, now):
    """Built before it was loaded, loaded by this run, and at most 96 hours old."""
    need(isinstance(database, dict) and database.get('Version') == 2, 'vulnerability database is missing or has another format')
    updated, downloaded, following = (moment(database.get(k)) for k in ('UpdatedAt', 'DownloadedAt', 'NextUpdate'))
    need(updated <= now and downloaded <= now, 'vulnerability database has a time in the future')
    need(updated <= downloaded, 'vulnerability database was loaded before it was built')
    need(updated < following <= updated + datetime.timedelta(days=7), 'vulnerability database has an inconsistent next update')
    need(downloaded >= started, 'vulnerability database is not from this run')
    if now - updated > DATABASE_AGE:
        raise Outdated('vulnerability database is not current: older than 96 hours')
    return downloaded


def report_packages(report, image_):
    """All packages of the report by group; every group once, every package once, every layer known."""
    results = report.get('Results')
    need(isinstance(results, list) and results and all(isinstance(r, dict) for r in results), 'empty report')
    unique([(r.get('Class'), r.get('Type'), r.get('Target')) for r in results], 'result group')
    systems = [r for r in results if r.get('Class') == 'os-pkgs' and r.get('Type') == 'alpine']
    need(len(systems) == 1, 'operating system packages were not scanned')
    groups = collections.defaultdict(list)
    for r in results:
        rows = r.get('Packages')
        need(rows is None or isinstance(rows, list), 'unreadable packages')
        for p in rows or []:
            layer = (p.get('Layer') or {}).get('DiffID')
            need(layer in image_['diffIds'], f"package from an unknown layer: {p.get('Name')}")
            key = (p['Name'], p['Version'], str(p.get('Digest', '')).removeprefix('sha1:')) if r is systems[0] else (p['Name'], p['Version'], '/' + str(p.get('FilePath', '')).lstrip('/'))
            groups[(r.get('Class'), r.get('Type'))].append((key, p['Identifier']['PURL'], layer))
    return results, groups


def bill_packages(sbom, image_, system):
    groups, systems = collections.defaultdict(list), []
    unique([c['bom-ref'] for c in sbom['components']], 'component reference')
    for c in sbom['components']:
        if c.get('type') == 'operating-system':
            systems.append((c.get('name'), c.get('version')))
            continue
        properties = collections.defaultdict(list)
        for p in c.get('properties', []):
            properties[p['name'].removeprefix(PROPERTY)].append(p['value'])
        kind, name = properties['PkgType'], '/'.join(filter(None, (c.get('group'), c['name'])))
        need(c.get('type') == 'library' and len(kind) == 1, f'unplanned component: {c.get("type")} {name}')
        need(len(properties['LayerDiffID']) == 1 and properties['LayerDiffID'][0] in image_['diffIds'], 'component from an unknown layer: ' + name)
        if kind[0] == 'alpine':
            sha1 = [h['content'] for h in c.get('hashes', []) if h['alg'] == 'SHA-1']
            need(len(sha1) == 1, 'component without its hash: ' + name)
            group, key = ('os-pkgs', 'alpine'), (name, c['version'], sha1[0])
        else:
            need(len(properties['FilePath']) == 1, 'component without its path: ' + name)
            group, key = ('lang-pkgs', kind[0]), (name, c['version'], '/' + properties['FilePath'][0].lstrip('/'))
        groups[group].append((key, c['purl'], properties['LayerDiffID'][0]))
    need(systems == [(system['Family'], system['Name'])], f'bill of materials has another system: {systems}')
    return groups


def verify(raw, directory, scanner_file, record=False, now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc)
    identity, scanner = load(directory / 'identity.json'), load(scanner_file)
    report, sbom, packages = load(raw), load(directory / 'sbom.cdx.json'), installed(directory)
    node = [tuple(row) for row in load(directory / 'packages.json')['node']]
    need(SHA.fullmatch(identity['imageId']) and identity['diffIds'], 'image identity')
    archive = (directory / 'archive.sha256').read_text().strip()
    need(re.fullmatch(r'[0-9a-f]{64}', archive), 'the scanned archive is not recorded')

    # The scanner and its database.
    need(scanner.get('version') == TRIVY and re.fullmatch(r'[0-9a-f]{64}', scanner.get('sha256', '')), 'another scanner')
    started = moment(scanner.get('startedAt'))
    need(started <= now, 'the scan started in the future')
    downloaded = current_database(scanner.get('database'), started, now)

    def fresh(value, what):
        # Whole seconds: the bill of materials has no fractions.
        need(downloaded.replace(microsecond=0) <= moment(value) <= now, what + ' is not from this run')

    # The report: this image, complete, nothing suppressed.
    need(isinstance(report, dict) and report.get('SchemaVersion') == 2 and report.get('ArtifactType') == 'container_image'
         and (report.get('Trivy') or {}).get('Version') == TRIVY, 'not a report of the reviewed scanner')
    fresh(report.get('CreatedAt'), 'scan')
    meta = report.get('Metadata') or {}
    need(meta.get('ImageID') == identity['imageId'] and meta.get('DiffIDs') == identity['diffIds'], 'report of another image')
    need(meta.get('Layers') is None or [x.get('DiffID') for x in meta['Layers']] == identity['diffIds'], 'report with other layers')
    system = meta.get('OS') or {}
    need(system.get('Family') == 'alpine' and re.fullmatch(r'3\.25\.\d+', str(system.get('Name'))) and not system.get('EOSL'),
         f'unexpected or unsupported system: {system}')
    need('ModifiedFindings' not in json.dumps(report), 'the report has suppressed findings')
    results, scanned = report_packages(report, identity)

    # The bill of materials: the same image.
    need(isinstance(sbom, dict) and sbom.get('bomFormat') == 'CycloneDX' and isinstance(sbom.get('components'), list), 'not a CycloneDX document')
    fresh(sbom['metadata'].get('timestamp'), 'bill of materials')
    need([(t.get('name'), t.get('version')) for t in sbom['metadata']['tools']['components']] == [('trivy', TRIVY)], 'bill of materials of another scanner')
    properties = collections.defaultdict(list)
    for p in sbom['metadata']['component'].get('properties', []):
        properties[p['name'].removeprefix(PROPERTY)].append(p['value'])
    need(sorted(properties['DiffID']) == sorted(identity['diffIds']), 'bill of materials of another image')
    need(properties['ImageID'] == [identity['imageId']], f"bill of materials without the image ID of this image: {properties['ImageID']}")
    billed = bill_packages(sbom, identity, system)

    # Three independent lists, group by group: the image, the report and the bill of materials.
    actual = {('os-pkgs', 'alpine'): unique([(n, v, h) for n, (v, h) in packages.items()], 'package')}
    if node:
        actual[('lang-pkgs', 'node-pkg')] = unique(node, 'package file')
    for name, groups in (('scanned packages', scanned), ('bill of materials', billed)):
        for group in sorted({*actual, *groups}):
            rows = unique([key for key, _, _ in groups.get(group, [])], f'package in the {name}')
            difference = sorted(rows ^ actual.get(group, set()))
            need(not difference, f'{name} differ{"s" if name[0] == "b" else ""} from the packages in the image: unplanned or missing in {group[1]}: {difference[:5]}')
    need({g: sorted(rows) for g, rows in scanned.items()} == {g: sorted(rows) for g, rows in billed.items()}, 'report and bill of materials name a package or its layer differently')

    findings = []
    for r in results:
        need(not any(r.get(k) for k in ('Secrets', 'Misconfigurations', 'Licenses')), 'unexpected result class')
        rows = r.get('Vulnerabilities')
        need(rows is None or isinstance(rows, list), 'unreadable findings')
        present = {(p['Name'], p['Version']) for p in r.get('Packages') or []}
        for v in rows or []:
            need(isinstance(v, dict) and v.get('VulnerabilityID') and v.get('PkgName'), 'unreadable finding')
            need(not record or (v['PkgName'], v.get('InstalledVersion')) in present, f"finding for a package that is not in the image: {v['PkgName']}")
            findings.append({'id': v['VulnerabilityID'], 'severity': str(v.get('Severity') or 'UNKNOWN'), 'package': v['PkgName'],
                             'installed': v.get('InstalledVersion'), 'fixed': v.get('FixedVersion'), 'target': r.get('Target')})

    counts = collections.Counter({s: 0 for s in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')})
    counts.update(f['severity'] for f in findings)
    meta.pop('ImageConfig', None)  # environment and history are not needed; no finding or package is removed
    exported = json.dumps(report, indent=1, sort_keys=True) + '\n'
    (directory / 'trivy.json').write_text(exported)
    digest = lambda data: hashlib.sha256(data).hexdigest()
    summary = {'image': {k: identity[k] for k in ('imageId', 'localId', 'manifestDigest', 'buildDigest', 'platform')}, 'imageId': identity['imageId'], 'scannedAt': report['CreatedAt'], 'system': system,
               'sha256': {'archive': archive, 'identity.json': digest((directory / 'identity.json').read_bytes()), 'packages.json': digest((directory / 'packages.json').read_bytes()),
                          'raw report': digest(raw.read_bytes()), 'trivy.json': digest(exported.encode()), 'sbom.cdx.json': digest((directory / 'sbom.cdx.json').read_bytes()), 'scanner.json': digest(scanner_file.read_bytes())},
               'scanner': scanner, 'systemPackages': len(packages), 'otherPackages': len(node), 'findings': len(findings), 'severities': dict(counts),
               'distinct': sorted({f['id'] for f in findings}), 'list': findings, 'accepted': False}
    try:
        if not record:
            need(not findings, f'{len(findings)} findings: ' + ', '.join(f"{f['id']} {f['severity']} {f['package']}" for f in findings[:20]))
            need(all(name in packages and corrected(packages[name][0]) for name in FAMILY), 'BusyBox packages are not the corrected ones')
            need(not node, f'unplanned components: {node[:5]}')
            need(not sbom.get('vulnerabilities'), 'the bill of materials has findings')
            summary['accepted'] = True
    finally:
        (directory / 'summary.json').write_text(json.dumps(summary, indent=1) + '\n')
    return summary


# --- the account files ------------------------------------------------------------------------------

def records(raw, fields, what):
    """name -> fields of a passwd, group or shadow file. Messages never show the content of a line."""
    text = raw.decode('ascii')
    need(text.endswith('\n'), what + ': last line is incomplete')
    rows = [line.split(':') for line in text[:-1].split('\n')]
    need(all(len(row) == fields and re.fullmatch(r'[a-z_][a-z0-9_-]*', row[0]) for row in rows), what + ': unreadable line')
    unique([row[0] for row in rows], 'name in ' + what)
    return {row[0]: row for row in rows}


def accounts(before, after, day):
    """What the change of the six files means, read from their bytes and not from a digest.

    before, after: path -> bytes. day: the day of the build as adduser writes it. Returns the result
    without any line and without any password field.
    """
    expected = REFERENCE['account']
    name, lines = expected['name'], {}
    for side, files in (('before', before), ('after', after)):
        need(set(files) == set(ACCOUNT_FILES), 'account files are missing or unplanned')
        for path, raw in files.items():
            lines[side, path] = records(raw, {'passwd': 7, 'group': 4, 'shadow': 9}[posixpath.basename(path).rstrip('-')], f'{path} {side}')

    # The active files: every line as it was, in the same order, and one more at the end.
    added = {}
    for path in ('/etc/passwd', '/etc/group', '/etc/shadow'):
        old, new = lines['before', path], lines['after', path]
        need(name not in old, f'{path}: {name} is not new')
        need(list(new.values())[:-1] == list(old.values()) and list(new)[-1] == name, f'{path}: an existing account changed, or {name} is not the only new one')
        added[path] = new[name]
    users, groups, secrets = (lines['after', '/etc/' + x] for x in ('passwd', 'group', 'shadow'))
    need(list(users) == list(secrets), 'passwd and shadow have different accounts')
    need(all(re.fullmatch(r'0|[1-9][0-9]*', n) for row in (*users.values(), *groups.values()) for n in row[2:4 if len(row) == 7 else 3]), 'unreadable user or group ID')
    unique([row[2] for row in users.values()], 'user ID')
    unique([row[2] for row in groups.values()], 'group ID')

    # The new account: a locked system account without a shell, a home or other rights.
    _, password, uid, gid, comment, home, shell = added['/etc/passwd']
    _, group_password, group_id, members = added['/etc/group']
    need(100 <= int(uid) <= 999 and 100 <= int(gid) <= 999, f'{name} has no ID of a system account')
    need(group_id == gid and [n for n, row in users.items() if row[3] == gid] == [name], f'{name} has no group of its own')
    need(password == 'x' and group_password == 'x', f'{name} has a password field outside shadow')
    need(shell == '/sbin/nologin', f'{name} has a shell')
    need(added['/etc/shadow'][1] == '!', f'{name} is not locked')
    need(members == name and [n for n, row in groups.items() if name in row[3].split(',')] == [name], f'{name} or its group has another membership')
    need((int(uid), int(gid), comment, home, shell) == tuple(expected[k] for k in ('uid', 'gid', 'comment', 'home', 'shell')), f'{name} is not the reviewed account')
    need(added['/etc/shadow'][2:] == [str(day), '0', '99999', '7', '', '', ''], f'{name} has other times in shadow than the day of the build')

    # root and node, which runs the service. That their lines are unchanged was checked above.
    need(users['root'][2:4] == ['0', '0'] and [n for n, row in users.items() if row[2] == '0'] == ['root'], 'root is not the only account with user ID 0')
    need(users['node'][2:4] == ['1000', '1000'] and groups['node'][1:] == ['x', '1000', 'node'], 'node has another identity')
    need([n for n, row in groups.items() if 'node' in row[3].split(',')] == ['node'], 'node has another membership')
    need(all(secrets[n][1] in ('*', '!') for n in secrets), 'an account has a usable password')

    # The backups: adduser and addgroup keep the file as it was before their last change.
    need(after['/etc/passwd-'] == before['/etc/passwd'] and after['/etc/shadow-'] == before['/etc/shadow'], 'a backup is not the previous file')
    need(after['/etc/group-'] == before['/etc/group'] + f'{name}:x:{gid}:\n'.encode(), '/etc/group- is not the state between the two changes')
    for path in ('/etc/passwd-', '/etc/shadow-'):
        old, new = (list(lines[side, path].values()) for side in ('before', 'after'))
        need(new[:-1] == old and new[-1][0] == 'node', path + ': unplanned change')
    old, new = (dict(lines[side, '/etc/group-']) for side in ('before', 'after'))
    need(new.pop(name, None) and list(old) == list(new) and [n for n in old if old[n] != new[n]] == ['node']
         and old['node'][:3] == new['node'][:3] and (old['node'][3], new['node'][3]) == ('', 'node'), '/etc/group-: unplanned change')
    return {'added': {'name': name, 'uid': int(uid), 'gid': int(gid), 'home': home, 'shell': shell, 'interactive': False, 'locked': True, 'usablePassword': False, 'memberOf': [name]},
            'unchanged': {'accounts': len(users) - 1, 'groups': len(groups) - 1, 'root': '0:0', 'node': '1000:1000'},
            'backups': {'/etc/passwd-': 'previous /etc/passwd', '/etc/shadow-': 'previous /etc/shadow', '/etc/group-': f'previous /etc/group with the group {name} before its member was added'}}


def stored(path, directory):
    """The account files in an archive that is proven to be the image of the directory."""
    identity, build = load(directory / 'identity.json'), load(directory / 'build-metadata.json')
    archive = Archive(path)
    manifest, digest, chain = follow(archive)
    config = parse(archive.blob(manifest['config']).read(), 'image configuration')
    need((manifest['config']['digest'], digest, chain, config['rootfs']['diff_ids']) == tuple(identity[k] for k in ('imageId', 'manifestDigest', 'digestChain', 'diffIds')), 'archive of another image')
    need(build['containerimage.digest'] == identity['buildDigest'] and identity['buildDigest'] in (manifest['config']['digest'], *chain), 'build metadata of another image')
    entries, texts = filesystem([archive.blob(layer) for layer in manifest['layers']], identity['diffIds'])
    need(entries == contents(directory), 'files.json is not from this image')
    run = config.get('config') or {}
    return {p: texts[p] for p in ACCOUNT_FILES if p in texts}, {k: run.get(k) for k in ('User', 'Entrypoint', 'Cmd')}, identity, build['buildx.build.provenance']


def reviewed_base(identity, provenance, packages, side):
    """The image has the reviewed base, by the layers it consists of and by the record of its build."""
    tag, digest = REFERENCE['base']
    need(identity['platform'] == REFERENCE['platform'] and identity['diffIds'][:len(REFERENCE['diffIds'])] == REFERENCE['diffIds'], 'the account files were reviewed for another base image')
    materials = [(urllib.parse.unquote(m['uri']), m['digest']) for m in provenance['materials']]
    need(materials == [(f"pkg:docker/{tag.replace(':', '@')}?digest={digest}&platform={REFERENCE['platform']}", {'sha256': digest[7:]})], 'the build used another base image')
    need(packages[REFERENCE['system'][0]][0] == REFERENCE['system'][1], 'the account files were reviewed for another version of Alpine')
    for name, value in REFERENCE['packages'][side].items():
        need(packages.get(name) == value, 'the account files were reviewed for another package: ' + name)


def build_days(provenance):
    """The days (UTC, counted from 1970) on which the build ran, according to BuildKit: one, or two at midnight."""
    start, end = (moment(provenance['metadata'][k]) for k in ('buildStartedOn', 'buildFinishedOn'))
    need(datetime.timedelta(0) <= end - start < datetime.timedelta(hours=12), 'impossible time of the build')
    return range(int(start.timestamp()) // 86400, int(end.timestamp()) // 86400 + 1)


def expected_accounts(before, days):
    """path -> (entry before, entry after): the only accepted transition.

    Eleven of the twelve contents are fixed. The new line of /etc/shadow has the day of the build. It
    is not taken from the image: the reviewed file and the day that BuildKit recorded give the content,
    and the same calculation with the day of the review must give the reviewed digest.
    """
    def shadow(day):
        data = before['/etc/shadow'] + f"{REFERENCE['account']['name']}:!:{day}:0:99999:7:::\n".encode()
        return hashlib.sha256(data).hexdigest(), hashlib.sha1(data).hexdigest()
    result = {}
    for path, f in REFERENCE['files'].items():
        entry = lambda digests: [f['type'], f['mode'], f['uid'], f['gid'], *digests, {}]
        result[path] = [entry(f['before']), [entry(f['after'])]]
    raw = before.get('/etc/shadow', b'')
    if hashlib.sha256(raw).hexdigest() == REFERENCE['files']['/etc/shadow']['before'][0]:
        need(shadow(REFERENCE['day']) == REFERENCE['files']['/etc/shadow']['after'], 'the reference of /etc/shadow is inconsistent')
        result['/etc/shadow'][1] = [[*result['/etc/shadow'][1][0][:4], *shadow(day), {}] for day in days]
    return result


# --- the comparison ---------------------------------------------------------------------------------

def contents(directory):
    rows = load(directory / 'files.json')
    need(len(rows) > 10, 'file list is missing')
    return rows


def resolve(entries, path):
    """The real place of a path whose directories may be links (/bin -> usr/bin)."""
    done, rest = '/', [x for x in path.split('/') if x]
    for _ in range(100):
        if not rest:
            return done
        step = posixpath.join(done, rest.pop(0))
        if rest and entries.get(step, [''])[0] == 'link':
            rest, done = [x for x in posixpath.normpath(posixpath.join(done, entries[step][4])).split('/') if x] + rest, '/'
        else:
            done = step
    raise Refused('links without an end: ' + path)


def intact(entries, packages):
    """The files of the corrected packages have the content that apk recorded for them."""
    checked = 0
    for name in FAMILY:
        for path, checksum in packages[name]['files'].items():
            path = resolve(entries, path)
            need(path in entries, f'{name}: missing file {path}')
            if checksum and entries[path][0] == 'file':
                need(entries[path][5] == q1(checksum, path), f'{name}: changed file {path}')
                checked += 1
    need(checked, 'no file of the corrected packages could be checked')
    return checked


def compare(base, new, again, archives):
    a, b, c = (installed(d) for d in (base, new, again))
    changed = {n: [a.get(n, (None,))[0], b.get(n, (None,))[0]] for n in sorted(a.keys() | b.keys()) if a.get(n) != b.get(n)}
    need(set(changed) == set(FAMILY) and all(all(v) for v in changed.values()), f'other packages changed: {changed}')
    need(b == c, 'two builds have different packages')
    pa, pb, pc = (load(d / 'packages.json') for d in (base, new, again))
    pins = {f'{n}={b[n][0]}' for n in FAMILY}
    need(set(pb['world']) - set(pa['world']) == pins and set(pa['world']) - set(pb['world']) <= set(FAMILY) and pb['world'] == pc['world'], 'other requested packages')
    versions = [load(d / 'versions.json') for d in (base, new, again)]
    need(versions[0] == versions[1] == versions[2], 'Node.js or a bundled library changed')
    fa, fb, fc = (contents(d) for d in (base, new, again))
    for name in ('/app/service.mjs', '/app/sbom.mjs', '/usr/local/bin/node'):
        need(name in fa and fa[name] == fb.get(name) == fc.get(name), 'changed file: ' + name)

    # The account files, from the bytes in the layers of the three images.
    raw, runs, bound, provenances = zip(*(stored(archives / (d.name + '.tar'), d) for d in (base, new, again)), strict=True)
    for identity, provenance, packages, side in zip(bound, provenances, (a, b, c), ('before', 'after', 'after'), strict=True):
        reviewed_base(identity, provenance, packages, side)
    need(runs[0] == runs[1] == runs[2] and runs[0]['User'] == 'node', 'the images start another program or user')
    planned = [expected_accounts(raw[0], build_days(p)) for p in provenances[1:]]

    # Every other difference between the baseline and the corrected image needs a documented reason.
    owned = {side: {resolve(f, path) for n in FAMILY for path in p['apk'][n]['files']} for side, p, f in (('before', pa, fa), ('after', pb, fb))}
    reasons, unplanned = collections.defaultdict(list), []

    def reason(path, before, after):
        if after is None and NPM.fullmatch(path):
            return 'npm removed'
        if path == WORLD and before and after and before[:4] == after[:4]:
            return 'package pins'
        if path in ACCOUNT_FILES:  # exactly the reviewed contents; nothing else is a reason for these six
            return 'account klogd of the BusyBox package' if before == planned[0][path][0] and after in planned[0][path][1] else None
        if APK_RECORDS.fullmatch(path) and (before is None or after is None or before[:4] == after[:4]):
            return 'records of apk'
        if before is None or after is None:
            if path in owned['after' if before is None else 'before']:
                return 'files of the corrected packages'
            side = fa if after is None else fb
            if side[path][0] == 'link' and APPLET.fullmatch(path) and \
                    resolve(side, posixpath.join(posixpath.dirname(path), side[path][4])) == resolve(side, '/bin/busybox'):
                return 'BusyBox commands'
        # A changed file keeps its type, mode, owner and attributes.
        elif path in owned['before'] & owned['after'] and before[:4] == after[:4] and before[6] == after[6]:
            return 'files of the corrected packages'
        return None
    for path in sorted(fa.keys() | fb.keys()):
        before, after = fa.get(path), fb.get(path)
        if before != after:
            why = reason(path, before, after)
            change = 'added' if before is None else 'removed' if after is None else 'changed'
            (reasons[why] if why else unplanned).append(f'{change} {path}')
    need(not unplanned, f'{len(unplanned)} unplanned differences: {unplanned[:50]}')
    need(reasons['npm removed'] and not [n for n in fb if '/node_modules/' in n], 'npm must be in the baseline and in no corrected image')
    checked = intact(fb, pb['apk'])
    rebuilt = sorted(n for n in fb.keys() | fc.keys() if fb.get(n) != fc.get(n))
    need(all(APK_RECORDS.fullmatch(n) and n in fb and n in fc and fb[n][:4] == fc[n][:4] for n in rebuilt), f'two builds differ: {rebuilt[:10]}')
    for f, expected in ((fb, planned[0]), (fc, planned[1])):
        need(all(fa.get(p) == expected[p][0] and f.get(p) in expected[p][1] for p in ACCOUNT_FILES), 'the account files did not change as reviewed')
    observed = []
    for i, f in ((1, fb), (2, fc)):
        need(all(hashlib.sha256(raw[j][p]).hexdigest() == g[p][4] for j, g in ((0, fa), (i, f)) for p in ACCOUNT_FILES), 'the checked account files are not those of the image')
        day = next(day for day in build_days(provenances[i]) if f['/etc/shadow'] in expected_accounts(raw[0], [day])['/etc/shadow'][1])
        observed.append(accounts(raw[0], raw[i], day) | {'dayOfBuild': str(datetime.date(1970, 1, 1) + datetime.timedelta(day))})
        owner = REFERENCE['account']
        need(not [p for p, e in f.items() if e[2] == owner['uid'] or e[3] == owner['gid']], f"files belong to {owner['name']}")
    need(observed[0] == observed[1], 'two builds have different accounts')
    first, second = load(base / 'runtime.json'), load(new / 'runtime.json')
    need(first and all(second.get(k) == v for k, v in first.items()), 'the images behave differently')
    ids = {k: load(d / 'identity.json') for k, d in (('baseline', base), ('corrected', new), ('rebuilt', again))}
    transition = {'reference': hashlib.sha256(json.dumps(REFERENCE, sort_keys=True).encode()).hexdigest(), 'base': '@'.join(REFERENCE['base']),
                  'files': {p: {'before': fa[p][4], 'corrected': fb[p][4], 'rebuilt': fc[p][4], 'equalToReviewed': fb[p][4] == REFERENCE['files'][p]['after'][0]} for p in ACCOUNT_FILES}, **observed[0]}
    return {'accepted': True, 'accountTransition': transition, 'images': {k: v['imageId'] for k, v in ids.items()}, 'packages': changed, 'versions': versions[1], 'npmRemoved': len(reasons.pop('npm removed')), 'differences': dict(reasons),
            'checkedPackageFiles': checked, 'differencesBetweenTwoBuilds': rebuilt, 'sizes': {k: v['size'] for k, v in ids.items()},
            'sameBehaviour': sorted(first), 'onlyCorrected': sorted(set(second) - set(first))}


def main(args):
    if args[:1] == ['image'] and len(args) == 5:
        directory = Path(args[4])
        for name, value in zip(('identity.json', 'packages.json', 'files.json'), image(*map(Path, args[1:4])), strict=True):
            (directory / name).write_text(json.dumps(value, indent=1, sort_keys=True) + '\n')
    elif args[:1] == ['verify'] and (len(args) == 4 or args[4:] == ['--record-findings']):
        s = verify(Path(args[1]), Path(args[2]), Path(args[3]), len(args) == 5)
        print('PASS: zero findings' if s['accepted'] else 'RECORDED:', json.dumps({k: s[k] for k in ('imageId', 'scannedAt', 'systemPackages', 'otherPackages', 'severities', 'distinct')}))
    elif args[:1] == ['compare'] and len(args) == 6:
        try:
            result = compare(*map(Path, args[1:5]))
        except ERRORS as e:  # the refusal is evidence too
            Path(args[5]).write_text(json.dumps({'accepted': False, 'refused': f'{type(e).__name__}: {e}'}, indent=1) + '\n')
            raise
        Path(args[5]).write_text(json.dumps(result, indent=1) + '\n')
        print('PASS: only the planned differences', json.dumps({k: result[k] for k in ('packages', 'npmRemoved', 'differences', 'differencesBetweenTwoBuilds', 'sizes')}))
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except ERRORS as e:
        sys.exit(f'REFUSED: {type(e).__name__}: {e}')
