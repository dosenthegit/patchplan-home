"""Patchplan Home release gate. Exit 0 only if a package set may be released.

  Release (called by scripts/production-pipeline.py approve, which also verifies GitHub and the registry live):
    python3 -I scripts/release-gate.py <packages-dir> --pubkey <release-key> --dockerfile Dockerfile \\
        --evidence <evidence-dir> --git-commit <40-hex commit>

  Signing check (staging images, inside docker build; never a release approval):
    python3 -I scripts/release-gate.py <packages-dir> --pubkey <release-key> --scope signing

  Extended validation (optional lab results on real machines; never a release approval):
    ... --scope extended --evidence <evidence-dir> --evidence-pubkey <acceptance-key>

Checks (release scope runs 1-7; signing scope runs 1-3; extended scope has its own evidence in 5):
  1. Release set (K-06): RELEASE-STATUS is SIGNED; RELEASE-INDEX.json is canonical, signed by the
     pinned release key and lists exactly the complete artifact set of
     packaging/release-contents.json (no duplicates, no case collisions, no other files);
     every distributed file matches its size and SHA-256; SHA256SUMS, INSTALL-SHA256SUMS and
     RELEASE-TRUST.txt agree with the index; no unexpected file in the directory.
  2. Packages: every ZIP extracts safely, is signed by the pinned key, is for the target in its
     name, has the index version and component versions of package.json, and contains exactly
     the required files of its platform.
  3. Launchers embed the pinned release key.
  4. Dockerfile: only the syntax this repository uses; every external image is pinned by a full
     sha256 digest and every stage reference names an earlier stage. Anything else is refused.
  5. Release evidence (verify_release_evidence()): one manifest that the release workflow made and
     GitHub attested. Every mandatory test of release/ci-contract.json with its number of cases,
     the risk plan calculated again, the server image bound commit -> Dockerfile -> build ->
     image -> scan (verify_server_image()), the signed packages with a real agent, and no finding
     of any severity in either image. No exception is possible.
  6. The gate runs from a clean checkout of exactly --git-commit.
  7. Published packages are immutable: release/published-packages.json, including every earlier
     version of that file, has no other content for this package version and no higher one.

It never signs anything and never needs a private key. Synthetic test evidence is always refused.
A file alone never proves an attestation: only the live verification in production-pipeline.py does.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIGEST = re.compile(r'@sha256:[a-f0-9]{64}$')
HEX64 = re.compile(r'[a-f0-9]{64}')
COMMIT = re.compile(r'[a-f0-9]{40}')
STAMP = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z')


def load_verifier():
    path = ROOT / 'packaging/release_verify.py'
    return runpy.run_path(str(path if path.exists() else Path('packaging/release_verify.py')))


# --- 1-3: release set ---------------------------------------------------------------------------
def verify_release_set(d, public, V, check):
    """Returns (index_version, index_raw, entries) after checking the complete release directory."""
    status = (d / 'RELEASE-STATUS').read_text().strip() if (d / 'RELEASE-STATUS').exists() else 'MISSING'
    check(status == 'SIGNED', 'RELEASE-STATUS is ' + status + ', not SIGNED')
    contents = V['RELEASE_CONTENTS']
    raw, entries, version = b'', {}, None
    try:
        raw = (d / 'RELEASE-INDEX.json').read_bytes()
        index, entries = V['verify_index'](raw, (d / 'RELEASE-INDEX.sig').read_bytes(), public, complete='exact')
        version = index['version']
    except (OSError, ValueError) as exc:
        check(False, 'Release index: ' + str(exc))
    present = sorted(p.name for p in d.iterdir())
    lower = [n.lower() for n in present]
    check(len(set(lower)) == len(lower), 'File names collide on a case-insensitive file system')
    allowed = set(contents['metadata']) | set(entries)
    unexpected = sorted(set(present) - allowed)
    check(not unexpected, 'Unexpected files in the release directory: ' + ', '.join(unexpected))
    missing = sorted(allowed - set(present))
    check(not missing, 'Missing release files: ' + ', '.join(missing))
    for name, e in entries.items():
        path = d / name
        check(path.is_file() and not path.is_symlink() and path.stat().st_size == e['size']
              and hashlib.sha256(path.read_bytes()).hexdigest() == e['sha256'], 'Distributed file differs from the index: ' + name)
    if version:
        packages = {n for n in entries if n.endswith('.zip')}
        launchers = set(entries) - packages
        for listing, names in (('SHA256SUMS', sorted(packages)), ('INSTALL-SHA256SUMS', sorted(launchers))):
            try:
                lines = (d / listing).read_text().splitlines()
            except OSError:
                lines = []
            check(sorted(lines) == sorted(entries[n]['sha256'] + '  ' + n for n in names), listing + ' does not match the signed index')
        try:
            sheet = (d / 'RELEASE-TRUST.txt').read_text()
        except OSError:
            sheet = ''
        check('Release key ID: ' + V['key_id'](public) in sheet and ('Release public key (Ed25519, base64): ' + V['base64'].b64encode(public).decode()) in sheet,
              'RELEASE-TRUST.txt does not name the pinned release key')
        for name, e in entries.items():
            check(re.search(r'SHA256 +' + e['sha256'] + '  ' + re.escape(name) + '$', sheet, re.M), 'RELEASE-TRUST.txt lacks the hash of ' + name)
    return version, raw, entries


def verify_packages(d, public, V, version, entries, check):
    info = json.loads((ROOT / 'package.json').read_text())
    comp = info['components']
    base = Path(tempfile.mkdtemp(prefix='release-gate-', dir=os.path.expanduser('~')))
    try:
        for name in sorted(entries):
            if not name.endswith('.zip'):
                continue
            target = re.fullmatch(r'patchplan-home-([0-9.]+)-((?:linux|windows)-(?:amd64|arm64))\.zip', name)
            if not check(target and target.group(1) == version, 'Unexpected package name: ' + name):
                continue
            try:
                stage = V['extract_zip'](str(d / name), str(base / name))
                m = V['verify_release_dir'](stage, public, target.group(2), 'install')
                check(m['version'] == version == info['agentVersion'], 'Package version differs from the index and package.json: ' + name)
                agent = comp['windows' if m['platform'] == 'windows' else 'linux']
                check(m['components'] == {'agent': agent, 'guard': comp['guard'], 'api': comp['api']}, 'Package component versions differ: ' + name)
                listed = sorted(f['name'] for f in m['files'])
                check(listed == V['required_package_files'](target.group(2)), 'Package does not contain exactly the required files: ' + name)
            except (OSError, ValueError) as exc:
                check(False, name + ': ' + str(exc))
    finally:
        shutil.rmtree(base, ignore_errors=True)


def verify_launchers(d, pubkey, entries, check):
    for name in entries:
        if name.endswith('-linux-install.py'):
            check(f"RELEASE_PUBLIC_KEY = '{pubkey}'" in (d / name).read_text(), 'Linux launcher does not embed the pinned key')
        if name.endswith('-windows-install.ps1'):
            check(f"$ReleasePublicKey='{pubkey}'" in (d / name).read_text(), 'Windows launcher does not embed the pinned key')


# --- 4: Dockerfile ------------------------------------------------------------------------------
# The release Dockerfile uses a small, fixed part of the Dockerfile language. Everything else is
# refused, so an image reference cannot hide in syntax that this gate does not read. BuildKit's own
# record of the resolved base images is compared with the same digests in verify_server_image.
PINNED = re.compile(r'[a-z0-9][a-z0-9._/:-]*@sha256:[a-f0-9]{64}')
STAGE = re.compile(r'[a-z][a-z0-9-]*')
PACKAGE_STAGE = 'packages-${PATCHPLAN_PACKAGES}'  # the only variable in an image reference
PACKAGE_MODES = ('build', 'prebuilt')
PLAIN = ('ARG', 'ENV', 'WORKDIR', 'USER', 'EXPOSE', 'CMD', 'HEALTHCHECK')


def check_dockerfile(text):
    """Return (failures, external image references) for the release Dockerfile (K-03, K-12)."""
    failures, externals, stages = [], set(), []
    lines, logical = [], ''
    for number, line in enumerate(text.split('\n'), 1):
        if re.match(r'#\s*(syntax|escape|check)\s*=', line, re.I) or re.search(r'[^\x20-\x7e]', line):
            failures.append(f'line {number}: parser directives, tabs and non-ASCII text are not allowed')
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        if re.search(r'\\[ ]+$', line):
            failures.append(f'line {number}: space after a line continuation')
        if line.endswith('\\'):
            logical += line[:-1] + ' '
            continue
        lines.append((number, logical + line))
        logical = ''
    if logical:
        failures.append('unterminated line continuation')
    for number, line in lines:
        keyword, _, rest = line.partition(' ')
        rest = rest.strip()
        if '<<' in rest:
            failures.append(f'line {number}: heredoc syntax is not allowed')
        elif keyword == 'FROM':
            m = re.fullmatch(r'(\S+)(?: AS (\S+))?', rest)
            if not m or m.group(2) and (not STAGE.fullmatch(m.group(2)) or m.group(2) in stages):
                failures.append(f'line {number}: unreadable FROM or stage name: {rest}')
                continue
            ref = m.group(1)
            if ref == PACKAGE_STAGE:
                if not {'packages-' + mode for mode in PACKAGE_MODES} <= set(stages):
                    failures.append(f'line {number}: package stages must be defined before they are selected')
            elif PINNED.fullmatch(ref):
                externals.add(ref)
            elif ref != 'scratch' and ref not in stages:
                failures.append(f'line {number}: external image not pinned by a full sha256 digest: {ref}')
            stages.append(m.group(2) or '')
        elif keyword == 'ARG' and rest.startswith('PATCHPLAN_PACKAGES') and rest not in ('PATCHPLAN_PACKAGES', 'PATCHPLAN_PACKAGES=build'):
            failures.append(f'line {number}: unexpected package mode default: {rest}')
        elif not stages and keyword != 'ARG':
            failures.append(f'line {number}: {keyword} before the first FROM')
        elif keyword == 'RUN':
            if rest.startswith(('-', '[')):
                failures.append(f'line {number}: RUN options and JSON form are not allowed')
        elif keyword == 'COPY':
            m = re.fullmatch(r'(?:--from=(\S+) )?(?:--chown=\d+:\d+ )?([^-\[\s]\S*(?: [^-\s]\S*)+)', rest)
            if not m:
                failures.append(f'line {number}: unreadable COPY: {rest[:60]}')
            elif m.group(1) and m.group(1) not in stages[:-1]:
                failures.append(f'line {number}: COPY --from is not an earlier stage: {m.group(1)}')
            elif re.search(r'://|@', m.group(2)):
                failures.append(f'line {number}: COPY from a remote source is not allowed')
        elif keyword not in PLAIN:
            failures.append(f'line {number}: instruction is not allowed: {keyword[:40]}')
    if not stages:
        failures.append('Dockerfile has no FROM')
    return failures, sorted(externals)


# --- 5: evidence --------------------------------------------------------------------------------
def _parse_time(value):
    if not isinstance(value, str) or not STAMP.fullmatch(value):
        raise ValueError('timestamp must be RFC 3339 UTC (…Z)')
    return datetime.datetime.fromisoformat(value.replace('Z', '+00:00'))


def observation_header(commit, platform, test, index_sha, candidate, artifacts):
    """First lines of the log of a native test. They name exactly what was tested.

    Written by scripts/acceptance-evidence.py before the test output, so nothing that a test prints
    can stand in for them."""
    return (f'COMMIT {commit}\nPLATFORM {platform}\nTEST {test}\nRELEASE-INDEX {index_sha}\nCANDIDATE {candidate}\n'
            + ''.join(f"ARTIFACT {a['name']} {a['sha256']}\n" for a in sorted(artifacts, key=lambda a: a['name'])))


def guest_line(os, version, arch):
    """What the tested machine said about itself. The lab reads it from the guest after every start."""
    return f'GUEST {os} | {version} | {arch}'


def observed_guest(log, platform):
    """(os, version, architecture) in the log of a native test. ValueError unless it names exactly one
    machine type, and one that the requirement for this platform allows."""
    rows = {line for line in log.decode('utf-8', 'replace').splitlines() if line.startswith('GUEST ')}
    m = re.fullmatch(r'GUEST ([^|]+) \| ([^|]+) \| ([^| ]+)', rows.pop()) if len(rows) == 1 else None
    if not m:
        raise ValueError('the log does not name one tested operating system, version and architecture (GUEST line)')
    if m[1] != platform['os'] or not re.fullmatch(platform['osVersion'], m[2]) or m[3] != platform['arch']:
        raise ValueError(f"tested on {m[1]} {m[2]} {m[3]}, not on {platform['os']} ({platform['osVersion']}) {platform['arch']}")
    return m[1], m[2], m[3]


def candidate_digest(directory):
    """Manifest digest that the server-image document approves; that document is verified on its own."""
    try:
        doc = json.loads((directory / 'server-image.json').read_bytes())
        digest = doc['image']['manifestDigest']
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return digest if full_digest(digest) else None


def verify_evidence(directory, evidence_public, release_public, V, expected, entries, index_raw, external_images, check, now=None):
    """Verify one signed evidence document per required platform. expected: versions and commit."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    req = json.loads((ROOT / 'release/acceptance-requirements.json').read_text())
    check(req.get('schema') == 'patchplan-home-acceptance-requirements-v2', 'Unknown acceptance requirements schema')
    if not check(V['key_id'](evidence_public) != V['key_id'](release_public),
                 'The acceptance key must differ from the release signing key (separate trust roles)'):
        return []
    index_sha = hashlib.sha256(index_raw).hexdigest()
    candidate = candidate_digest(directory)
    check(candidate, 'Evidence names no approved candidate image (server-image document)')
    approved = []
    documents = sorted(p.name for p in directory.glob('*.json'))
    known = {p['id'] for p in req['platforms']}
    for name in documents:
        check(name[:-5] in known, 'Evidence for an unknown platform: ' + name)
    for platform in req['platforms']:
        pid = platform['id']
        where = 'Evidence ' + pid
        path, sig = directory / (pid + '.json'), directory / (pid + '.json.sig')
        if not check(path.is_file() and sig.is_file(), where + ': missing document or signature'):
            continue
        raw = path.read_bytes()
        try:
            doc = V['strict_canonical'](raw)
            signature = V['parse_signature'](sig.read_bytes())
        except ValueError as exc:
            check(False, where + ': ' + str(exc))
            continue
        if not check(V['ed25519_verify'](evidence_public, raw, signature),
                     where + ': signature is not from the pinned acceptance key (no established chain of trust)'):
            continue
        if isinstance(doc, dict) and doc.get('schema') in req.get('obsoleteEvidenceSchemas', []):
            check(False, where + ': obsolete evidence schema ' + str(doc['schema']) + ' is not accepted; record it again as '
                  + req['evidenceSchema'] + ' (K-13: Dockerfile, build, image and scan binding)')
            continue
        fields = {'schema', 'synthetic', 'product', 'edition', 'release', 'source', 'environment', 'platform', 'build',
                  'image', 'scan', 'startedAt', 'finishedAt', 'artifacts', 'tests'}
        if not check(isinstance(doc, dict) and set(doc) == fields, where + ': unexpected or missing fields'):
            continue
        check(doc['schema'] == req['evidenceSchema'] and doc['product'] == 'patchplan-home' and doc['edition'] == 'home', where + ': not Home acceptance evidence')
        check(doc['synthetic'] is False, where + ': synthetic test fixture evidence can never be release acceptance')
        rel = doc['release']
        binding = {'serverVersion': expected['serverVersion'], 'agentVersion': expected['agentVersion'],
                   'guardVersion': expected['guardVersion'], 'apiVersion': expected['apiVersion'],
                   'gitCommit': expected['gitCommit'], 'releaseIndexSha256': index_sha,
                   'dockerfileSha256': expected['dockerfileSha256'], 'candidateManifestDigest': candidate}
        check(isinstance(rel, dict) and rel == binding, where + ': evidence is for another release, commit, Dockerfile or release index')
        src = doc['source']
        ok_src = isinstance(src, dict) and set(src) == {'kind', 'id', 'url', 'operator', 'attestation'} and src['kind'] in req['sourceKinds'] \
            and isinstance(src['id'], str) and 3 <= len(src['id']) <= 200 and isinstance(src['operator'], str) and src['operator'].strip()
        if check(ok_src, where + ': invalid source'):
            if src['kind'] == 'ci':
                att = src['attestation']
                ok_att = isinstance(src['url'], str) and src['url'].startswith('https://') and isinstance(att, dict) \
                    and set(att) == {'type', 'file', 'sha256'} and isinstance(att['file'], str) and re.fullmatch(r'attestations/[A-Za-z0-9._-]+', att['file'])
                if check(ok_att, where + ': CI evidence needs an https run URL and an attestation (a CI identifier alone proves nothing)'):
                    f = directory / att['file']
                    check(f.is_file() and not f.is_symlink() and hashlib.sha256(f.read_bytes()).hexdigest() == att['sha256'],
                          where + ': attestation bundle missing or altered')
            else:
                check(src['attestation'] is None and (src['url'] is None or (isinstance(src['url'], str) and src['url'].startswith('https://'))),
                      where + ': invalid manual source')
        env = doc['environment']
        check(isinstance(env, dict) and set(env) == {'builder', 'tools'} and isinstance(env['builder'], str) and env['builder'].strip()
              and isinstance(env['tools'], dict) and env['tools'] and all(isinstance(k, str) and isinstance(v, str) and v for k, v in env['tools'].items()),
              where + ': build environment and tool versions required')
        plat = doc['platform']
        if check(isinstance(plat, dict) and set(plat) == {'id', 'os', 'osVersion', 'arch', 'kind'}, where + ': invalid platform'):
            check(plat['id'] == pid and plat['os'] == platform['os'] and isinstance(plat['osVersion'], str)
                  and re.fullmatch(platform['osVersion'], plat['osVersion']) and plat['arch'] == platform['arch'],
                  where + ': platform, OS version or architecture does not match the requirement')
            check(plat['kind'] in req['familyKinds'][platform['family']],
                  where + ': ' + str(plat['kind']) + ' is not an acceptable environment (cross-compilation, mocks and chroot are not native)')
        try:
            start, end = _parse_time(doc['startedAt']), _parse_time(doc['finishedAt'])
            check(start <= end <= now + datetime.timedelta(minutes=5), where + ': implausible test period')
        except ValueError as exc:
            check(False, where + ': ' + str(exc))
            start = end = None
        arts = doc['artifacts']
        ok_arts = check(isinstance(arts, list) and all(isinstance(a, dict) and set(a) == {'name', 'sha256'} and all(isinstance(v, str) for v in a.values()) for a in arts), where + ': invalid artifacts')
        if ok_arts:
            names = [a['name'] for a in arts]
            check(len(names) == len(set(names)), where + ': duplicate artifact')
            for a in arts:
                check(a['name'] in entries and a['sha256'] == entries[a['name']]['sha256'], where + ': artifact hash does not match the release: ' + str(a['name']))
            for need in platform['artifacts']:
                kind, _, value = need.partition(':')
                wanted = [n for n in entries if (kind == 'package' and n.endswith('-' + value + '.zip'))
                          or (kind == 'launcher' and n.endswith('-' + value + '-install.' + ('py' if value == 'linux' else 'ps1')))]
                check(len(wanted) == 1 and wanted[0] in names, where + ': tested artifact missing: ' + need)
        bound_images = []
        if platform['family'] == 'server':
            bound_images = verify_server_image(doc, directory, where, dict(expected, releaseIndexSha256=index_sha), external_images, req['serverImage'], V, check, now) or [None]
            if bound_images != [None]:
                approved.append((doc['image']['ref'], doc['image']['manifestDigest'], doc['image']['imageId']))
        else:
            check(doc['build'] is None and doc['image'] is None and doc['scan'] is None, where + ': build, image and scan belong to server-image evidence')
        tests = doc['tests']
        if not check(isinstance(tests, list) and tests, where + ': no test results'):
            continue
        ids = [t.get('id') if isinstance(t, dict) else None for t in tests]
        check(len(ids) == len(set(ids)), where + ': duplicate test identifiers')
        check(sorted(set(ids) - set(platform['tests']), key=str) == [], where + ': unknown test identifiers ' + ', '.join(map(str, sorted(set(ids) - set(platform['tests']), key=str))))
        for test_id in platform['tests']:
            check(test_id in ids, where + ': mandatory test missing: ' + test_id)
        for t in tests:
            if not check(isinstance(t, dict) and set(t) == {'id', 'result', 'log', 'logSha256', 'startedAt', 'finishedAt'}, where + ': invalid test entry'):
                continue
            label = where + ' / ' + str(t['id'])
            check(t['result'] in req['results'], label + ': unknown result')
            check(t['result'] == 'PASS', label + ': ' + str(t['result']) + ' is not acceptance')
            try:
                ts, te = _parse_time(t['startedAt']), _parse_time(t['finishedAt'])
                check(start is not None and start <= ts <= te <= end, label + ': test time outside the evidence period')
            except ValueError as exc:
                check(False, label + ': ' + str(exc))
            log = t['log']
            if check(isinstance(log, str) and re.fullmatch(r'logs/' + re.escape(pid) + r'/[A-Za-z0-9._-]+\.log', log), label + ': invalid log path'):
                f = directory / log
                data = f.read_bytes() if f.is_file() and not f.is_symlink() else b''
                check(data and hashlib.sha256(data).hexdigest() == t['logSha256'], label + ': log missing or altered')
                check(binding['gitCommit'].encode() in data and ('TEST ' + str(t['id'])).encode() in data and b'RESULT PASS' in data,
                      label + ': log is not bound to this commit and test (header and RESULT line required)')
                if platform['family'] != 'server':
                    # The release that was tested, also for reused evidence: its own commit, index and
                    # candidate, and artifacts that are byte-identical to the ones being released.
                    wanted = observation_header(binding['gitCommit'], pid, t['id'], binding['releaseIndexSha256'],
                                                binding['candidateManifestDigest'], arts if ok_arts else [])
                    check(data.startswith(wanted.encode()) and data.endswith(b'\nRESULT PASS\n'),
                          label + ': the observation names other packages, another release index or another candidate')
                    try:
                        check(observed_guest(data, platform) == (plat.get('os'), plat.get('osVersion'), plat.get('arch')),
                              label + ': the document names another operating system, version or architecture than the machine reported')
                    except (ValueError, AttributeError) as exc:
                        check(False, label + ': ' + str(exc))
                if bound_images:
                    lines = set(data.decode('utf-8', 'replace').splitlines())
                    check(any(isinstance(i, str) and 'IMAGE ' + i in lines for i in bound_images),
                          label + ': log is not bound to this image (IMAGE <manifest or index digest> line required; '
                                  'evidence from another build is not accepted)')
    return approved


SHA256_REF = re.compile(r'sha256:[a-f0-9]{64}')
MANIFEST_TYPES = {'application/vnd.oci.image.manifest.v1+json', 'application/vnd.docker.distribution.manifest.v2+json'}
INDEX_TYPES = {'application/vnd.oci.image.index.v1+json', 'application/vnd.docker.distribution.manifest.list.v2+json'}
CONFIG_TYPES = {'application/vnd.oci.image.config.v1+json', 'application/vnd.docker.container.image.v1+json'}
OCI_INDEX = 'application/vnd.oci.image.index.v1+json'
CONFIG_VERIFICATION_FILE = 'image/config-verification.json'
CONFIG_VERIFICATION_METHOD = 'registry-raw-config-and-local-manifest-pull'


def strict_json(raw):
    # Reject duplicate names rather than interpreting ambiguous digest declarations.
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('Duplicate JSON object member in image evidence')
            result[key] = value
        return result
    def reject_constant(_):
        raise ValueError('Invalid JSON constant in image evidence')
    return json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)


def full_digest(value):
    return isinstance(value, str) and SHA256_REF.fullmatch(value) is not None


def descriptor_valid(desc, media_types):
    return (isinstance(desc, dict) and isinstance(desc.get('mediaType'), str)
            and desc['mediaType'] in media_types and full_digest(desc.get('digest'))
            and type(desc.get('size')) is int and desc['size'] > 0)


def image_binding(meta, manifest_raw, index_raw, image):
    """Verify original bytes and Buildx metadata; return config descriptor and binding mode.

    An absent config field is permitted ONLY for a verified OCI index with its
    BuildKit attestation descriptor(s) linked to the selected platform manifest.
    This is a provisional binding until a verified config/pull receipt and scan
    are checked. Present malformed or mismatched values are never a fallback.
    """
    def need(ok, message):
        if not ok:
            raise ValueError(message)
    def digest(raw):
        return 'sha256:' + hashlib.sha256(raw).hexdigest()
    manifest_digest, index_digest, image_id = (image[k] for k in ('manifestDigest', 'indexDigest', 'imageId'))
    need(all(full_digest(d) for d in (manifest_digest, image_id)) and
         (index_digest is None or full_digest(index_digest)), 'image digests must be full sha256 digests')
    need(len({manifest_digest, image_id, index_digest} - {None}) == (3 if index_digest else 2),
         'OCI manifest digest, index digest and local image ID must be distinct values')
    need(isinstance(meta, dict), 'build metadata is not a JSON object')
    need(digest(manifest_raw) == manifest_digest, 'OCI image manifest missing or altered')
    manifest = strict_json(manifest_raw)
    need(isinstance(manifest, dict) and manifest.get('schemaVersion') == 2 and
         manifest.get('mediaType') in MANIFEST_TYPES and descriptor_valid(manifest.get('config'), CONFIG_TYPES)
         and manifest['config']['digest'] == image_id, 'the image manifest does not reference this image ID (config digest) or has an invalid config descriptor')
    config = manifest['config']
    top = manifest
    top_raw = manifest_raw
    entries = []
    if index_digest is not None:
        need(index_raw is not None and digest(index_raw) == index_digest, 'OCI image index missing or altered')
        top = strict_json(index_raw)
        top_raw = index_raw
        os_, arch = image['platform'].split('/')
        valid_index = (isinstance(top, dict) and top.get('schemaVersion') == 2 and
                       top.get('mediaType') in INDEX_TYPES and isinstance(top.get('manifests'), list))
        need(valid_index, 'invalid OCI image index')
        entries = top['manifests']
        need(all(descriptor_valid(m, MANIFEST_TYPES) and isinstance(m.get('platform'), dict) for m in entries),
             'invalid OCI image index manifest descriptor')
        choices = [m for m in entries if m['platform'].get('os') == os_ and m['platform'].get('architecture') == arch]
        need(len(choices) == 1 and choices[0]['digest'] == manifest_digest,
             'the image index does not list exactly this manifest for ' + image['platform'])
        need(choices[0]['size'] == len(manifest_raw) and choices[0]['mediaType'] == manifest['mediaType'],
             'OCI index selected manifest descriptor size or media type differs')
    else:
        need(index_raw is None, 'index file without index digest')
    need(meta.get('containerimage.digest') == (index_digest or manifest_digest),
         'build metadata names another image (containerimage.digest)')
    descriptor = meta.get('containerimage.descriptor')
    if 'containerimage.descriptor' in meta:
        need(descriptor_valid(descriptor, INDEX_TYPES | MANIFEST_TYPES) and
             descriptor['digest'] == (index_digest or manifest_digest) and descriptor['mediaType'] == top['mediaType']
             and descriptor['size'] == len(top_raw), 'Buildx output descriptor does not match verified bytes')
    if 'containerimage.config.digest' in meta:
        need(meta['containerimage.config.digest'] == image_id,
             'build metadata names another image ID (containerimage.config.digest)')
        return config, 'metadata'
    need(index_digest is not None and top['mediaType'] == OCI_INDEX and 'containerimage.descriptor' in meta,
         'missing Buildx config digest requires a verified OCI index and output descriptor')
    # An index produced by the single-platform provenance build may have other
    # entries ONLY for BuildKit attestations referencing the selected manifest.
    # This verifies the structural link, not the attestation signature; the
    # normal provenance and signed evidence/GitHub attestation gates still run.
    others = [m for m in entries if m['digest'] != manifest_digest]
    need(len(others) >= 1 and len({m['digest'] for m in entries}) == len(entries),
         'missing Buildx config digest requires distinct linked attestation manifests')
    for m in others:
        ann = m.get('annotations')
        need(m['platform'].get('os') == 'unknown' and m['platform'].get('architecture') == 'unknown'
             and isinstance(ann, dict) and ann.get('vnd.docker.reference.type') == 'attestation-manifest'
             and ann.get('vnd.docker.reference.digest') == manifest_digest,
             'missing Buildx config digest requires a linked BuildKit attestation for the selected manifest')
    prov = meta.get('buildx.build.provenance')
    need(isinstance(prov, dict) and (isinstance(prov.get('invocation'), dict) or
         isinstance(prov.get('buildDefinition'), dict)), 'missing Buildx config digest requires BuildKit provenance')
    return config, 'verified-index'


def config_receipt(image, commit, config_size, local_id):
    return {'schemaVersion': 1, 'method': CONFIG_VERIFICATION_METHOD, 'commit': commit,
            'ref': image['ref'].split('@')[0] + '@' + image['manifestDigest'],
            'indexDigest': image['indexDigest'], 'manifestDigest': image['manifestDigest'],
            'imageId': image['imageId'], 'platform': image['platform'], 'configSize': config_size,
            'localId': local_id}


def verify_config_receipt(receipt, image, commit, config_size):
    # Containerd image stores can report the exact platform manifest as .Id.
    # Never substitute that value for the OCI config digest. The raw registry
    # config must separately have been hashed; the local ID can identify either.
    return (isinstance(receipt, dict) and type(receipt.get('schemaVersion')) is int
            and type(receipt.get('configSize')) is int and receipt.get('localId') in
            (image['imageId'], image['manifestDigest']) and
            receipt == config_receipt(image, commit, config_size, receipt['localId']))
EVIDENCE_FILE = re.compile(r'(build|scan|image)/[A-Za-z0-9._-]+')


def _evidence_file(directory, ref, where, what, check):
    """A file referenced by {file, sha256} inside the evidence directory, or None."""
    if not check(isinstance(ref, dict) and set(ref) == {'file', 'sha256'} and isinstance(ref['file'], str)
                 and EVIDENCE_FILE.fullmatch(ref['file']) and isinstance(ref['sha256'], str) and HEX64.fullmatch(ref['sha256']),
                 where + ': invalid reference to the ' + what):
        return None
    f = directory / ref['file']
    data = f.read_bytes() if f.is_file() and not f.is_symlink() else None
    if not check(bool(data) and hashlib.sha256(data).hexdigest() == ref['sha256'], where + ': ' + what + ' missing or altered'):
        return None
    return data


def _json(data, where, what, check):
    try:
        value = strict_json(data)
    except (ValueError, UnicodeDecodeError):
        value = None
    check(isinstance(value, dict), where + ': ' + what + ' is not a JSON object')
    return value if isinstance(value, dict) else None


def _provenance(meta):
    """Normalise BuildKit provenance from buildx --metadata-file (SLSA v0.2 or v1 shape)."""
    prov = meta.get('buildx.build.provenance')
    if not isinstance(prov, dict):
        return None
    bk = 'https://mobyproject.org/buildkit@v1#metadata'
    if isinstance(prov.get('buildDefinition'), dict):  # SLSA v1
        ext = prov['buildDefinition'].get('externalParameters') or {}
        request = ext.get('request') or {}
        deps = prov['buildDefinition'].get('resolvedDependencies') or []
        run_meta = ((prov.get('runDetails') or {}).get('metadata') or {}).get(bk) or {}
        internal = prov['buildDefinition'].get('internalParameters') or {}
        return {'entry': (ext.get('configSource') or {}).get('path'), 'args': request.get('args'), 'locals': request.get('locals'),
                'materials': deps, 'vcs': (run_meta.get('vcs') or internal.get('vcs') or {})}
    invocation = prov.get('invocation') or {}
    params = invocation.get('parameters') or {}
    return {'entry': (invocation.get('configSource') or {}).get('entryPoint'), 'args': params.get('args'), 'locals': params.get('locals'),
            'materials': prov.get('materials'), 'vcs': ((prov.get('metadata') or {}).get(bk) or {}).get('vcs') or {}}


# Diagnostic vocabulary only, NOT an allowlist for a build. Unknown names can
# themselves contain private data (paths, domains, tokens or personal names).
# Only fixed public BuildKit/Buildx option labels may be printed. Keep the
# acceptance policy independently defined in acceptance-requirements.json.
_PUBLIC_FRONTEND_DIAGNOSTIC_NAMES = frozenset({
    'frontend', 'frontend.caps', 'sharedkey:localdir:release-input', 'requestid', 'image-resolve-mode',
    'force-network-mode', 'network', 'network-mode', 'security-mode',
    'multi-platform', 'cache-imports', 'cache-from', 'cache-to',
    'contextkey', 'dockerfilekey', 'local-sessionid', 'local:context',
    'local:dockerfile', 'local:release-input', 'build-context',
    'platform', 'target', 'filename', 'source', 'cmdline', 'no-cache',
    'no-cache-filter', 'pull', 'resolve-mode', 'hostname', 'add-hosts',
    'extra-hosts', 'shm-size', 'ulimit', 'cgroup-parent', 'build-arg',
    'buildinfo', 'buildinfo-attrs', 'buildinfo:attrs', 'source-policy',
    'policy', 'policy-attrs', 'policy-config', 'attest:provenance',
    'attest:sbom', 'provenance', 'sbom', 'vcs:localdir', 'vcs:revision',
    'vcs:source', 'vcs:dirty', 'source-date-epoch', 'epoch',
    'export-cache', 'exporter', 'exporter-attrs', 'exporter-type',
    'cache', 'cache-id', 'label', 'labels', 'annotation', 'annotations',
    'frontend.attrs', 'frontend.inputs', 'frontend.opt', 'frontend.name',
    'build-platform', 'target-platform', 'dockerfile-inline',
    'context-subdir', 'context-subpath', 'context-subdirectory',
    'source-map', 'source-maps', 'context', 'dockerfile', 'local',
    'buildkit', 'buildkit.version', 'buildkit-mount-cache-id',
})


# Buildx passes the named-context forwarding capability and associates a local
# directory's basename with its 8-byte randomly generated builder node ID.
# The production checkout stages the signed files in a directory whose
# basename equals the single permitted context name. These are not new
# unconstrained allowlist entries. Reject every other capability/value/key.
_NAMED_INPUT_CAPS = 'moby.buildkit.frontend.contexts+forward'
_NAMED_INPUT_SHARED_KEY = 'sharedkey:localdir:release-input'
_NAMED_INPUT_OPTIONS = ('frontend.caps', _NAMED_INPUT_SHARED_KEY)


def named_input_option_states(args):
    """Only fixed labels and match states; never reveal supplied values."""
    args = args if isinstance(args, dict) else {}
    caps = args.get('frontend.caps')
    shared = args.get(_NAMED_INPUT_SHARED_KEY)
    context = args.get('context:release-input') == 'local:release-input'
    pair = all(k in args for k in _NAMED_INPUT_OPTIONS)
    valid = {
        'frontend.caps': isinstance(caps, str) and caps == _NAMED_INPUT_CAPS,
        _NAMED_INPUT_SHARED_KEY: isinstance(shared, str)
            and re.fullmatch(r'release-input:[0-9a-f]{16}', shared) is not None,
    }
    # Keep both absent compatible with the original metadata shape. If one is
    # present, require the pair, exact capability, exact basename/ID grammar
    # and correct local context. Local-mount inventory, source commit, package
    # index hash and image/scan bindings remain mandatory in the full gate.
    accepted = bool(context and pair and all(valid.values()))
    return {k: ('absent' if k not in args else
                'accepted' if accepted else
                'invalid-value' if not valid[k] else 'invalid-binding')
            for k in _NAMED_INPUT_OPTIONS}


def unexpected_frontend_parameters(args, policy):
    """The same strict classification is used by diagnostics and the gate."""
    states = named_input_option_states(args)
    return sorted(k for k in args
                  if (states[k] != 'accepted' if k in states else
                      not k.startswith(('build-arg:', 'context:', 'input:', 'input-metadata:'))
                      and k not in policy['allowedFrontendParameters']))


def frontend_parameter_diagnostic(args, policy):
    """Bounded, names-only projection. No values or arbitrary keys leave it."""
    if not isinstance(args, dict):
        return {'argumentsPresent': False, 'unexpectedCount': None,
                'unexpectedPublicNames': [], 'withheldCount': None,
                'namedInputOptions': named_input_option_states(args)}
    unexpected = unexpected_frontend_parameters(args, policy)
    public = sorted(set(unexpected) & _PUBLIC_FRONTEND_DIAGNOSTIC_NAMES)[:32]
    return {'argumentsPresent': True, 'unexpectedCount': len(unexpected),
            'unexpectedPublicNames': public, 'withheldCount': len(unexpected) - len(public),
            'namedInputOptions': named_input_option_states(args)}


def _report_time(value):
    if not isinstance(value, str):
        raise ValueError('scan report has no CreatedAt')
    m = re.fullmatch(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})', value)
    if not m:
        raise ValueError('scan report CreatedAt is not RFC 3339')
    frac = (m.group(2) or '')[:7]
    return datetime.datetime.fromisoformat(m.group(1) + frac + ('+00:00' if m.group(3) == 'Z' else m.group(3)))


def verify_scan_exceptions(exceptions, policy, check, now, basis):
    """Signed waivers name their exact finding, scan, approver and validity period; expired ones never count.

    basis is (image manifest digest, SHA-256 of the scan report). A waiver for another image or
    another scan is refused: a rebuilt image or a new scan needs a new written decision.
    Returns the covered (CVE, package, installed version, location) findings, or None if any waiver is invalid."""
    fields = {'id', 'package', 'installedVersion', 'location', 'imageDigest', 'scanReportSha256', 'reason', 'approver', 'approvedAt', 'expiresAt'}
    if not check(isinstance(exceptions, list) and all(isinstance(e, dict) and set(e) == fields and all(isinstance(v, str) for v in e.values())
                                                      for e in exceptions),
                 'scan exceptions need id, package, installedVersion, location, imageDigest, scanReportSha256, reason, approver, approvedAt and expiresAt'):
        return None
    ok = True
    for e in exceptions:
        name = 'scan exception ' + e['id'][:40]
        ok = check(re.fullmatch(r'CVE-\d{4}-\d{4,12}', e['id']) and e['package'].strip() and e['installedVersion'].strip()
                   and e['location'].strip() and '*' not in e['package'] + e['installedVersion'] + e['location'],
                   name + ': exact CVE, package, installed version and location required (no general exception)') and ok
        ok = check(all(basis) and (e['imageDigest'], e['scanReportSha256']) == tuple(basis),
                   name + ': approved for another image or another scan report') and ok
        ok = check(len(e['reason'].strip()) >= 20 and len(e['approver'].strip()) >= 3, name + ': written reason and named approver required') and ok
        try:
            approved, expires = _parse_time(e['approvedAt']), _parse_time(e['expiresAt'])
        except ValueError as exc:
            ok = check(False, name + ': ' + str(exc))
            continue
        ok = check(approved <= now + datetime.timedelta(minutes=5) and approved < expires
                   and expires - approved <= datetime.timedelta(days=policy['exceptionMaxDays']),
                   name + ': validity period must start now or earlier and last at most ' + str(policy['exceptionMaxDays']) + ' days') and ok
        ok = check(now < expires, name + ': expired ' + e['expiresAt']) and ok
    listed = [(e['id'], e['package'], e['installedVersion'], e['location']) for e in exceptions]
    ok = check(len(listed) == len(set(listed)), 'duplicate scan exception') and ok
    return listed if ok else None


UNRESOLVED = 'unresolved findings without a written exception: '


def finding_location(result, vulnerability):
    """Where the scanner found the package: its own path, else the scanned target (OS packages)."""
    return str(vulnerability.get('PkgPath') or result.get('Target') or '')


def scan_decision(report, exceptions, policy, now=None, basis=(None, None)):
    """The only CVE decision rule of this repository.

    The candidate workflow, the release gate and the publication preflight all call this function
    with the same policy (serverImage in release/acceptance-requirements.json). No CVE, package or
    base image has a rule of its own. Returns
      errors      - the report or an exception is invalid; never overridable
      unresolved  - blocking (CVE, package, installed version, location) findings without a valid exception
      covered     - blocking findings covered by a valid, unexpired exception
      counts      - all findings by severity (information, nothing is filtered)"""
    errors, wanted = [], policy['scan']

    def check(ok, message):
        if not ok:
            errors.append(message)
        return bool(ok)

    counts = dict.fromkeys(('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'), 0)
    results = report.get('Results') if isinstance(report, dict) else None
    if not check(isinstance(results, list) and bool(results) and all(
            isinstance(r, dict) and all(isinstance(r.get(k), str) and r[k].strip() for k in ('Target', 'Class', 'Type'))
            and (r.get('Packages') is None or isinstance(r['Packages'], list) and all(isinstance(p, dict) for p in r['Packages']))
            and (r.get('Vulnerabilities') is None or isinstance(r['Vulnerabilities'], list) and all(
                isinstance(v, dict) and isinstance(v.get('VulnerabilityID'), str) and bool(v['VulnerabilityID'].strip())
                and v.get('Severity') in counts for v in r['Vulnerabilities'])) for r in results),
                 'missing or malformed scan Results'):
        return dict(errors=errors, unresolved=[], covered=[], counts=counts)
    # Coverage: an empty or partial scan is not a clean scan.
    systems = [r for r in results if r['Class'] == 'os-pkgs']
    check(len(systems) == 1 and systems[0]['Type'] == wanted['osType'] and systems[0].get('Packages'),
          'missing OS package scan result for ' + wanted['osType'])
    for kind in wanted['requiredTypes']:
        check(any(r['Type'] == kind and r.get('Packages') for r in results), 'missing ' + kind + ' package scan result')
    system = (report.get('Metadata') or {}).get('OS') if isinstance(report.get('Metadata'), dict) else None
    check(not (isinstance(system, dict) and system.get('EOSL')), 'the base image distribution is out of security support')
    scanners = [r for r in results if r['Target'] == wanted['scannerTarget'] and r['Type'] == 'gobinary']

    def number(value):
        m = re.fullmatch(r'v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})', value) if isinstance(value, str) else None
        return tuple(map(int, m.groups())) if m else (-1,)
    check(len(scanners) == 1 and all(
        [number(p.get('Version')) >= number(minimum) for p in scanners[0].get('Packages') or [] if p.get('Name') == name] == [True]
        for name, minimum in wanted['scannerModules'].items()),
          'bundled scanner binary missing or below the reviewed module versions')
    # A waiver covers one CVE in one installed package version at one location. The same CVE in
    # another package, version or location is a finding of its own and stays blocking.
    blocking, refused = set(), set()
    for r in results:
        for v in r.get('Vulnerabilities') or []:
            counts[v['Severity']] += 1
            if v['VulnerabilityID'] in wanted['refusedFindings']:
                refused.add(v['VulnerabilityID'])
            if v['Severity'] in policy['blockingSeverities']:
                blocking.add(tuple(str(v.get(k) or '') for k in ('VulnerabilityID', 'PkgName', 'InstalledVersion')) + (finding_location(r, v),))
    check(not refused, 'previously fixed findings are back: ' + ', '.join(sorted(refused)))
    listed = verify_scan_exceptions(exceptions, policy, check, now or datetime.datetime.now(datetime.timezone.utc), basis)
    if listed is not None:
        stale = sorted({x[0] for x in listed if x not in blocking})
        check(not stale, 'scan exceptions for findings not in the report: ' + ', '.join(stale))
    listed = set(listed or [])
    return dict(errors=errors, unresolved=sorted(blocking - listed), covered=sorted(blocking & listed), counts=counts)


def verify_server_image(doc, directory, where, expected, external_images, policy, V, check, now=None):
    """K-13: commit -> Dockerfile -> build configuration -> image -> scan, all bound in one signed document.

    Returns the digests a server-image test log must name (manifest digest and, if any, index digest)."""
    build, image, scan = doc['build'], doc['image'], doc['scan']
    ok = check(isinstance(build, dict) and set(build) == {'dockerfile', 'dockerfileSha256', 'sourceTree', 'target', 'platform', 'buildArgs',
                                                          'buildContexts', 'baseImages', 'metadata'}, where + ': build record required (K-13)')
    image_fields = {'ref', 'indexDigest', 'indexFile', 'manifestDigest', 'manifestFile', 'imageId', 'platform'}
    ok = check(isinstance(image, dict) and set(image) in (image_fields, image_fields | {'configVerification'}),
               where + ': image record required (OCI index digest, manifest digest and image ID are distinct fields)') and ok
    ok = check(isinstance(scan, dict) and set(scan) == {'scanner', 'version', 'target', 'report', 'exceptions'},
               where + ': scan record required (K-13)') and ok
    if not ok:
        return []
    # Commit and Dockerfile
    check(build['dockerfile'] == policy['dockerfile'], where + ': image was not built from the repository Dockerfile (' + str(build['dockerfile']) + ')')
    check(build['dockerfileSha256'] == expected['dockerfileSha256'], where + ': Dockerfile SHA-256 differs from the Dockerfile of the release commit')
    check(build['sourceTree'] == expected['sourceTree'], where + ': build source tree is not the tree of the release commit')
    # Build configuration
    check(build['target'] == policy['target'] and build['platform'] == policy['platform'], where + ': build target or platform is not the release configuration')
    bindings = {'$release-pubkey': expected['releasePubkey'], '$release-index-sha256': expected['releaseIndexSha256']}
    wanted_args = {k: bindings.get(v, v) for k, v in policy['buildArgs'].items()}
    wanted_contexts = {k: bindings.get(v, v) for k, v in policy['buildContexts'].items()}
    check(build['buildArgs'] == wanted_args, where + ': effective build arguments are not the release configuration ' + json.dumps(sorted(wanted_args)))
    check(build['buildContexts'] == wanted_contexts == {'release-input': expected['releaseIndexSha256']},
          where + ': additional build contexts are not allowed; only the exact signed release-input is permitted')
    base = build['baseImages']
    pinned = sorted(r.split('@')[0] + '|' + r.split('@')[1] for r in external_images if '@' in r)
    check(isinstance(base, list) and all(isinstance(b, dict) and set(b) == {'ref', 'digest'} for b in base)
          and sorted(str(b['ref']) + '|' + str(b['digest']) for b in base) == pinned and len(base) == len(external_images),
          where + ': base image digests do not match the pinned Dockerfile')
    # Image identity: index -> manifest -> config (image ID); the three are distinct
    manifest_digest, index_digest, image_id = image['manifestDigest'], image['indexDigest'], image['imageId']
    shapes = isinstance(manifest_digest, str) and SHA256_REF.fullmatch(manifest_digest) and isinstance(image_id, str) and SHA256_REF.fullmatch(image_id) \
        and (index_digest is None or (isinstance(index_digest, str) and SHA256_REF.fullmatch(index_digest)))
    if not check(shapes, where + ': image digests must be full sha256 digests (manifest digest and image ID required)'):
        return []
    check(len({manifest_digest, image_id, index_digest} - {None}) == (3 if index_digest else 2),
          where + ': OCI manifest digest, index digest and local image ID must be distinct values')
    check(image['platform'] == policy['platform'], where + ': image platform is not ' + policy['platform'])
    ref = image['ref']
    check(isinstance(ref, str) and re.fullmatch(r'[a-z0-9][a-z0-9._/:-]*@sha256:[a-f0-9]{64}', ref) and ref.split('@')[1] in (manifest_digest, index_digest),
          where + ': image reference must name the approved digest (a tag is never approved): ' + str(ref))
    manifest_raw = _evidence_file(directory, {'file': image['manifestFile'], 'sha256': manifest_digest.split(':')[1]}, where, 'OCI image manifest', check) \
        if isinstance(image['manifestFile'], str) else check(False, where + ': OCI image manifest file required')
    index_raw = None
    if index_digest is not None:
        index_raw = _evidence_file(directory, {'file': image['indexFile'], 'sha256': index_digest.split(':')[1]}, where, 'OCI image index', check) \
            if isinstance(image['indexFile'], str) else check(False, where + ': OCI image index file required with an index digest')
    else:
        check(image['indexFile'] is None, where + ': index file without index digest')
    # Use the same byte/digest rules as the production candidate. Absence of the
    # Buildx config field is not itself approval; require independently verified
    # registry config and exact local pull evidence for the narrow OCI case.
    meta_raw = _evidence_file(directory, build['metadata'], where, 'build metadata', check)
    meta = _json(meta_raw, where, 'build metadata', check) if meta_raw else None
    if meta is not None and manifest_raw and (index_digest is None or index_raw):
        try:
            config, binding = image_binding(meta, manifest_raw, index_raw, image)
        except (ValueError, TypeError, KeyError) as exc:
            check(False, where + ': ' + str(exc))
        else:
            if binding == 'verified-index' or 'configVerification' in image:
                receipt_ref = image.get('configVerification')
                if check(isinstance(receipt_ref, dict) and receipt_ref.get('file') == CONFIG_VERIFICATION_FILE,
                         where + ': verified registry config and local pull receipt required'):
                    receipt_raw = _evidence_file(directory, receipt_ref, where, 'config verification receipt', check)
                    receipt = _json(receipt_raw, where, 'config verification receipt', check) if receipt_raw else None
                    check(verify_config_receipt(receipt, image, expected['gitCommit'], config['size']),
                          where + ': config verification receipt does not bind this commit, image, config size and local pull')
    if meta is not None:
        prov = _provenance(meta)
        if check(prov is not None, where + ': build metadata has no BuildKit provenance (build with --provenance=mode=min or max)'):
            check(prov['entry'] == policy['dockerfile'], where + ': provenance shows another Dockerfile: ' + str(prov['entry']))
            vcs = prov['vcs'] if isinstance(prov['vcs'], dict) else {}
            check(vcs.get('revision') == expected['gitCommit'], where + ': provenance shows another or a modified source revision: ' + str(vcs.get('revision')))
            args = prov['args'] if isinstance(prov['args'], dict) else None
            if check(args is not None, where + ': provenance has no build parameters'):
                build_args = {k[len('build-arg:'):]: v for k, v in args.items() if k.startswith('build-arg:')}
                check(build_args == build['buildArgs'], where + ': provenance build arguments differ from the evidence')
                contexts = sorted(k for k in args if k.startswith(('context:', 'input:', 'input-metadata:')))
                check(set(contexts) == {'context:release-input'} and args.get('context:release-input') == 'local:release-input',
                      where + ': provenance shows additional build contexts: ' + ', '.join(contexts))
                unexpected = frontend_parameter_diagnostic(args, policy)
                # Refuse every unknown option, including names omitted for privacy.
                check(unexpected['unexpectedCount'] == 0,
                      where + ': provenance has unrecognised build parameters: '
                      + ', '.join(unexpected['unexpectedPublicNames'])
                      + (' (additional names withheld: ' + str(unexpected['withheldCount']) + ')'
                         if unexpected['withheldCount'] else ''))
                check(args.get('target') == build['target'] if build['target'] else 'target' not in args or args['target'] in ('', None),
                      where + ': provenance build target differs from the evidence')
                check(args.get('filename', policy['dockerfile']) == policy['dockerfile'], where + ': provenance shows another Dockerfile name')
            local_names = sorted(str(x.get('name')) if isinstance(x, dict) else '?' for x in (prov['locals'] or []))
            check(set(local_names) <= set(policy['allowedLocals']) and 'release-input' in local_names,
                  where + ': provenance shows additional local contexts or missing signed input: ' + ', '.join(local_names))
            mats = prov['materials'] if isinstance(prov['materials'], list) else []
            resolved = {'sha256:' + str((m.get('digest') or {}).get('sha256')) for m in mats
                        if isinstance(m, dict) and str(m.get('uri', '')).startswith('pkg:docker/')}
            check(resolved == {r.split('@')[1] for r in external_images if '@' in r},
                  where + ': base images resolved by the build differ from the pinned digests')
    # Scan: exactly the approved image, during the evidence period, blocking findings only with a written exception
    check(scan['scanner'] == policy['scanner'] and isinstance(scan['version'], str) and scan['version'].strip(), where + ': scanner and version required')
    check(isinstance(ref, str) and isinstance(scan['target'], str) and scan['target'] == ref.split('@')[0] + '@' + manifest_digest, where + ': scan target is not the approved image manifest digest')
    report_raw = _evidence_file(directory, scan['report'], where, 'scan report', check)
    report = _json(report_raw, where, 'scan report', check) if report_raw else None
    if report is not None:
        md = report.get('Metadata') if isinstance(report.get('Metadata'), dict) else {}
        digests = md.get('RepoDigests')
        check(report.get('SchemaVersion') == 2 and report.get('ArtifactType') == 'container_image' and report.get('ArtifactName') == scan['target']
              and md.get('ImageID') == image_id and isinstance(digests, list) and scan['target'] in digests,
              where + ': the scan report covers another image (ArtifactName, ImageID and RepoDigests must be the approved image)')
        try:
            created = _report_time(report.get('CreatedAt'))
            check(_parse_time(doc['startedAt']) <= created <= _parse_time(doc['finishedAt']), where + ': scan report is outside the evidence period (stale scan)')
        except ValueError as exc:
            check(False, where + ': ' + str(exc))
        # The same decision as the candidate workflow and the publication preflight.
        decision = scan_decision(report, scan['exceptions'], policy, now, (manifest_digest, hashlib.sha256(report_raw).hexdigest()))
        for error in decision['errors']:
            check(False, where + ': ' + error)
        missing = sorted({f[0] for f in decision['unresolved']})
        check(not missing, where + ': ' + UNRESOLVED + ', '.join(missing))
    return [manifest_digest] + ([index_digest] if index_digest else [])


# --- 5: evidence of the automatic release ----------------------------------------------------------
RELEASE_EVIDENCE = 'patchplan-home-release-evidence-v1'
SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')
MAX_SCAN_AGE = datetime.timedelta(days=7)


def recent(value, now, check, where):
    try:
        age = now - _report_time(value)
        return check(datetime.timedelta(minutes=-5) <= age <= MAX_SCAN_AGE, where + ' is older than seven days or future-dated; run CI again for this commit')
    except (ValueError, TypeError):
        return check(False, where + ' has no valid time')


COUNTS = ('tap', 'go', 'unittest', 'marks', 'case', 'exit')
UNFINISHED = re.compile(r'^\W*(SKIP|SKIPPED|BLOCKED|NOT RUN|TODO|PARTIAL)\b', re.M)


def count_results(kind, text):
    """How many checks a test log proves: (passed, reason to refuse or None). An exit status of zero says
    only that a program ended. Only "exit" is judged by it, for the tools whose own contract that is."""
    if kind == 'exit':
        return None, None
    text = text.replace('\r\n', '\n')
    halted = UNFINISHED.search(text)
    if halted:
        return 0, 'a skipped or unfinished check: ' + halted[0].strip()[:40]
    if kind == 'tap':
        rows = re.findall(r'^# (tests|pass|fail|cancelled|skipped|todo) (\d+)$', text, re.M)
        n = {k: int(v) for k, v in rows}
        if len(rows) != 6 or len(n) != 6:
            return 0, 'no summary, or not exactly one'
        if n['tests'] != n['pass'] or n['fail'] or n['cancelled'] or n['skipped'] or n['todo'] or re.search(r'^\s*not ok\b|^\s*ok\b.* # (SKIP|TODO)\b', text, re.M | re.I):
            return n['pass'], 'not every test passed, or the summary contradicts itself: ' + ', '.join(f'{k} {v}' for k, v in n.items())
        return n['pass'], None
    if kind == 'go':
        passed, begun = (len(re.findall(p, text, re.M)) for p in (r'^\s*--- PASS: ', r'^=== RUN '))
        bad = re.search(r'^\s*--- (FAIL|SKIP): .*|^(FAIL|panic:)\b.*', text, re.M)
        ended = re.search(r'^ok\s+\S+\s+[0-9.]+s', text, re.M)
        return passed, bad[0].strip()[:80] if bad else None if ended and begun == passed else f'{begun} tests began, {passed} passed, ' + ('' if ended else 'no ') + 'package result'
    if kind == 'unittest':
        ran, verdicts = re.findall(r'^Ran (\d+) tests? in [0-9.]+s$', text, re.M), re.findall(r'^(OK|FAILED)\b(.*)$', text, re.M)
        return int(ran[0]) if len(ran) == 1 else 0, None if len(ran) == 1 and verdicts == [('OK', '')] else 'no complete unittest result'
    lines = text.rstrip().split('\n')
    if kind == 'case':
        return len(re.findall(r'^ok   \S', text, re.M)), None if re.fullmatch(r'CASE PASSED [a-z0-9-]+', lines[-1]) else 'the case did not reach its end'
    if kind == 'marks':
        bad = re.search(r'^FAIL(ED)?\b.*', text, re.M)
        return len(re.findall(r'^PASS\b', text, re.M)), bad[0][:80] if bad else None
    return 0, 'unknown way of counting'


def enough(test, kind, minimum, text):
    """(passed, problem) of one mandatory test."""
    passed, problem = count_results(kind, text)
    if not problem and kind != 'exit' and passed < minimum:
        problem = f'{passed} results, at least {minimum} are required'
    return passed, problem and f'{test}: {problem}'


def check_contract(contract, check, where):
    """Every test says how it proves that it ran, and how many results it must have."""
    ok = isinstance(contract, dict) and contract.get('schema') == 'patchplan-home-ci-contract-v2' and bool(contract.get('jobs'))
    for job in (contract['jobs'].values() if ok else ()):
        for test, w in job['tests'].items():
            exact = {'kind', 'groups', 'count', *(('reason',) if w.get('count') == 'exit' else ('minimum',))}
            ok &= bool(check(set(w) == exact and w['count'] in COUNTS and (w['count'] == 'exit' and bool(w['reason']) or type(w.get('minimum')) is int and w['minimum'] > 0), where + test + ' has no rule for its results'))
    return ok


def check_ci(doc, contract, expected, check, now=None):
    """The results of one complete CI run against release/ci-contract.json. Every test, no unknown one."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    where = 'CI results: '
    fields = {'schema', 'repository', 'commit', 'run', 'attempt', 'event', 'ref', 'contractSha256', 'jobs', 'tests', 'reproducedFiles', 'scans', 'finishedAt'}
    if not check(check_contract(contract, check, where) and isinstance(doc, dict) and set(doc) == fields
                 and doc['schema'] == contract['resultSchema'] and isinstance(doc['jobs'], dict) and isinstance(doc['tests'], dict) and isinstance(doc['scans'], dict), where + 'unknown format'):
        return
    for k, v in expected.items():
        check(doc[k] == v, where + 'another ' + k)
    check(re.fullmatch(r'[1-9][0-9]{0,19}', str(doc['run'])) and type(doc['attempt']) is int and doc['attempt'] > 0, where + 'run and attempt required')
    check(set(doc['jobs']) == set(contract['jobs']), where + 'jobs differ from the contract: ' + ', '.join(sorted(set(doc['jobs']) ^ set(contract['jobs']))))
    for name, job in contract['jobs'].items():
        found = doc['jobs'].get(name) or {}
        check(found.get('system') == job['system'] and found.get('environment') == 'github-hosted', where + name + ' did not run on ' + job['system'] + ' of GitHub')
    wanted = {t: dict(v, job=name) for name, job in contract['jobs'].items() for t, v in job['tests'].items()}
    missing, unknown = sorted(set(wanted) - set(doc['tests'])), sorted(set(doc['tests']) - set(wanted))
    check(not missing, where + 'mandatory tests without a result: ' + ', '.join(missing[:20]))
    check(not unknown, where + 'tests that the contract does not name: ' + ', '.join(unknown[:20]))
    for test in sorted(set(wanted) & set(doc['tests'])):
        r, w = doc['tests'][test], wanted[test]
        if not check(isinstance(r, dict) and set(r) == {'job', 'result', 'startedAt', 'finishedAt', 'seconds', 'passed', 'logSha256'}, where + test + ': invalid record'):
            continue
        check(r['result'] == 'PASS', where + test + ': ' + str(r['result']) + ' is not PASS')
        check(r['job'] == w['job'], where + test + ' ran in another job')
        check(r['passed'] is None if w['count'] == 'exit' else type(r['passed']) is int and r['passed'] >= w['minimum'], where + f"{test}: {r['passed']} results, at least {w.get('minimum')} are required")
        try:
            check(_parse_time(r['startedAt']) <= _parse_time(r['finishedAt']) <= now + datetime.timedelta(minutes=5) and HEX64.fullmatch(r['logSha256']), where + test + ': no log or an impossible time')
        except (ValueError, TypeError):
            check(False, where + test + ': no log or an impossible time')
    check(isinstance(doc['reproducedFiles'], dict) and len(doc['reproducedFiles']) >= contract['reproducedFiles'] and all(HEX64.fullmatch(str(v)) for v in doc['reproducedFiles'].values()), where + 'no equal builds on two machines')
    if check(set(doc['scans']) == {'integration', 'server'}, where + 'both image scans are required'):
        for name, scan in doc['scans'].items():
            check(scan.get('severities') == dict.fromkeys(SEVERITIES, 0) and scan.get('accepted') is True and SHA256_REF.fullmatch(str(scan.get('imageId'))) and scan.get('files'), where + name + ' image: findings or no accepted scan')
            recent(scan.get('scannedAt'), now, check, where + 'scan of the ' + name + ' image')
        exact = doc['scans']['integration']
        check(HEX64.fullmatch(str(exact.get('archive'))) and {'identity.json', 'packages.json', 'files.json', 'apk.txt', 'apk-hashes.txt'} <= set(exact.get('files') or {}), where + 'the integration image cannot be identified for a later scan')
        compared = exact.get('comparison') or {}
        check(compared.get('accepted') is True and HEX64.fullmatch(str(compared.get('sha256'))), where + 'the integration image has unplanned differences')


def verify_release_evidence(directory, V, expected, entries, index_raw, external_images, check, now=None):
    """The manifest release-evidence.json and every file that it names. Nothing else may be there."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    where = 'Release evidence'
    contract = json.loads((ROOT / 'release/ci-contract.json').read_text())
    policy = json.loads((ROOT / 'release/acceptance-requirements.json').read_text())['serverImage']
    if not check(check_contract(contract, check, where + ': ') and contract.get('candidateCases'), 'release/ci-contract.json has an unknown format'):
        return []
    path = directory / 'release-evidence.json'
    if not check(path.is_file() and not path.is_symlink(), where + ': no release-evidence.json'):
        return []
    try:
        doc = strict_json(path.read_bytes())
    except ValueError as exc:
        check(False, where + ': ' + str(exc))
        return []
    fields = {'schema', 'state', 'synthetic', 'product', 'edition', 'release', 'workflow', 'ci', 'policy', 'plan', 'build', 'image', 'scan', 'files', 'startedAt', 'finishedAt'}
    if not check(isinstance(doc, dict) and doc.get('schema') == RELEASE_EVIDENCE and set(doc) == fields, where + ': unknown schema, or missing or additional fields'):
        return []
    check(doc['synthetic'] is False, where + ': synthetic test fixture evidence can never be release acceptance')
    check(doc['state'] == 'READY' and doc['product'] == 'patchplan-home' and doc['edition'] == 'home', where + ': not a ready Home release')
    index_sha = hashlib.sha256(index_raw).hexdigest()
    identity = {k: expected[k] for k in ('serverVersion', 'agentVersion', 'guardVersion', 'apiVersion', 'gitCommit', 'sourceTree', 'dockerfileSha256')}
    check(doc['release'] == dict(identity, releaseIndexSha256=index_sha, packages={n: e['sha256'] for n, e in entries.items()}), where + ' is for another release, commit, Dockerfile or package set')
    # Exactly the named files, each with its hash. Links, folders and strangers are refused.
    present = {p.relative_to(directory).as_posix() for p in directory.rglob('*') if not p.is_dir() or p.is_symlink()} - {'release-evidence.json'}
    files = doc['files'] if isinstance(doc['files'], dict) else {}
    if not check(files and present == set(files), where + ': other files than the manifest names: ' + ', '.join(sorted(present ^ set(files))[:10])):
        return []
    raw = {}
    for name, digest in files.items():
        f = directory / name
        if check(re.fullmatch(r'(ci|candidate|build|image|scan)/[A-Za-z0-9._-]+', name) and not f.is_symlink() and f.is_file() and hashlib.sha256(f.read_bytes()).hexdigest() == digest, where + ': missing or altered file ' + name):
            raw[name] = f.read_bytes()
    if set(raw) != set(files) or not check({'ci/ci-results.json', 'candidate/agent-container.json', 'scan/server-image.cdx.json', 'scan/database.json'} <= set(raw), where + ': incomplete'):
        return []
    flow = doc['workflow'] if isinstance(doc['workflow'], dict) else {}
    check(set(flow) == {'repository', 'path', 'run', 'attempt', 'candidateAttempt', 'ref'} and flow['path'] == '.github/workflows/production-release.yml' and flow['ref'] == 'refs/heads/main'
          and re.fullmatch(r'[1-9][0-9]{0,19}', str(flow['run'])) and all(type(flow[k]) is int and flow[k] > 0 for k in ('attempt', 'candidateAttempt')), where + ': not made by the release workflow on main')
    # CI: the whole contract, for exactly this commit on main.
    ci = _json(raw['ci/ci-results.json'], where, 'CI results', check)
    if ci is not None:
        check(ci.get('contractSha256') == hashlib.sha256((ROOT / 'release/ci-contract.json').read_bytes()).hexdigest(), where + ': CI used another contract')
        check_ci(ci, contract, dict(repository=flow.get('repository'), commit=expected['gitCommit'], ref='refs/heads/main'), check, now)
        check(ci.get('event') in ('push', 'workflow_dispatch', 'schedule'), where + ': CI was not started by a push, by hand or by its schedule')
        check(doc['ci'] == {k: ci.get(k) for k in ('run', 'attempt')}, where + ': another CI run')
    # Risk: calculated again from Git with the policy of this checkout.
    risk = runpy.run_path(str(ROOT / 'scripts/risk-release.py'))
    try:
        plan = risk['plan'](ROOT, expected['gitCommit'])
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        plan = None
    check(plan is not None and doc['plan'] == plan, where + ': the risk plan is not the one calculated from Git')
    try:
        # Which policy is approved is decided outside this commit, by the protected environment.
        check(set(doc['policy']) == {'revision', 'protectedSha256'} and doc['policy']['protectedSha256'] == risk['approved_policy'](ROOT, doc['policy']['revision'], expected['gitCommit']), where + ': made with another release policy')
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError):
        check(False, where + ': the release policy cannot be read')
    tests = [t for job in contract['jobs'].values() for t in job['tests'].values()]
    for group in (plan or {}).get('groups', []):
        check(any(group in t['groups'] for t in tests), where + ': no automatic test for group ' + group)
    # The signed packages of the candidate with a real agent.
    agent = _json(raw['candidate/agent-container.json'], where, 'candidate tests', check)
    if agent is not None:
        results = {c.get('id'): c.get('result') for c in agent.get('cases', []) if isinstance(c, dict)}
        root = json.loads((ROOT / 'release/trust-roots.json').read_text())['roots']['production']
        check(len(results) == len(agent.get('cases', [])) and results == dict.fromkeys(('container.' + c for c in contract['candidateCases']), 'PASS') and agent.get('kind') == 'container', where + ': the agent tests of the candidate are incomplete or not PASS')
        check(agent.get('packagesSha256') == index_sha and agent.get('keyId') == root['keyId'] and isinstance(doc['image'], dict) and agent.get('server') == doc['image'].get('ref'), where + ': the agent tests used other packages, another key or another server image')
    check(isinstance(doc['scan'], dict) and doc['scan'].get('exceptions') == [], where + ': an automatic release has no scan exceptions')
    approved = []
    try:
        approved = verify_server_image(doc, directory, where, dict(expected, releaseIndexSha256=index_sha), external_images, policy, V, check, now)
        for key in ('metadata',):
            check(files.get(doc['build'][key]['file']) == doc['build'][key]['sha256'], where + ': build metadata is not part of the evidence')
        check(files.get(doc['scan']['report']['file']) == doc['scan']['report']['sha256'], where + ': scan report is not part of the evidence')
        report = _json(raw.get(doc['scan']['report']['file'], b'{}'), where, 'scan report', check) or {}
        recent(report.get('CreatedAt'), now, check, where + ': scan of the server image')
        bill = _json(raw['scan/server-image.cdx.json'], where, 'bill of materials', check) or {}
        check(bill.get('bomFormat') == 'CycloneDX' and bill.get('components') and doc['image']['manifestDigest'] in json.dumps(bill.get('metadata')) and not bill.get('vulnerabilities'), where + ': the bill of materials is not that of the image')
        check(check_database(raw['scan/database.json'], report.get('CreatedAt')), where + ': the vulnerability database was not current at the scan')
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        check(False, where + ': malformed server image record (' + type(exc).__name__ + ')')
    return [(doc['image']['ref'], doc['image']['manifestDigest'], doc['image']['imageId'])] if approved else []


def check_database(raw, scanned):
    """The rule G03 of the integration scan: built, loaded by this scan, and not outdated."""
    rules = runpy.run_path(str(ROOT / 'scripts/check-integration-scan.py'))
    try:
        doc = strict_json(raw)
        rules['current_database'](doc['database'], rules['moment'](doc['startedAt']), _report_time(scanned))
        return True
    except (rules['Refused'], ValueError, KeyError, TypeError):
        return False


# --- Dockerfile from the commit (K-13) -----------------------------------------------------------
def committed_dockerfile(path, commit, check):
    """Return (bytes the gate checks, sha256 of the committed Dockerfile or None, git tree of the commit or None)."""
    repo_file = ROOT / 'Dockerfile'
    data = path.read_bytes() if path.is_file() else b''
    check(path.is_file() and not path.is_symlink() and path.resolve() == repo_file.resolve(),
          'Only the repository Dockerfile of the release commit can approve the image (given: ' + str(path) + ')')
    if not (isinstance(commit, str) and COMMIT.fullmatch(commit)):
        return data, None, None
    try:
        blob = subprocess.run(['git', '-C', str(ROOT), 'show', commit + ':Dockerfile'], capture_output=True, check=True).stdout
        tree = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', commit + '^{tree}'], capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        check(False, 'Dockerfile is not part of commit ' + commit)
        return data, None, None
    check(data == blob, 'Dockerfile differs from the Dockerfile in commit ' + commit)
    return blob, hashlib.sha256(blob).hexdigest(), tree


# --- Published packages are immutable -------------------------------------------------------------
LEDGER = 'release/published-packages.json'


def read_ledger(raw):
    doc = strict_json(raw)
    if not isinstance(doc, dict) or set(doc) != {'schema', 'releases'} or doc['schema'] != 'patchplan-home-published-packages-v1' or not isinstance(doc['releases'], list):
        raise ValueError(LEDGER + ' has an unknown format')
    for r in doc['releases']:
        if not isinstance(r, dict) or set(r) != {'product', 'packages', 'releaseIndexSha256', 'commit'} or not all(isinstance(v, str) for v in r.values()) \
                or not all(re.fullmatch(r'\d{1,5}\.\d{1,5}\.\d{1,5}', r[k]) for k in ('product', 'packages')) or not re.fullmatch(r'[a-f0-9]{64}', r['releaseIndexSha256']) or not COMMIT.fullmatch(r['commit']):
            raise ValueError(LEDGER + ' has an invalid entry')
    if len({r['product'] for r in doc['releases']}) != len(doc['releases']):
        raise ValueError(LEDGER + ' lists a product version twice')
    return doc['releases']


def package_conflicts(version, index_sha, published):
    """Why this package set may not be published after the given ones. A package version is one set of
    bytes for ever, whatever the product version is; a new set needs a higher number."""
    number = lambda v: tuple(map(int, v.split('.')))
    bad = []
    for r in published:
        if r['packages'] == version and r['releaseIndexSha256'] != index_sha:
            bad.append(f"package version {version} was published with product {r['product']} and other content ({r['releaseIndexSha256']}); raise agentVersion")
        elif r['releaseIndexSha256'] != index_sha and number(r['packages']) > number(version):
            bad.append(f"package version {version} is older than the published {r['packages']} (product {r['product']})")
    return sorted(set(bad))


def published_packages(commit, check):
    """The ledger of the release commit. Every entry it ever had in the commit's history must still be there."""
    def out(*args):
        return subprocess.run(['git', '--no-replace-objects', '-C', str(ROOT), *args], capture_output=True, check=True).stdout
    try:
        check(out('rev-parse', '--is-shallow-repository').strip() == b'false', LEDGER + ': the complete Git history is needed')
        current = read_ledger(out('show', commit + ':' + LEDGER))
        for old in out('log', '--full-history', '--format=%H', commit, '--', LEDGER).decode().split():
            if out('ls-tree', old, '--', LEDGER):
                lost = [r for r in read_ledger(out('show', old + ':' + LEDGER)) if r not in current]
                check(not lost, LEDGER + ': an entry of an earlier commit was changed or removed: ' + ', '.join(r['product'] for r in lost))
        return current
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        check(False, LEDGER + ' cannot be verified: ' + (str(exc) if isinstance(exc, ValueError) else 'not part of the commit'))
        return []


# --- 6 and CLI ----------------------------------------------------------------------------------
def clean_checkout(commit, check):
    if not check(isinstance(commit, str) and COMMIT.fullmatch(commit), '--git-commit must be a full 40-hex commit ID'):
        return
    try:
        head = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], capture_output=True, text=True, check=True).stdout.strip()
        dirty = subprocess.run(['git', '-C', str(ROOT), 'status', '--porcelain', '--untracked-files=no'], capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        check(False, 'The gate must run from a git checkout of the release commit')
        return
    check(head == commit, 'The gate runs from commit ' + head + ', not ' + commit)
    check(not dirty, 'The release checkout has uncommitted changes')


def main(argv):
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument('packages', type=Path)
    ap.add_argument('--pubkey', required=True)
    ap.add_argument('--scope', choices=('release', 'signing', 'extended'), default='release')
    ap.add_argument('--dockerfile', type=Path)
    ap.add_argument('--evidence', type=Path)
    ap.add_argument('--evidence-pubkey')
    ap.add_argument('--git-commit')
    args = ap.parse_args(argv)
    V = load_verifier()
    failures = []

    def check(ok, message):
        if not ok:
            failures.append(message)
        return bool(ok)

    try:
        public = V['parse_public_key'](args.pubkey)
    except ValueError as exc:
        print('RELEASE GATE: FAIL -', exc)
        return 1
    version, index_raw, entries = verify_release_set(args.packages, public, V, check)
    if version:
        verify_packages(args.packages, public, V, version, entries, check)
    verify_launchers(args.packages, args.pubkey, entries, check)
    if args.scope == 'signing':
        if failures:
            print('RELEASE GATE (signing scope): FAIL')
            for f in failures:
                print('  -', f)
            return 1
        print('RELEASE GATE (signing scope): signatures and files verified for', version, '- NOT a release approval (NOT RELEASE-APPROVED)')
        return 0
    externals, dockerfile_sha, tree = [], None, None
    if check(args.dockerfile is not None, 'No --dockerfile: base image pinning not checked'):
        text, dockerfile_sha, tree = committed_dockerfile(args.dockerfile, args.git_commit, check)
        docker_failures, externals = check_dockerfile(text.decode('utf-8', 'replace'))
        failures.extend(docker_failures)
    clean_checkout(args.git_commit, check)
    if version and isinstance(args.git_commit, str) and COMMIT.fullmatch(args.git_commit):
        published = published_packages(args.git_commit, check)
        for conflict in package_conflicts(version, hashlib.sha256(index_raw).hexdigest(), published):
            check(False, 'Published packages are immutable: ' + conflict)
        product = json.loads((ROOT / 'package.json').read_text())['version']
        check(product not in {r['product'] for r in published}, 'Product version ' + product + ' is already published')
    approved, extended = [], args.scope == 'extended'
    info = json.loads((ROOT / 'package.json').read_text())
    expected = dict(serverVersion=info['version'], agentVersion=info['agentVersion'], guardVersion=info['components']['guard'],
                    apiVersion=info['components']['api'], gitCommit=args.git_commit, dockerfileSha256=dockerfile_sha,
                    sourceTree=tree, releasePubkey=args.pubkey.strip())
    if check(args.evidence is not None, 'No release evidence (--evidence)') and version and check(dockerfile_sha is not None, 'No committed Dockerfile: the evidence cannot be bound to the build'):
        if not extended:
            check(args.evidence_pubkey is None, 'A release does not use signed lab evidence; use --scope extended for that')
            approved = verify_release_evidence(args.evidence, V, expected, entries, index_raw, externals, check)
        elif check(args.evidence_pubkey, 'Extended evidence needs --evidence-pubkey'):
            try:
                approved = verify_evidence(args.evidence, V['parse_public_key'](args.evidence_pubkey), public, V, expected, entries, index_raw, externals, check)
            except ValueError as exc:
                check(False, 'Acceptance key: ' + str(exc))
    if extended:
        print('EXTENDED VALIDATION:', 'FAIL' if failures else 'the signed lab evidence is complete', '- this is NOT a release approval (NOT RELEASE-APPROVED)')
        for f in failures:
            print('  -', f)
        return 1 if failures else 0
    if failures:
        print('RELEASE GATE: FAIL (NOT RELEASE-APPROVED)')
        for f in failures:
            print('  -', f)
        return 1
    print('RELEASE GATE: PASS for release', version, '(commit ' + args.git_commit + ', Dockerfile sha256 ' + dockerfile_sha + ')')
    for ref, manifest, image_id in approved:
        print('  approved server image:', ref, '- manifest', manifest, '- image ID', image_id, '(only this digest; tags are not approved)')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
