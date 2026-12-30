"""SYNTHETIC TEST FIXTURE ONLY - never release acceptance.

Generates acceptance-evidence documents in the format that scripts/release-gate.py verifies
(release/acceptance-requirements.json, schema patchplan-home-acceptance-evidence-v3), so that the
gate's rules can be regression-tested (K-01, K-13). The server-image document comes with a
synthetic build metadata file, OCI manifest and index, and Trivy report; none of them describes a
real image. Every document is generated in a temporary
directory during a test run, is signed with a throwaway key created for that run from
os.urandom (scripts/release_fixture.py) and states in its source and environment that it is
synthetic. Nothing produced here is committed, and the release owner's acceptance key never
signs it. By default documents carry "synthetic": true, which the gate always refuses; the
gate tests flip the flag only inside their temporary directory to exercise the positive path.
Real evidence comes from the procedure in ACCEPTANCE-TEST-PLAN.md.
"""
import base64
import copy
import datetime
import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
import runpy  # noqa: E402

F = runpy.run_path(str(ROOT / 'scripts/release_fixture.py'))
V = F['V']
GATE = runpy.run_path(str(ROOT / 'scripts/release-gate.py'))
HEADER, GUEST = GATE['observation_header'], GATE['guest_line']
REQ = json.loads((ROOT / 'release/acceptance-requirements.json').read_text())
VERSIONS = {'debian-12': '12.8', 'debian-13': '13.1', 'ubuntu-24.04': '24.04.2', 'ubuntu-24.04-arm64': '24.04.2', 'rocky': '9.5',
            'fedora': '42', 'alpine': '3.21.2', 'opensuse-leap': '15.6', 'windows-11': '24H2', 'windows-server-2022': '21H2',
            'windows-server-2025': '24H2', 'server-image': '29.1'}


def _canon(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def image_config(commit):
    return _canon({'SYNTHETIC': 'TEST FIXTURE image config, not a real image', 'commit': commit, 'os': 'linux', 'architecture': 'amd64'})


def server_image(commit, external_images, pubkey, build_args=None, platform='linux/amd64', index_sha='f'*64, repository='registry.invalid/patchplan-home', created='2026-12-01T12:00:00.123456789Z'):
    """Synthetic build outputs: (build, image, scan, files) for a server-image document."""
    config = image_config(commit)
    image_id = 'sha256:' + hashlib.sha256(config).hexdigest()
    manifest = _canon({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                       'config': {'mediaType': 'application/vnd.oci.image.config.v1+json', 'digest': image_id, 'size': len(config)},
                       'layers': [], 'annotations': {'org.opencontainers.image.description': 'SYNTHETIC TEST FIXTURE'}})
    manifest_digest = 'sha256:' + hashlib.sha256(manifest).hexdigest()
    os_, arch = platform.split('/')
    index = _canon({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.index.v1+json', 'manifests': [
        {'mediaType': 'application/vnd.oci.image.manifest.v1+json', 'digest': manifest_digest, 'size': len(manifest), 'platform': {'os': os_, 'architecture': arch}},
        {'mediaType': 'application/vnd.oci.image.manifest.v1+json', 'digest': 'sha256:' + 'a' * 64, 'size': 1,
         'platform': {'os': 'unknown', 'architecture': 'unknown'}, 'annotations': {'vnd.docker.reference.type': 'attestation-manifest',
                         'vnd.docker.reference.digest': manifest_digest}}]})
    index_digest = 'sha256:' + hashlib.sha256(index).hexdigest()
    args = build_args if build_args is not None else {'PATCHPLAN_PACKAGES': 'prebuilt', 'PATCHPLAN_RELEASE_PUBKEY': pubkey, 'PATCHPLAN_RELEASE_INDEX_SHA256': index_sha}
    base = [{'ref': r.split('@')[0], 'digest': r.split('@')[1]} for r in sorted(external_images)]
    metadata = _canon({
        'SYNTHETIC': 'TEST FIXTURE build metadata, not a real build',
        'containerimage.digest': index_digest, 'containerimage.config.digest': image_id,
        'containerimage.descriptor': {'mediaType': 'application/vnd.oci.image.index.v1+json', 'digest': index_digest, 'size': len(index)},
        'buildx.build.provenance': {
            'buildType': 'https://mobyproject.org/buildkit@v1',
            'materials': [{'uri': 'pkg:docker/' + b['ref'] + '?platform=linux%2Famd64', 'digest': {'sha256': b['digest'].split(':')[1]}} for b in base],
            'invocation': {'configSource': {'entryPoint': 'Dockerfile'},
                           'parameters': {'frontend': 'dockerfile.v0', 'args': dict({'context:release-input':'local:release-input'}, **{'build-arg:' + k: v for k, v in args.items()}),
                                          'locals': [{'name': 'context'}, {'name': 'dockerfile'}, {'name': 'release-input'}]},
                           'environment': {'platform': platform}},
            'metadata': {'https://mobyproject.org/buildkit@v1#metadata': {'vcs': {'revision': commit, 'source': 'https://example.invalid/synthetic.git'}}}}})
    ref = repository + '@' + manifest_digest
    report = _canon({'SchemaVersion': 2, 'CreatedAt': created, 'ArtifactName': ref, 'ArtifactType': 'container_image',
                     'Metadata': {'ImageID': image_id, 'RepoDigests': [ref], 'RepoTags': [], 'SYNTHETIC': 'TEST FIXTURE report'},
                     'Results': [{'Target': 'synthetic (alpine 3.25)', 'Class': 'os-pkgs', 'Type': 'alpine', 'Packages': [{'Name': 'musl'}],
                                  'Vulnerabilities': []},
                                 {'Target': 'Node.js', 'Class': 'lang-pkgs', 'Type': 'node-pkg', 'Packages': [{'Name': 'pdf-lib'}]},
                                 {'Target': 'usr/local/bin/trivy', 'Class': 'lang-pkgs', 'Type': 'gobinary',
                                  'Packages': [{'Name': 'stdlib', 'Version': 'v1.27.5'}, {'Name': 'golang.org/x/net', 'Version': 'v0.64.0'}, *({'Name': 'go.opentelemetry.io/otel/exporters/otlp/' + n, 'Version': 'v1.48.0'} for n in ('otlptrace', 'otlptrace/otlptracegrpc', 'otlpmetric/otlpmetricgrpc'))]}]})
    files = {'build/server-image.metadata.json': metadata, 'image/manifest.json': manifest, 'image/index.json': index,
             'scan/server-image.trivy.json': report}
    build = {'dockerfile': 'Dockerfile', 'dockerfileSha256': None, 'sourceTree': None, 'target': None, 'platform': platform,
             'buildArgs': args, 'buildContexts': {'release-input':index_sha}, 'baseImages': base,
             'metadata': {'file': 'build/server-image.metadata.json', 'sha256': hashlib.sha256(metadata).hexdigest()}}
    image = {'ref': ref, 'indexDigest': index_digest, 'indexFile': 'image/index.json', 'manifestDigest': manifest_digest,
             'manifestFile': 'image/manifest.json', 'imageId': image_id, 'platform': platform}
    scan = {'scanner': 'trivy', 'version': '0.77.0', 'target': ref,
            'report': {'file': 'scan/server-image.trivy.json', 'sha256': hashlib.sha256(report).hexdigest()}, 'exceptions': []}
    return build, image, scan, files


def rehash(docs, pid='server-image'):
    """Recompute the hashes of the server-image attachments after a test changed their bytes."""
    doc, _, files = docs[pid]
    doc['build']['metadata']['sha256'] = hashlib.sha256(files[doc['build']['metadata']['file']]).hexdigest()
    doc['scan']['report']['sha256'] = hashlib.sha256(files[doc['scan']['report']['file']]).hexdigest()


def documents(packages_dir, commit, external_images, synthetic=True, start='2026-12-01T08:00:00Z', end='2026-12-01T20:00:00Z',
              dockerfile_sha256='d' * 64, source_tree='e' * 40, pubkey='SYNTHETIC-KEY'):
    """Return {platform id: (document dict, {log path: bytes}, {attachment path: bytes})}."""
    d = Path(packages_dir)
    index_raw = (d / 'RELEASE-INDEX.json').read_bytes()
    index = json.loads(index_raw)
    entries = {f['name']: f for f in index['files']}
    info = json.loads((ROOT / 'package.json').read_text())
    out = {}
    candidate = server_image(commit, external_images, pubkey, index_sha=hashlib.sha256(index_raw).hexdigest())[1]['manifestDigest']
    for p in REQ['platforms']:
        pid = p['id']
        arts = []
        for need in p['artifacts']:
            kind, _, value = need.partition(':')
            for n in sorted(entries):
                if (kind == 'package' and n.endswith('-' + value + '.zip')) or \
                   (kind == 'launcher' and n.endswith('-' + value + '-install.' + ('py' if value == 'linux' else 'ps1'))):
                    arts.append({'name': n, 'sha256': entries[n]['sha256']})
        server = p['family'] == 'server'
        build = image = scan = None
        attachments = {}
        if server:
            build, image, scan, attachments = server_image(commit, external_images, pubkey, index_sha=hashlib.sha256(index_raw).hexdigest())
            build.update(dockerfileSha256=dockerfile_sha256, sourceTree=source_tree)
        logs, tests = {}, []
        for i, test_id in enumerate(p['tests']):
            path = f'logs/{pid}/{test_id}.log'
            data = ((f'COMMIT {commit}\nPLATFORM {pid}\nTEST {test_id}\nIMAGE {candidate}\n' if server
                     else HEADER(commit, pid, test_id, hashlib.sha256(index_raw).hexdigest(), candidate, arts) + GUEST(p['os'], VERSIONS[pid], p['arch']) + '\n')
                    + 'SYNTHETIC TEST FIXTURE - NOT A REAL TEST RUN\nRESULT PASS\n').encode()
            logs[path] = data
            tests.append({'id': test_id, 'result': 'PASS', 'log': path, 'logSha256': hashlib.sha256(data).hexdigest(),
                          'startedAt': start, 'finishedAt': end})
        attestations = attachments
        kind = 'ci' if p['family'] == 'server' else 'manual'
        if kind == 'ci':
            bundle = json.dumps({'synthetic': True, 'note': 'SYNTHETIC TEST FIXTURE attestation placeholder'}).encode()
            attestations['attestations/' + pid + '.sigstore.json'] = bundle
            source = {'kind': 'ci', 'id': 'synthetic-fixture-run', 'url': 'https://ci.invalid/synthetic-fixture-run', 'operator': 'SYNTHETIC FIXTURE',
                      'attestation': {'type': 'sigstore-bundle', 'file': 'attestations/' + pid + '.sigstore.json',
                                      'sha256': hashlib.sha256(bundle).hexdigest()}}
        else:
            source = {'kind': 'manual', 'id': 'synthetic-fixture-' + pid, 'url': None, 'operator': 'SYNTHETIC FIXTURE', 'attestation': None}
        kinds = REQ['familyKinds'][p['family']]
        doc = {
            'schema': REQ['evidenceSchema'], 'synthetic': synthetic, 'product': 'patchplan-home', 'edition': 'home',
            'release': {'serverVersion': info['version'], 'agentVersion': info['agentVersion'], 'guardVersion': info['components']['guard'],
                        'apiVersion': info['components']['api'], 'gitCommit': commit, 'releaseIndexSha256': hashlib.sha256(index_raw).hexdigest(),
                        'dockerfileSha256': dockerfile_sha256, 'candidateManifestDigest': candidate},
            'source': source,
            'environment': {'builder': 'synthetic-test-fixture (temporary directory, never release evidence)', 'tools': {'python': 'fixture'}},
            'platform': {'id': pid, 'os': p['os'], 'osVersion': VERSIONS[pid], 'arch': p['arch'], 'kind': kinds[0]},
            'build': build, 'image': image, 'scan': scan,
            'startedAt': start, 'finishedAt': end, 'artifacts': arts, 'tests': tests,
        }
        out[pid] = (doc, logs, attestations)
    return out


def write(directory, docs, seed):
    """Write canonical documents, signatures (throwaway key), logs and attestation files."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    for pid, (doc, logs, attestations) in docs.items():
        for rel, data in {**logs, **attestations}.items():
            path = directory / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        raw = V['canonical'](doc)
        (directory / (pid + '.json')).write_bytes(raw)
        (directory / (pid + '.json.sig')).write_bytes(base64.b64encode(F['sign'](seed, raw)) + b'\n')


def ci_results(contract, contract_raw, commit, repository, at, run='1001', attempt=1):
    """Synthetic results of one complete CI run, in the form of scripts/ci-evidence.py."""
    hex64 = lambda text: hashlib.sha256(('SYNTHETIC ' + text).encode()).hexdigest()
    scan = lambda name: {'imageId': 'sha256:' + hex64(name), 'scannedAt': at, 'accepted': True, 'files': {n: hex64(name + n) for n in ('summary.json', 'identity.json', 'packages.json', 'files.json', 'apk.txt', 'apk-hashes.txt')},
                         'severities': dict.fromkeys(('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'), 0)}
    return {'schema': contract['resultSchema'], 'repository': repository, 'commit': commit, 'run': run, 'attempt': attempt, 'event': 'workflow_dispatch', 'ref': 'refs/heads/main',
            'contractSha256': hashlib.sha256(contract_raw).hexdigest(),
            'jobs': {n: {'system': j['system'], 'environment': 'github-hosted', 'image': 'SYNTHETIC', 'kernel': 'SYNTHETIC'} for n, j in contract['jobs'].items()},
            'tests': {t: {'job': n, 'result': 'PASS', 'startedAt': at, 'finishedAt': at, 'seconds': 0, 'passed': w.get('minimum'), 'logSha256': hex64(t)} for n, j in contract['jobs'].items() for t, w in j['tests'].items()},
            'reproducedFiles': {f'file-{i}': hex64(str(i)) for i in range(contract['reproducedFiles'])},
            'scans': {'server': scan('server'), 'integration': dict(scan('integration'), archive=hex64('archive'), comparison={'accepted': True, 'sha256': hex64('comparison')})}, 'finishedAt': at}


def release_evidence(packages_dir, root, commit, external_images, pubkey, now, repository='example/patchplan-home', synthetic=True):
    """(manifest, {path: bytes}) in the form of scripts/production-pipeline.py collect. `root` is the checkout
    whose contract, policy and trust roots count. By default "synthetic": true, which the gate refuses."""
    stamp = lambda minutes: (now + datetime.timedelta(minutes=minutes)).strftime('%Y-%m-%dT%H:%M:%SZ')
    index_raw = (Path(packages_dir) / 'RELEASE-INDEX.json').read_bytes()
    index_sha = hashlib.sha256(index_raw).hexdigest()
    git = lambda *a: subprocess.run(['git', '-C', str(root), *a], capture_output=True, check=True).stdout
    build, image, scan, files = server_image(commit, external_images, pubkey, index_sha=index_sha, repository='ghcr.io/' + repository + '-candidate', created=stamp(-30))
    build.update(dockerfileSha256=hashlib.sha256(git('show', commit + ':Dockerfile')).hexdigest(), sourceTree=git('rev-parse', commit + '^{tree}').decode().strip())
    contract_raw = (root / 'release/ci-contract.json').read_bytes()
    contract = json.loads(contract_raw)
    key = json.loads((root / 'release/trust-roots.json').read_text())['roots']['production']['keyId']
    files.update({
        'ci/ci-results.json': _canon(ci_results(contract, contract_raw, commit, repository, stamp(-120))),
        'candidate/agent-container.json': _canon({'kind': 'container', 'system': 'debian-12 linux-amd64', 'packagesSha256': index_sha, 'keyId': key, 'server': image['ref'],
            'cases': [{'id': 'container.' + c, 'result': 'PASS', 'startedAt': stamp(-20), 'finishedAt': stamp(-10), 'logSha256': '0' * 64} for c in contract['candidateCases']]}),
        'scan/server-image.cdx.json': _canon({'bomFormat': 'CycloneDX', 'components': [{'name': 'SYNTHETIC'}], 'metadata': {'component': {'properties': [{'name': 'aquasecurity:trivy:RepoDigest', 'value': image['ref']}]}}}),
        'scan/database.json': _canon({'startedAt': stamp(-32), 'database': {'Version': 2, 'UpdatedAt': stamp(-300), 'DownloadedAt': stamp(-31), 'NextUpdate': stamp(1140)}}),
    })
    risk = runpy.run_path(str(root / 'scripts/risk-release.py'))
    info = json.loads((root / 'package.json').read_text())
    doc = {'schema': GATE['RELEASE_EVIDENCE'], 'state': 'READY', 'synthetic': synthetic, 'product': 'patchplan-home', 'edition': 'home',
           'release': {'serverVersion': info['version'], 'agentVersion': info['agentVersion'], 'guardVersion': info['components']['guard'], 'apiVersion': info['components']['api'], 'gitCommit': commit,
                       'sourceTree': build['sourceTree'], 'dockerfileSha256': build['dockerfileSha256'], 'releaseIndexSha256': index_sha, 'packages': {f['name']: f['sha256'] for f in json.loads(index_raw)['files']}},
           'workflow': {'repository': repository, 'path': '.github/workflows/production-release.yml', 'run': '2002', 'attempt': 1, 'candidateAttempt': 1, 'ref': 'refs/heads/main'},
           'ci': {'run': '1001', 'attempt': 1}, 'policy': {'revision': commit, 'protectedSha256': risk['policy_digest'](root, commit)}, 'plan': risk['plan'](root, commit), 'build': build, 'image': image, 'scan': scan,
           'files': {n: hashlib.sha256(b).hexdigest() for n, b in files.items()}, 'startedAt': stamp(-60), 'finishedAt': stamp(-1)}
    return doc, files


def write_release_evidence(directory, doc, files):
    directory = Path(directory)
    for name, data in files.items():
        (directory / name).parent.mkdir(parents=True, exist_ok=True)
        (directory / name).write_bytes(data)
    (directory / 'release-evidence.json').write_bytes(_canon(doc))
    return directory


def clone(docs):
    return copy.deepcopy(docs)
