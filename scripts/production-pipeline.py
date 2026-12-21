#!/usr/bin/env python3
"""K37: build/evidence orchestration. Acceptance authority stays in release-gate.py."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
G = runpy.run_path(str(ROOT / 'scripts/release-gate.py'))
V = G['load_verifier']()
MINIZIP = runpy.run_path(str(ROOT / 'scripts/minizip-review.py'))
POLICY = runpy.run_path(str(ROOT / 'scripts/scanner-policy.py'))
REQ = json.loads((ROOT / 'release/acceptance-requirements.json').read_text())
DIGEST = re.compile(r'sha256:[a-f0-9]{64}')
COMMIT = re.compile(r'[a-f0-9]{40}')
REPO = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9][A-Za-z0-9._-]*')
NUMBER = re.compile(r'[1-9][0-9]{0,19}')
MAX_EVIDENCE = 512 * 1024 * 1024


def require(ok, message):
    if not ok:
        raise ValueError(message)


def cmd(*args, capture=False, **kwargs):
    if capture:
        kwargs['stdout'] = subprocess.PIPE
    return subprocess.run(list(map(str, args)), check=True, **kwargs)


def output(*args):
    return cmd(*args, capture=True).stdout


def api(endpoint):
    return json.loads(output('gh', 'api', endpoint))


def keys():
    # The committed public roots are independent of mutable GitHub variables.
    roles = ('production', 'acceptance', 'lab')
    vals = [os.environ.get(name, '') for name in
            ('PRODUCTION_PUBKEY', 'ACCEPTANCE_PUBKEY', 'LAB_PUBKEY')]
    parsed = [V['parse_public_key'](v) for v in vals]
    require(len(set(parsed)) == 3, 'Production, acceptance and lab keys must be distinct')
    require(all(v == v.strip() for v in vals), 'Public keys must have no whitespace')
    try:
        roots = G['strict_json']((ROOT / 'release/trust-roots.json').read_bytes())
    except (OSError, ValueError):
        raise ValueError('Missing or invalid committed public trust roots') from None
    require(isinstance(roots, dict) and set(roots) == {'schemaVersion','roots'}
            and roots['schemaVersion'] == 1 and isinstance(roots['roots'], dict)
            and set(roots['roots']) == set(roles), 'Invalid committed public trust roots')
    for role, value, public in zip(roles, vals, parsed):
        root = roots['roots'][role]
        require(root == {'publicKey': value, 'keyId': V['key_id'](public),
                         'sha256': hashlib.sha256(public).hexdigest()},
                'GitHub public key or committed fingerprint differs for ' + role)
    return vals


def checkout():
    repo, commit = os.environ.get('GITHUB_REPOSITORY', ''), os.environ.get('GITHUB_SHA', '')
    require(REPO.fullmatch(repo) and COMMIT.fullmatch(commit), 'Invalid release repository or commit')
    require(os.environ.get('GITHUB_REF') == 'refs/heads/main', 'Production workflows run only on main')
    require(Path.cwd().resolve() == ROOT, 'Run from the repository root')
    require(output('git', 'rev-parse', 'HEAD').decode().strip() == commit, 'Wrong checkout')
    require(not output('git', 'status', '--porcelain', '--untracked-files=all'), 'Modified source checkout')
    fails, _ = G['check_dockerfile']((ROOT / 'Dockerfile').read_text())
    require(not fails, 'Unpinned or invalid Dockerfile: ' + '; '.join(fails))
    keys()
    return repo, commit


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def ci_check(doc, repo, commit, run_id):
    require(doc.get('commit') == commit and doc.get('run') == f'https://github.com/{repo}/actions/runs/{run_id}',
            'CI result is for another commit or run')
    require(doc.get('jobs') == {'linux': 'PASS', 'windows': 'PASS', 'migration-323': 'PASS'},
            'CI result does not cover every mandatory job')
    baseline = json.loads((ROOT / 'release/baseline-3.2.3.json').read_text())
    m = doc.get('migration', {})
    require(m.get('result') == 'PASS' and m.get('commit') == commit and
            m.get('baselineSha256') == baseline['sha256'] and m.get('exitCode') == 0,
            'Pinned migration evidence failed or differs')


def verify_ci(run_id, destination):
    repo, commit = checkout()
    require(NUMBER.fullmatch(run_id), 'CI run ID must be numeric')
    run = api(f'repos/{repo}/actions/runs/{run_id}')
    require(run.get('head_sha') == commit and run.get('head_branch') == 'main' and
            run.get('path') == '.github/workflows/ci.yml' and run.get('event') in ('push', 'workflow_dispatch') and
            run.get('status') == 'completed' and run.get('conclusion') == 'success' and
            (run.get('head_repository') or {}).get('full_name', '').lower() == repo.lower(),
            'No successful trusted CI for the exact release commit')
    destination.mkdir(parents=True, exist_ok=False)
    cmd('gh', 'run', 'download', run_id, '--repo', repo, '--name', 'ci-results', '--dir', destination)
    file = destination / 'ci-results.json'
    ci_check(json.loads(file.read_text()), repo, commit, run_id)
    # Verify a real GitHub attestation, not merely a hash of an uploaded bundle.
    with (destination / 'ci-verification.json').open('wb') as out:
        cmd('gh', 'attestation', 'verify', file, '--repo', repo,
            '--signer-workflow', repo + '/.github/workflows/ci.yml',
            '--source-digest', commit, '--source-ref', 'refs/heads/main',
            '--deny-self-hosted-runners', '--format', 'json', stdout=out)
    print('PASS: exact main commit, all CI jobs, pinned migration, verified CI attestation')


def package_endpoint(candidate):
    repo, _ = checkout()
    owner, name = repo.lower().split('/')
    account = api('repos/' + repo)['owner']
    require(account['login'].lower() == owner and account['type'] in ('User', 'Organization'),
            'Unexpected repository owner')
    namespace = 'orgs' if account['type'] == 'Organization' else 'users'
    name += '-candidate' if candidate else ''
    return f'{namespace}/{owner}/packages/container/{name}'


def private_candidate():
    p = api(package_endpoint(True))
    require(p.get('visibility') == 'private', 'Candidate GHCR package must already exist and be private')
    print('PASS: private candidate registry confirmed')


def raw_manifest(ref, digest):
    require(DIGEST.fullmatch(digest), 'Invalid manifest digest')
    raw = output('docker', 'buildx', 'imagetools', 'inspect', '--raw', ref)
    # Some CLI versions add one trailing newline. Accept only the bytes matching the
    # already-known registry digest, never invent a digest or reserialize the JSON.
    if 'sha256:' + sha(raw) != digest and raw.endswith(b'\n'):
        raw = raw[:-1]
    require('sha256:' + sha(raw) == digest, 'Registry manifest bytes differ from expected digest')
    return raw


def select_manifest(raw):
    doc = G['strict_json'](raw)
    require(isinstance(doc, dict), 'Invalid image index')
    if doc.get('mediaType') in G['MANIFEST_TYPES']:
        return None
    require(doc.get('mediaType') in G['INDEX_TYPES'], 'Unknown image media type')
    choices = [m for m in doc.get('manifests', []) if m.get('platform', {}).get('os') == 'linux'
               and m.get('platform', {}).get('architecture') == 'amd64']
    require(len(choices) == 1 and DIGEST.fullmatch(choices[0].get('digest', '')),
            'Expected exactly one linux/amd64 image manifest')
    return choices[0]['digest']


# K37.2 diagnostics are deliberately a fixed-schema projection. Raw metadata,
# annotations, image config, registry errors and environment variables may contain
# sensitive data and must never be copied into a public Actions artifact.
_DIAGNOSTIC_MEDIA_TYPES = G['MANIFEST_TYPES'] | G['INDEX_TYPES'] | {
    'application/vnd.oci.image.config.v1+json',
    'application/vnd.docker.container.image.v1+json',
    'application/vnd.oci.artifact.manifest.v1+json',
}


def diagnostic_digest(obj, key):
    if not isinstance(obj, dict) or key not in obj:
        return {'state': 'missing', 'digest': None}
    value = obj[key]
    valid = isinstance(value, str) and DIGEST.fullmatch(value)
    return {'state': 'valid' if valid else 'invalid', 'digest': value if valid else None}


def diagnostic_descriptor(obj):
    if not isinstance(obj, dict):
        return {'state': 'missing' if obj is None else 'invalid'}
    media = obj.get('mediaType')
    size = obj.get('size')
    result = {'state': 'object', 'digest': diagnostic_digest(obj, 'digest'),
              'mediaType': media if isinstance(media, str) and media in _DIAGNOSTIC_MEDIA_TYPES else None,
              'size': size if type(size) is int and 0 <= size <= 2**53 - 1 else None}
    platform = obj.get('platform')
    if isinstance(platform, dict):
        os_name, architecture = platform.get('os'), platform.get('architecture')
        result['platform'] = {'os': os_name if os_name in ('linux', 'windows', 'unknown') else None,
                              'architecture': architecture if architecture in ('amd64', 'arm64', 'unknown') else None}
    annotations = obj.get('annotations')
    if isinstance(annotations, dict):
        result['attestationManifest'] = annotations.get('vnd.docker.reference.type') == 'attestation-manifest'
        result['attestationSubject'] = diagnostic_digest(annotations, 'vnd.docker.reference.digest')
    return result


def diagnostic_metadata(raw, meta):
    metadata = meta if isinstance(meta, dict) else {}
    provenance = metadata.get('buildx.build.provenance')
    # Record presence/shape, not the content of provenance or warnings.
    return {'sha256': 'sha256:' + sha(raw), 'isObject': isinstance(meta, dict),
            'outputDigest': diagnostic_digest(metadata, 'containerimage.digest'),
            'configDigest': diagnostic_digest(metadata, 'containerimage.config.digest'),
            'descriptor': diagnostic_descriptor(metadata.get('containerimage.descriptor')),
            'provenancePresent': 'buildx.build.provenance' in metadata,
            'provenanceIsObject': isinstance(provenance, dict),
            'provenanceHasInvocation': isinstance(provenance, dict) and 'invocation' in provenance,
            'provenanceHasBuildDefinition': isinstance(provenance, dict) and 'buildDefinition' in provenance}


def diagnostic_document(raw, doc):
    # raw_manifest has already verified the exact bytes against a registry digest.
    result = diagnostic_descriptor(doc)
    result['verifiedSha256'] = 'sha256:' + sha(raw)
    if isinstance(doc, dict):
        manifests = doc.get('manifests')
        if isinstance(manifests, list):
            result['manifestCount'] = len(manifests)
            result['manifests'] = [diagnostic_descriptor(item) for item in manifests[:16]]
            result['manifestsTruncated'] = len(manifests) > 16
        if 'config' in doc:
            result['config'] = diagnostic_descriptor(doc['config'])
    return result


def write_candidate_diagnostics(directory, report):
    # Separate from normal evidence. Upload only this exact, sanitized file.
    path = directory.parent / 'candidate-digest-diagnostics.json'
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    temporary.replace(path)


def clean_build_source(directory, phase):
    """Require a pristine production source, including ignored entries.
    No generated package bytes, local cache or credentials may be in the context.
    Export only counts, never local paths or Git config.
    """
    _, commit = checkout()
    require(phase in ('before', 'after'), 'Invalid source checkpoint')
    status = output('git', 'status', '--porcelain=v1', '-z', '--untracked-files=all', '--ignored=matching')
    count = len([x for x in status.split(b'\0') if x])
    path = directory.parent / 'candidate-digest-diagnostics.json'
    report = G['strict_json'](path.read_bytes()) if path.exists() else {
        'schemaVersion': 1, 'diagnosticOnly': True, 'releaseApproved': False,
        'commit': commit, 'checkpoint': 'source-preflight'}
    report.setdefault('sourceChecks', {})[phase] = {'clean': not status, 'statusRecords': count}
    write_candidate_diagnostics(directory, report)
    require(not status, 'Production build source contains changed, untracked or ignored entries')
    # git status refreshes the index before this independent tracked-byte check.
    cmd('git', 'diff-index', '--quiet', 'HEAD', '--')
    print('PASS: pristine production build source (' + phase + ')')


def provenance_diagnostic(meta, commit):
    # Use the exact metadata consumed by verify_server_image, not a second
    # potentially different registry provenance serializer.
    try:
        prov = G['_provenance'](meta)
    except (AttributeError, TypeError):
        prov = None
    if not prov:
        return {'revisionState':'missing', 'signedInputContext':False,
                'frontendParameters':G['frontend_parameter_diagnostic'](None, REQ['serverImage'])}
    vcs = prov.get('vcs')
    revision = vcs.get('revision') if isinstance(vcs, dict) else None
    state = ('exact' if revision == commit else 'dirty' if revision == commit + '-dirty'
             else 'missing' if revision is None else 'different')
    args = prov.get('args') if isinstance(prov.get('args'), dict) else {}
    locals_list = prov.get('locals')
    names = [x.get('name') for x in locals_list if isinstance(x, dict)] if isinstance(locals_list, list) else []
    contexts = [k for k in args if k.startswith(('context:', 'input:', 'input-metadata:'))]
    return {'revisionState':state,
            'signedInputContext':args.get('context:release-input') == 'local:release-input',
            'signedInputLocal': 'release-input' in names,
            'contextParameterCount':len(contexts),
            'unexpectedLocalCount':sum(x not in ('context','dockerfile','release-input') for x in names),
            'releaseIndexArgumentPresent': 'build-arg:PATCHPLAN_RELEASE_INDEX_SHA256' in args,
            'frontendParameters':G['frontend_parameter_diagnostic'](prov.get('args'), REQ['serverImage'])}


def print_frontend_diagnostic(projection):
    # All fields are fixed labels, counts, or public option names from the
    # diagnostic vocabulary. Never print an untrusted key/value directly.
    print('K37 diagnostic: provenance frontend parameters: '
          + json.dumps(projection['frontendParameters'], sort_keys=True), file=sys.stderr)


def compare_scan(report):
    baseline = {'CRITICAL':1, 'HIGH':37, 'MEDIUM':117, 'LOW':91, 'UNKNOWN':10}
    counts = dict.fromkeys(baseline, 0)
    npm_tar = trivy_high = fixed_high = 0
    for target in report.get('Results') or []:
        for v in target.get('Vulnerabilities') or []:
            severity = v.get('Severity')
            require(severity in counts, 'Unknown scan severity')
            counts[severity] += 1
            if severity == 'HIGH':
                fixed_high += bool(v.get('FixedVersion'))
                npm_tar += v.get('PkgPath') == 'usr/local/lib/node_modules/npm/node_modules/tar/package.json'
                trivy_high += target.get('Target') == 'usr/local/bin/trivy'
    return {'baseline':baseline, 'current':counts,
            'delta':{k:counts[k]-baseline[k] for k in baseline},
            'npmTarHigh':npm_tar, 'trivyHigh':trivy_high, 'highWithFix':fixed_high,
            'baselineNpmTarHigh':22, 'baselineTrivyHigh':6, 'baselineHighWithFix':28,
            'baselineScanSha256':'07f3a3b5baf264c5fb46508e11b194cc4fd537ee735c8bc94b5107a2018cd376'}


def scan_diagnostics(directory):
    """Export a bounded CVE/package projection even when provenance blocks approval.
    Neither raw image config, registry credentials, nor full scanner output is exported.
    """
    info, image, config = candidate_image(directory)
    report = G['strict_json']((directory / 'scan/server-image.trivy.json').read_bytes())
    md = report.get('Metadata') or {}
    identity = (report.get('ArtifactName') == image['ref'] and md.get('ImageID') == image['imageId']
                and image['ref'] in (md.get('RepoDigests') or []))
    findings = []
    # Only public vulnerability IDs and the affected dependency fields for the
    # specific MiniZip CVE. Unknown/free-text values are not copied.
    def field(value, pattern):
        return value if isinstance(value,str) and re.fullmatch(pattern,value) else None
    for result in report.get('Results') or []:
        for vuln in result.get('Vulnerabilities') or []:
            if vuln.get('Severity') != 'CRITICAL':
                continue
            cve = field(vuln.get('VulnerabilityID'), r'CVE-[0-9]{4}-[0-9]{4,12}')
            item = {'id': cve, 'severity':'CRITICAL',
                    'osPackage': result.get('Class') == 'os-pkgs'}
            if cve == 'CVE-2023-45853' and item['osPackage']:
                for key in ('PkgName','SrcName'):
                    item[key] = field(vuln.get(key), r'[a-z0-9][a-z0-9+.-]{0,79}')
                for key in ('InstalledVersion','FixedVersion','SrcVersion'):
                    item[key] = field(vuln.get(key), r'[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,79}')
                item['debian'] = result.get('Type') == 'debian'
                item['status'] = field(vuln.get('Status'),r'[a-z_]{1,30}')
            findings.append(item)
    # Query the exact immutable, independently verified pulled image with no
    # network, write access or capabilities. Missing packages are explicit.
    packages = ('zlib1g','zlib1g-dev','minizip','libminizip1','libminizip-dev','python3-pyminizip')
    installed = {name:None for name in packages}
    inventory_ok = False
    if identity and info.get('configVerified') is True:
        try:
            raw = cmd('docker','run','--rm','--network','none','--read-only','--cap-drop','ALL',
                      '--security-opt','no-new-privileges:true','--entrypoint','/usr/bin/dpkg-query',
                      image['ref'],'-W','-f=${Package}\t${Version}\t${db:Status-Abbrev}\n',
                      capture=True,stderr=subprocess.PIPE,timeout=60).stdout
            for line in raw.decode('utf-8').splitlines():
                cols=line.split('\t')
                if len(cols)==3 and cols[0] in installed and cols[2].startswith('ii'):
                    installed[cols[0]]=field(cols[1], r'[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,79}')
            inventory_ok = True
        except (OSError,ValueError,subprocess.SubprocessError):
            pass
    review = MINIZIP['result']('not-required')
    if any(f['id'] == 'CVE-2023-45853' for f in findings):
        review = MINIZIP['result']('identity-not-verified')
        if identity and info.get('configVerified') is True:
            try:
                receipt = G['strict_json']((directory / G['CONFIG_VERIFICATION_FILE']).read_bytes())
                if G['verify_config_receipt'](receipt, image, info['commit'], config['size']):
                    review = MINIZIP['review_image'](image['ref'], receipt['localId'], directory.parent, inspector=POLICY['inspect_frozen'])
            except (OSError, ValueError, KeyError, TypeError):
                pass
    path = directory.parent / 'candidate-digest-diagnostics.json'
    diag = G['strict_json'](path.read_bytes())
    if identity and info.get('configVerified') is True:
        diag['comparisonK376'] = compare_scan(report)
    diag['scanReview']={'identityMatches':identity,'criticalCount':len(findings),
        'criticalFindings':findings[:64],'truncated':len(findings)>64,
        'debianInventoryVerified':inventory_ok,'relevantInstalledPackages':installed if inventory_ok else {},
        'miniZipReview':review}
    comparison = POLICY['compare'](report)
    diag['comparisonK3771'] = comparison
    comparison['archiveRequirementMet'] = (not comparison['requiresIndependentReview'] or
        (inventory_ok and POLICY['review_ok'](review,installed)))
    write_candidate_diagnostics(directory,diag)
    require(identity and info.get('configVerified') is True and comparison['passed']
            and comparison['archiveRequirementMet'], 'K37.10 candidate review failed. Inspect comparisonK3771.')


def candidate_manifest(directory):
    repo, commit = checkout()
    ref = 'ghcr.io/' + repo.lower() + '-candidate'
    metadata_raw = (directory / 'build/server-image.metadata.json').read_bytes()
    meta = G['strict_json'](metadata_raw)
    require(isinstance(meta, dict), 'Buildx metadata is not an object')
    path = directory.parent / 'candidate-digest-diagnostics.json'
    report = G['strict_json'](path.read_bytes()) if path.exists() else {
        'schemaVersion': 1, 'diagnosticOnly': True, 'releaseApproved': False, 'commit': commit}
    report.update(checkpoint='metadata-read', metadata=diagnostic_metadata(metadata_raw, meta),
                  provenance=provenance_diagnostic(meta, commit))
    write_candidate_diagnostics(directory, report)
    print_frontend_diagnostic(report['provenance'])
    expected = report['metadata']['configDigest']
    print('K37 diagnostic: Buildx metadata config digest:', expected['state'],
          expected['digest'] or '(not available)', file=sys.stderr)
    index = meta.get('containerimage.digest', '')
    require(G['full_digest'](index), 'Buildx did not record an output digest')
    top = raw_manifest(ref + '@' + index, index)
    report.update(checkpoint='index-verified', index=diagnostic_document(top, G['strict_json'](top)))
    write_candidate_diagnostics(directory, report)
    sub = select_manifest(top)
    require(sub is not None, 'Expected OCI index with BuildKit provenance')
    raw = raw_manifest(ref + '@' + sub, sub)
    manifest = G['strict_json'](raw)
    actual = diagnostic_digest(manifest.get('config') if isinstance(manifest, dict) else None, 'digest')
    report.update(checkpoint='manifest-verified', manifest=diagnostic_document(raw, manifest),
                  selectedManifestDigest=sub,
                  configDigestMatches=expected['state'] == 'valid' and actual['state'] == 'valid'
                  and expected['digest'] == actual['digest'])
    write_candidate_diagnostics(directory, report)
    print('K37 diagnostic: Registry index digest:', index, file=sys.stderr)
    print('K37 diagnostic: Registry selected manifest digest:', sub, file=sys.stderr)
    print('K37 diagnostic: Registry manifest config digest:', actual['state'],
          actual['digest'] or '(not available)', file=sys.stderr)
    config = actual['digest']
    image = dict(ref=ref + '@' + sub, indexDigest=index, manifestDigest=sub,
                 imageId=config, platform='linux/amd64')
    _, binding = G['image_binding'](meta, raw, top, image)
    report.update(configDigestSource=binding, configVerified=False)
    write_candidate_diagnostics(directory, report)
    (directory / 'image').mkdir(exist_ok=True)
    (directory / 'image/index.json').write_bytes(top)
    (directory / 'image/manifest.json').write_bytes(raw)
    data = dict(commit=commit, ref=ref, indexDigest=index, manifestDigest=sub, imageId=config,
                configDigestSource=binding, configVerified=False, releaseApproved=False)
    (directory / 'candidate.json').write_text(json.dumps(data, sort_keys=True, indent=2) + '\n')
    print(ref + '@' + sub)


def candidate_image(directory):
    repo, commit = checkout()
    info = G['strict_json']((directory / 'candidate.json').read_bytes())
    expected_ref = 'ghcr.io/' + repo.lower() + '-candidate'
    require(info['commit'] == commit and info['ref'] == expected_ref and info.get('releaseApproved') is False,
            'Wrong candidate')
    image = {'ref': expected_ref + '@' + info['manifestDigest'], 'indexDigest': info['indexDigest'],
             'indexFile': 'image/index.json', 'manifestDigest': info['manifestDigest'],
             'manifestFile': 'image/manifest.json', 'imageId': info['imageId'], 'platform': 'linux/amd64'}
    metadata = G['strict_json']((directory / 'build/server-image.metadata.json').read_bytes())
    config, binding = G['image_binding'](metadata, (directory / image['manifestFile']).read_bytes(),
                                        (directory / image['indexFile']).read_bytes(), image)
    require(info['configDigestSource'] == binding, 'Candidate config digest source differs')
    return info, image, config


def verify_config_and_local(image, commit, config):
    """Hash the actual registry config blob and check the exact pulled platform image.

    Skopeo --config --raw returns ConfigBlob bytes, not a JSON reserialization.
    Raw config can include environment/history; never print or persist it. The
    runner-local Docker login authfile is reused without exposing its contents.
    """
    ref = image['ref']
    require(ref.endswith('@' + image['manifestDigest']) and G['descriptor_valid'](config, G['CONFIG_TYPES'])
            and config['digest'] == image['imageId'], 'Invalid config verification target')
    auth = Path(os.environ['DOCKER_CONFIG']) / 'config.json'
    require(auth.is_file(), 'Missing runner-local registry authentication')
    raw = cmd('skopeo', 'inspect', '--authfile', str(auth), '--config', '--raw', 'docker://' + ref,
              capture=True, stderr=subprocess.PIPE).stdout
    require(len(raw) == config['size'] and 'sha256:' + sha(raw) == image['imageId'],
            'Registry config blob size or SHA-256 differs from the verified manifest')
    config_doc = G['strict_json'](raw)
    require(isinstance(config_doc, dict) and config_doc.get('os') == 'linux' and
            config_doc.get('architecture') == 'amd64' and image['platform'] == 'linux/amd64',
            'Registry config platform differs from the selected manifest')
    # Inspect only the pulled digest reference and the four identity fields.
    # Some Docker containerd stores use the platform manifest as .Id. A known
    # manifest ID is accepted ONLY alongside the independently hashed config;
    # never report a manifest/index digest as the OCI config ID in evidence.
    fmt = '{"localId":{{json .Id}},"os":{{json .Os}},"architecture":{{json .Architecture}},"repoDigests":{{json .RepoDigests}}}'
    local = G['strict_json'](cmd('docker', 'image', 'inspect', '--format', fmt, ref,
                               capture=True, stderr=subprocess.PIPE).stdout)
    require(isinstance(local, dict) and local.get('os') == 'linux' and local.get('architecture') == 'amd64'
            and isinstance(local.get('repoDigests'), list) and ref in local['repoDigests']
            and local.get('localId') in (image['imageId'], image['manifestDigest']),
            'Pulled image platform, immutable reference or local ID differs from verified manifest/config')
    return G['config_receipt'](image, commit, len(raw), local['localId'])


def verify_candidate_config(directory):
    info, image, config = candidate_image(directory)
    receipt = verify_config_and_local(image, info['commit'], config)
    path = directory / G['CONFIG_VERIFICATION_FILE']
    path.write_text(json.dumps(receipt, sort_keys=True, indent=2) + '\n')
    info['configVerified'] = True
    (directory / 'candidate.json').write_text(json.dumps(info, sort_keys=True, indent=2) + '\n')
    report = G['strict_json']((directory.parent / 'candidate-digest-diagnostics.json').read_bytes())
    report.update(checkpoint='config-verified', configVerified=True, localId=receipt['localId'],
                  configBlobSha256=receipt['imageId'], configBlobSize=receipt['configSize'])
    write_candidate_diagnostics(directory, report)
    print('PASS: registry config bytes and local digest-pinned image identity verified')


def artifact_ref(directory, name):
    return {'file': name, 'sha256': sha((directory / name).read_bytes())}



def export_scan(raw_path, destination):
    """Keep every scan result and identity field; do not export raw image config.

    Trivy JSON may carry Metadata.ImageConfig (including environment/history).
    It is not needed by the release gate and stays runner-local only. No finding,
    package, severity, report identity, or timestamp may be filtered here.
    """
    report = G['strict_json'](raw_path.read_bytes())
    require(isinstance(report, dict) and isinstance(report.get('Metadata'), dict)
            and isinstance(report.get('Results'), list), 'Malformed scan report')
    report['Metadata'].pop('ImageConfig', None)
    with destination.open('x') as out:
        json.dump(report, out, sort_keys=True, indent=2)
        out.write('\n')


def inspect_candidate(directory, started, index_sha):
    require(re.fullmatch(r'[a-f0-9]{64}', index_sha), 'Invalid signed release index hash')
    info, image, config = candidate_image(directory)
    commit = info['commit']
    expected_ref = info['ref']
    pub, _, _ = keys()
    require(info.get('configVerified') is True, 'Candidate config has not been independently verified')
    image['configVerification'] = artifact_ref(directory, G['CONFIG_VERIFICATION_FILE'])
    failures, images = G['check_dockerfile']((ROOT / 'Dockerfile').read_text())
    require(not failures, 'Dockerfile pinning failed')
    meta = artifact_ref(directory, 'build/server-image.metadata.json')
    scan = artifact_ref(directory, 'scan/server-image.trivy.json')
    tree = output('git', 'rev-parse', 'HEAD^{tree}').decode().strip()
    df = sha((ROOT / 'Dockerfile').read_bytes())
    doc = {'build': {'dockerfile': 'Dockerfile', 'dockerfileSha256': df, 'sourceTree': tree,
                     'target': None, 'platform': 'linux/amd64',
                     'buildArgs': {'PATCHPLAN_PACKAGES': 'prebuilt', 'PATCHPLAN_RELEASE_PUBKEY': pub, 'PATCHPLAN_RELEASE_INDEX_SHA256': index_sha},
                     'buildContexts': {'release-input': index_sha}, 'baseImages': [{'ref': x.split('@')[0], 'digest': x.split('@')[1]} for x in images],
                     'metadata': meta},
           'image': image,
           'scan': {'scanner': 'trivy', 'version': (directory / 'scan/version.txt').read_text().strip(),
                    'target': expected_ref + '@' + info['manifestDigest'], 'report': scan, 'exceptions': []},
           'startedAt': started, 'finishedAt': (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=1)).strftime('%Y-%m-%dT%H:%M:%SZ')}
    # Refresh the projection just before the gate evaluates the same hashed
    # metadata; preserve it even if the gate blocks the candidate.
    raw_meta = (directory / 'build/server-image.metadata.json').read_bytes()
    require(sha(raw_meta) == meta['sha256'], 'Build metadata changed before verification')
    report = G['strict_json']((directory.parent / 'candidate-digest-diagnostics.json').read_bytes())
    report.update(provenance=provenance_diagnostic(G['strict_json'](raw_meta), commit),
                  checkpoint='gate-inspection')
    write_candidate_diagnostics(directory, report)
    errors = []
    def check(ok, message):
        if not ok:
            errors.append(message)
        return bool(ok)
    G['verify_server_image'](doc, directory, 'Candidate', {'dockerfileSha256': df, 'sourceTree': tree,
        'gitCommit': commit, 'releasePubkey': pub, 'releaseIndexSha256': index_sha}, images, REQ['serverImage'], V, check)
    # An unapproved candidate can be retained for review of CRITICAL findings. The
    # real release gate below has no such filtering and requires signed exceptions.
    review = [e for e in errors if e.startswith('Candidate: unresolved CRITICAL findings without a written exception:')]
    blockers = [e for e in errors if e not in review]
    # Do not echo arbitrary provenance/scan fields into public job logs.
    # The first diagnostic clause describes the failed check without its value.
    safe_errors = [': '.join(e.split(': ', 2)[:2]) for e in blockers]
    report['candidateGate'] = {'blocked':bool(blockers), 'blockerCount':len(blockers),
                               'criticalReviewRequired':bool(review)}
    write_candidate_diagnostics(directory, report)
    print_frontend_diagnostic(report['provenance'])
    require(not blockers, 'Candidate provenance/scan invalid: ' + '; '.join(safe_errors))
    for e in review:
        ids = re.findall(r'\bCVE-[0-9]{4}-[0-9]{4,12}\b', e)
        print('REVIEW REQUIRED: unresolved CRITICAL findings; public CVE IDs:', ', '.join(ids) or '(see scan report)')
    info['criticalReviewRequired'] = bool(review)
    info['releaseIndexSha256'] = index_sha
    info['releaseApproved'] = False
    (directory / 'candidate.json').write_text(json.dumps(info, sort_keys=True, indent=2) + '\n')
    report = G['strict_json']((directory.parent / 'candidate-digest-diagnostics.json').read_bytes())
    report.update(checkpoint='scan-verified', scanIdentityVerified=True)
    write_candidate_diagnostics(directory, report)
    print('Candidate build/scan bound to exact digest; NOT RELEASE-APPROVED')


def safe_extract(archive, destination):
    """Untrusted private evidence archive: only evidence grammar, no traversal or links."""
    require(not destination.exists(), 'Evidence destination already exists')
    destination.mkdir(mode=0o700, parents=True)
    allowed_platforms = {p['id'] for p in REQ['platforms']}
    total, seen = 0, set()
    with zipfile.ZipFile(archive) as z:
        require(len(z.infolist()) <= 2000, 'Too many evidence entries')
        for i in z.infolist():
            name = i.filename.rstrip('/')
            parts = name.split('/')
            require(name and not any(p in ('', '.', '..') for p in parts) and
                    all(re.fullmatch(r'[A-Za-z0-9._-]{1,160}', p) for p in parts) and
                    '\\' not in name and not name.startswith('/'), 'Unsafe evidence ZIP path')
            mode = (i.external_attr >> 16) & 0xffff
            require(stat.S_IFMT(mode) in (0, stat.S_IFDIR if i.is_dir() else stat.S_IFREG),
                    'Evidence ZIP contains a nonregular entry')
            require(name.casefold() not in seen, 'Duplicate or case-colliding evidence ZIP entry')
            seen.add(name.casefold())
            if i.is_dir():
                require(parts[0] in ('logs', 'build', 'scan', 'image', 'attestations'), 'Unexpected evidence directory')
                continue
            ok = (len(parts) == 1 and any(name in (p + '.json', p + '.json.sig') for p in allowed_platforms)
                  or len(parts) == 3 and parts[0] == 'logs' and parts[1] in allowed_platforms and
                  (parts[2].endswith('.log') or parts[2].endswith('.result.json'))
                  or len(parts) == 2 and parts[0] in ('build', 'scan', 'image', 'attestations')
                  and parts[1].endswith(('.json', '.jsonl', '.txt')))
            require(ok, 'Unexpected evidence file')
            total += i.file_size
            require(total <= MAX_EVIDENCE and i.file_size <= 96 * 1024 * 1024, 'Evidence archive exceeds size limits')
            out = destination.joinpath(*parts)
            out.parent.mkdir(parents=True, exist_ok=True)
            with z.open(i) as src, out.open('xb') as dst:
                while chunk := src.read(65536):
                    dst.write(chunk)
    print('Private evidence archive validated and extracted')


def private_evidence(repo, artifact, archive, destination):
    require(REPO.fullmatch(repo) and NUMBER.fullmatch(artifact), 'Invalid private evidence repository or artifact ID')
    require(repo.lower() != os.environ.get('GITHUB_REPOSITORY', '').lower(), 'Evidence repository must be separate')
    require(api('repos/' + repo).get('private') is True, 'Evidence repository must be private')
    a = api(f'repos/{repo}/actions/artifacts/{artifact}')
    require(a.get('name') == 'patchplan-release-evidence' and a.get('expired') is False and
            0 < a.get('size_in_bytes', 0) <= MAX_EVIDENCE, 'Wrong, expired or oversized evidence artifact')
    with archive.open('xb') as f:
        cmd('gh', 'api', f'repos/{repo}/actions/artifacts/{artifact}/zip', stdout=f)
    if a.get('digest'):
        require(a['digest'] == 'sha256:' + sha(archive.read_bytes()), 'Evidence download digest mismatch')
    safe_extract(archive, destination)


def promotion_preflight(evidence, packages, candidate_index):
    repo, commit = checkout()
    pub, accept, _ = keys()
    require(DIGEST.fullmatch(candidate_index), 'Candidate must be an exact index digest')
    # Gate performs full cryptographic verification of all 12 platform documents;
    # neither signing-only scope nor a fabricated CI PASS is accepted.
    # Gate diagnostics can contain details from private evidence. Keep them
    # local to the protected runner and never publish them in public CI logs.
    gate = subprocess.run([sys.executable, '-I', str(ROOT / 'scripts/release-gate.py'), str(packages),
        '--pubkey', pub, '--dockerfile', 'Dockerfile', '--evidence', str(evidence),
        '--evidence-pubkey', accept, '--git-commit', commit], capture_output=True)
    (packages.parent / 'release-gate.log').write_bytes(gate.stdout + gate.stderr)
    require(gate.returncode == 0, 'Full release gate refused; run it locally with the private evidence to review blockers')
    doc = json.loads((evidence / 'server-image.json').read_text())
    img = doc['image']
    staging = 'ghcr.io/' + repo.lower() + '-candidate'
    require(img['indexDigest'] == candidate_index and img['ref'] == staging + '@' + img['manifestDigest'] and
            doc['scan']['target'] == img['ref'], 'Evidence does not approve the selected private candidate')
    report = json.loads((evidence / doc['scan']['report']['file']).read_text())
    age = dt.datetime.now(dt.timezone.utc) - G['_report_time'](report['CreatedAt'])
    require(dt.timedelta(minutes=-5) <= age <= dt.timedelta(days=7), 'Scan older than seven days or future-dated; rescan and re-sign')
    require(POLICY['compare'](report)['passed'], 'K37.10 scanner policy failed at promotion')
    # Bind packages extracted from the private candidate AND its frozen index.
    top = raw_manifest(staging + '@' + candidate_index, candidate_index)
    require(select_manifest(top) == img['manifestDigest'], 'Registry candidate differs from accepted manifest')
    raw = raw_manifest(img['ref'], img['manifestDigest'])
    # The full signed gate checked the same raw files, config receipt and scan.
    # Independently re-verify the registry bytes and the actual local pull on
    # this protected runner. An offline receipt alone cannot authorize copying.
    meta = G['strict_json']((evidence / doc['build']['metadata']['file']).read_bytes())
    config, _ = G['image_binding'](meta, raw, top, img)
    require(isinstance(img.get('configVerification'), dict) and
            img['configVerification'].get('file') == G['CONFIG_VERIFICATION_FILE'],
            'Production promotion requires signed config verification receipt')
    verify_config_and_local(img, commit, config)
    print('PASS: full release gate, selected registry index, exact manifest/config, local pull, and fresh scan')


def resolve_index(index):
    repo, _ = checkout()
    require(DIGEST.fullmatch(index), 'Candidate must be an exact index digest')
    staging = 'ghcr.io/' + repo.lower() + '-candidate'
    raw = raw_manifest(staging + '@' + index, index)
    sub = select_manifest(raw)
    require(sub is not None, 'Candidate is not a provenance-bearing OCI index')
    print(staging + '@' + sub)


def check_published(index):
    repo, _ = checkout()
    version = json.loads((ROOT / 'package.json').read_text())['version']
    require(DIGEST.fullmatch(index), 'Invalid approved index digest')
    raw_manifest('ghcr.io/' + repo.lower() + ':' + version, index)
    print('PASS: production tag names the exact approved index')


def verify_candidate_attestation(index):
    repo, commit = checkout()
    require(DIGEST.fullmatch(index), 'Invalid approved index digest')
    cmd('gh', 'attestation', 'verify', 'oci://ghcr.io/' + repo.lower() + '-candidate@' + index,
        '--repo', repo, '--signer-workflow', repo + '/.github/workflows/production-candidate.yml',
        '--source-digest', commit, '--source-ref', 'refs/heads/main', '--deny-self-hosted-runners')
    print('PASS: candidate image attestation verified')


def no_release_tag():
    repo, _ = checkout()
    version = json.loads((ROOT / 'package.json').read_text())['version']
    # Package must pre-exist; no network/permission failure is interpreted as absence.
    ep = package_endpoint(False)
    api(ep)
    pages = json.loads(output('gh', 'api', '--paginate', '--slurp', ep + '/versions?per_page=100'))
    tags = {t for page in pages for v in page for t in (v.get('metadata', {}).get('container', {}).get('tags') or [])}
    require(version not in tags and 'v' + version not in tags, 'Production image version is already present; no overwrite')
    releases = json.loads(output('gh', 'api', '--paginate', '--slurp', f'repos/{repo}/releases?per_page=100'))
    require(not any(r.get('tag_name') == 'v' + version for page in releases for r in page),
            'Production GitHub release or draft already exists; no overwrite')
    proc = subprocess.run(['git', 'ls-remote', '--exit-code', '--tags', 'origin', 'refs/tags/v' + version],
                          capture_output=True)
    require(proc.returncode == 2, 'Release Git tag exists or remote check failed; no overwrite')
    print('PASS: production version and Git tag are not present')


def main():
    p = argparse.ArgumentParser(allow_abbrev=False)
    sub = p.add_subparsers(dest='operation', required=True)
    sub.add_parser('preflight')
    ci = sub.add_parser('verify-ci'); ci.add_argument('run'); ci.add_argument('directory', type=Path)
    sub.add_parser('private-candidate')
    m = sub.add_parser('candidate-manifest'); m.add_argument('directory', type=Path)
    m = sub.add_parser('verify-candidate-config'); m.add_argument('directory', type=Path)
    m = sub.add_parser('inspect-candidate'); m.add_argument('directory', type=Path); m.add_argument('started'); m.add_argument('index_sha')
    m = sub.add_parser('clean-build-source'); m.add_argument('directory',type=Path); m.add_argument('phase',choices=('before','after'))
    m = sub.add_parser('scan-diagnostics'); m.add_argument('directory',type=Path)
    m = sub.add_parser('export-scan'); m.add_argument('raw', type=Path); m.add_argument('destination', type=Path)
    ex = sub.add_parser('private-evidence'); ex.add_argument('repo'); ex.add_argument('artifact')
    ex.add_argument('archive', type=Path); ex.add_argument('directory', type=Path)
    pr = sub.add_parser('approve'); pr.add_argument('evidence', type=Path); pr.add_argument('packages', type=Path)
    pr.add_argument('index')
    sub.add_parser('no-release-tag')
    for operation in ('resolve-index', 'check-published', 'verify-candidate-attestation'):
        a = sub.add_parser(operation); a.add_argument('index')
    a = p.parse_args()
    if a.operation == 'preflight': checkout()
    elif a.operation == 'verify-ci': verify_ci(a.run, a.directory)
    elif a.operation == 'private-candidate': private_candidate()
    elif a.operation == 'candidate-manifest': candidate_manifest(a.directory)
    elif a.operation == 'verify-candidate-config': verify_candidate_config(a.directory)
    elif a.operation == 'inspect-candidate': inspect_candidate(a.directory, a.started, a.index_sha)
    elif a.operation == 'clean-build-source': clean_build_source(a.directory, a.phase)
    elif a.operation == 'scan-diagnostics': scan_diagnostics(a.directory)
    elif a.operation == 'export-scan': export_scan(a.raw, a.destination)
    elif a.operation == 'private-evidence': private_evidence(a.repo, a.artifact, a.archive, a.directory)
    elif a.operation == 'approve': promotion_preflight(a.evidence, a.packages, a.index)
    elif a.operation == 'no-release-tag': no_release_tag()
    elif a.operation == 'resolve-index': resolve_index(a.index)
    elif a.operation == 'check-published': check_published(a.index)
    elif a.operation == 'verify-candidate-attestation': verify_candidate_attestation(a.index)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.CalledProcessError, zipfile.BadZipFile) as exc:
        # Never dump full API responses, credentials or evidence logs on a public runner.
        print('K37 BLOCKED:', str(exc) if isinstance(exc, ValueError) else type(exc).__name__, file=sys.stderr)
        sys.exit(1)
