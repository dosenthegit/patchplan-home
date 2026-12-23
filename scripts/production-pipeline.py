#!/usr/bin/env python3
"""One release: find CI, build and test the candidate, collect evidence, approve, publish.

The decision about evidence stays in release-gate.py. This program adds what only GitHub and the
registry can prove, live and again before anything is written: attestations, runs, branch, reviewers,
registry bytes, a new scan, and what was published before. Used by .github/workflows/production-release.yml.
"""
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
REQ = json.loads((ROOT / 'release/acceptance-requirements.json').read_text())
DIGEST = re.compile(r'sha256:[a-f0-9]{64}')
COMMIT = re.compile(r'[a-f0-9]{40}')
REPO = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9][A-Za-z0-9._-]*')
NUMBER = re.compile(r'[1-9][0-9]{0,19}')
MAX_EVIDENCE = 128 * 1024 * 1024
WORKFLOW = '.github/workflows/production-release.yml'
CI_WORKFLOW = '.github/workflows/ci.yml'
ENVIRONMENTS = ('production-signing', 'production-publish')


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
    if not any(vals) and os.environ.get('GITHUB_JOB') in ('plan', 'accept', 'ledger'):
        # These jobs have no environment and thus not always its variables. They sign and publish
        # nothing; candidate and publish compare the variables with the same committed roots.
        vals = [r['publicKey'] for r in map(G['strict_json']((ROOT / 'release/trust-roots.json').read_bytes())['roots'].get, roles)]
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


def product_version():
    return json.loads((ROOT / 'package.json').read_text())['version']


def main_head(repo, commit, begun=False):
    """A new commit on main ends a release, unless its image has already been copied: then the release
    is finished from its own commit, which must still be part of main."""
    head = (api(f'repos/{repo}/git/ref/heads/main').get('object') or {}).get('sha')
    if begun and head != commit:
        require(api(f'repos/{repo}/compare/{commit}...main').get('status') == 'ahead', 'The release commit is no longer part of main')
        return
    require(head == commit, 'main has a newer commit. Start the release again from the current main')


def reviewers(repo):
    """The two approvals must exist in GitHub itself. This program never creates or changes a setting."""
    for name in ENVIRONMENTS:
        env = api(f'repos/{repo}/environments/{name}')
        rules = [x for x in env.get('protection_rules') or [] if x.get('type') == 'required_reviewers' and x.get('reviewers')]
        require(rules, f'Environment {name} has no required reviewer')
        branches = env.get('deployment_branch_policy') or {}
        if branches.get('custom_branch_policies') is True:
            found = api(f'repos/{repo}/environments/{name}/deployment-branch-policies').get('branch_policies') or []
            require([(b.get('name'), b.get('type', 'branch')) for b in found] == [('main', 'branch')], f'Environment {name} must allow only the branch main')
        else:
            require(branches.get('protected_branches') is True, f'Environment {name} must be limited to main')
    print('PASS: both environments need a reviewer and allow only main')


def start(version):
    """Before anything is signed: intent, exact main, reviewers and versions."""
    repo, commit = checkout()
    require(version == product_version(), f'The release was started for {version!r}, but package.json says {product_version()}')
    main_head(repo, commit)
    reviewers(repo)
    ledger = [r for r in G['published_packages'](commit, require)]
    require(version not in {r['product'] for r in ledger}, f'Version {version} is already published. Raise the version in a reviewed commit')
    newest = max((tuple(map(int, r['product'].split('.'))) for r in ledger), default=(0,))
    require(tuple(map(int, version.split('.'))) > newest, 'The product version is lower than a published one')
    begun = [name for name, there in (('image tag', registry_index(repo, version)), ('Git tag', git_tag(version)), ('GitHub release or draft', releases_of(repo, version))) if there]
    require(not begun, f'Version {version} has already been published or its publication was interrupted: {", ".join(begun)} exists. '
                       'Finish it in the same run (Re-run failed jobs), or raise the version; see docs/PRODUCTION-RELEASE.md, Recovery')
    print('PASS: release', version, 'of commit', commit)


def attested(subject, workflow, commit, run, attempt, repo):
    """Verify a GitHub attestation live. gh checks signature, repository, workflow, commit, branch and
    runner; the certificate of that verified result must also name exactly this run and attempt."""
    raw = output('gh', 'attestation', 'verify', subject, '--repo', repo, '--signer-workflow', repo + '/' + workflow, '--signer-digest', commit,
                 '--source-digest', commit, '--source-ref', 'refs/heads/main', '--deny-self-hosted-runners', '--format', 'json')
    results = G['strict_json'](raw)
    require(isinstance(results, list) and results, 'No verified attestation')
    wanted = f'https://github.com/{repo}/actions/runs/{run}/attempts/{attempt}'
    for x in results:
        c = ((x.get('verificationResult') or {}).get('signature') or {}).get('certificate') or {}
        if (c.get('runInvocationURI') == wanted and c.get('runnerEnvironment') == 'github-hosted' and c.get('sourceRepositoryDigest') == commit
                and c.get('sourceRepositoryRef') == 'refs/heads/main' and str(c.get('sourceRepositoryURI', '')).lower() == f'https://github.com/{repo}'.lower()):
            return
    raise ValueError('The attestation is from another run or attempt')


def artifact(repo, commit, run, name, destination, allowed):
    """Exactly one artifact of this run, by its ID and digest; never the newest one with a fitting name."""
    require(NUMBER.fullmatch(str(run)), 'Invalid run')
    found = [a for a in api(f'repos/{repo}/actions/runs/{run}/artifacts?per_page=100&name={name}').get('artifacts') or [] if a.get('name') == name]
    require(len(found) == 1, f'Expected exactly one artifact {name} in run {run}')
    a = found[0]
    source = a.get('workflow_run') or {}
    require(a.get('expired') is False and type(a.get('id')) is int and 0 < a.get('size_in_bytes', 0) <= MAX_EVIDENCE and DIGEST.fullmatch(str(a.get('digest')))
            and str(source.get('id')) == str(run) and source.get('head_sha') == commit and source.get('head_branch') == 'main', f'Artifact {name} is expired, too large or from another run')
    archive = destination.with_name(destination.name + '.zip')
    with archive.open('xb') as f:
        cmd('gh', 'api', f"repos/{repo}/actions/artifacts/{a['id']}/zip", stdout=f)
    require('sha256:' + sha(archive.read_bytes()) == a['digest'], 'Artifact download differs from its digest')
    safe_extract(archive, destination, allowed)


def trusted_run(run, repo, commit):
    require(run.get('head_sha') == commit and run.get('head_branch') == 'main' and
            str(run.get('path', '')).split('@')[0] == CI_WORKFLOW and run.get('event') in ('push', 'workflow_dispatch') and
            run.get('status') == 'completed' and run.get('conclusion') == 'success' and
            (run.get('head_repository') or {}).get('full_name', '').lower() == repo.lower() and
            NUMBER.fullmatch(str(run.get('id'))) and type(run.get('run_attempt')) is int, 'No successful trusted CI for the exact release commit')


def find_ci(repo, commit):
    """The newest complete CI of exactly this commit on main. Nothing is started or waited for here."""
    runs = api(f'repos/{repo}/actions/workflows/ci.yml/runs?head_sha={commit}&branch=main&per_page=100').get('workflow_runs') or []
    good = []
    for run in runs:
        try:
            trusted_run(run, repo, commit)
            good.append(run)
        except ValueError:
            continue
    if not good:
        waiting = any(r.get('head_sha') == commit and r.get('status') != 'completed' for r in runs)
        raise ValueError('CI for this commit is still running. Start the release again when it is green' if waiting else
                         'There is no green CI for this commit. Run the workflow "ci" on main, then start the release again')
    return max(good, key=lambda r: r['id'])


def verify_ci(destination, run_id=None):
    """Find or repeat: the run, every job as GitHub reports it, the artifact, its attestation, the contract."""
    repo, commit = checkout()
    run = api(f'repos/{repo}/actions/runs/{run_id}') if run_id else find_ci(repo, commit)
    trusted_run(run, repo, commit)
    require(run_id is None or str(run['id']) == str(run_id), 'Another CI run')
    number, attempt = str(run['id']), run['run_attempt']
    contract = json.loads((ROOT / 'release/ci-contract.json').read_text())
    listing = api(f'repos/{repo}/actions/runs/{number}/attempts/{attempt}/jobs?per_page=100')
    jobs = {j.get('name'): j for j in listing.get('jobs') or []}
    require(listing.get('total_count') == len(jobs) and set(jobs) == {*contract['jobs'], 'release-readiness'}, 'CI jobs differ from the contract')
    for name, j in jobs.items():
        require(j.get('status') == 'completed' and j.get('conclusion') == 'success' and j.get('head_sha') == commit and j.get('runner_group_name') == 'GitHub Actions',
                f'CI job {name} is not a success on a GitHub-hosted runner')
        require(all(x.get('conclusion') in ('success', 'skipped') for x in j.get('steps') or [{}]), f'CI job {name} has a step without success')
    artifact(repo, commit, number, f'ci-results-{attempt}', destination, r'ci-results\.json')
    file = destination / 'ci-results.json'
    attested(file, CI_WORKFLOW, commit, number, attempt, repo)
    problems = []
    doc = G['strict_json'](file.read_bytes())
    G['check_ci'](doc, contract, dict(repository=repo, commit=commit, run=number, attempt=attempt, ref='refs/heads/main'), lambda ok, message: ok or problems.append(message))
    require(not problems, '; '.join(problems[:5]))
    print(f'PASS: CI run {number}, attempt {attempt}: exact commit, every job and test of the contract, live attestation')
    return doc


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


# Diagnostics are deliberately a fixed-schema projection. Raw metadata,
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
    print('Candidate diagnostic: provenance frontend parameters: '
          + json.dumps(projection['frontendParameters'], sort_keys=True), file=sys.stderr)


def scan_check(directory, started, database):
    """The one CVE rule, right after a scan: complete, a current database, and no finding at all."""
    (directory / 'database.json').write_text(json.dumps({'startedAt': started, 'database': json.loads(database.read_bytes())}, sort_keys=True) + '\n')
    raw = (directory / 'server-image.trivy.json').read_bytes()
    report = G['strict_json'](raw)
    decision = G['scan_decision'](report, [], REQ['serverImage'])
    fresh = G['check_database']((directory / 'database.json').read_bytes(), report.get('CreatedAt'))
    bill = G['strict_json']((directory / 'server-image.cdx.json').read_bytes())
    complete = bill.get('bomFormat') == 'CycloneDX' and bool(bill.get('components')) and not bill.get('vulnerabilities')
    accepted = not decision['errors'] and not any(decision['counts'].values()) and fresh and complete
    # The findings are recorded before the step fails.
    (directory / 'summary.json').write_text(json.dumps({'imageId': (report.get('Metadata') or {}).get('ImageID'), 'scannedAt': report.get('CreatedAt'), 'severities': decision['counts'],
        'findings': [list(f) for f in decision['unresolved']], 'errors': decision['errors'], 'databaseCurrent': fresh, 'accepted': accepted}, indent=1, sort_keys=True) + '\n')
    require(accepted, 'CVE rule refused the scan: ' + '; '.join([*decision['errors'], *(f'{f[0]} in {f[1]} {f[2]}' for f in decision['unresolved'][:20]),
                                                                 *([] if fresh else ['the vulnerability database is not current']), *([] if complete else ['incomplete bill of materials'])]))
    print('PASS: complete scan with a current database and no finding of any severity:', sum(len(r.get('Packages') or []) for r in report['Results']), 'packages')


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
    print('Candidate diagnostic: Buildx metadata config digest:', expected['state'],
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
    print('Candidate diagnostic: Registry index digest:', index, file=sys.stderr)
    print('Candidate diagnostic: Registry selected manifest digest:', sub, file=sys.stderr)
    print('Candidate diagnostic: Registry manifest config digest:', actual['state'],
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
    # Do not echo arbitrary provenance/scan fields into public job logs.
    # The first diagnostic clause describes the failed check without its value.
    safe_errors = [': '.join(e.split(': ', 2)[:2]) for e in errors]
    report['candidateGate'] = {'blocked': bool(errors), 'blockerCount': len(errors)}
    write_candidate_diagnostics(directory, report)
    print_frontend_diagnostic(report['provenance'])
    require(not errors, 'Candidate provenance/scan invalid: ' + '; '.join(safe_errors))
    names = ('build/server-image.metadata.json', 'image/index.json', 'image/manifest.json', G['CONFIG_VERIFICATION_FILE'], 'scan/version.txt', 'scan/server-image.trivy.json', 'scan/server-image.cdx.json', 'scan/database.json', 'scan/summary.json')
    info.update(releaseIndexSha256=index_sha, releaseApproved=False, build=doc['build'], image=image, scan=doc['scan'], startedAt=started,
                files={n: sha((directory / n).read_bytes()) for n in names})
    (directory / 'candidate.json').write_text(json.dumps(info, sort_keys=True, indent=2) + '\n')
    report = G['strict_json']((directory.parent / 'candidate-digest-diagnostics.json').read_bytes())
    report.update(checkpoint='scan-verified', scanIdentityVerified=True)
    write_candidate_diagnostics(directory, report)
    print('Candidate build/scan bound to exact digest; NOT RELEASE-APPROVED')


CANDIDATE_FILE = r'candidate\.json|(build|image|scan)/[A-Za-z0-9._-]{1,80}'
EVIDENCE_FILE = r'release-evidence\.json|(ci|candidate|build|image|scan)/[A-Za-z0-9._-]{1,80}'


def read_candidate(directory, run, attempt):
    """The candidate of this release run, as attested, with all its files and nothing else."""
    repo, commit = checkout()
    attested(directory / 'candidate.json', WORKFLOW, commit, run, attempt, repo)
    info, image, config = candidate_image(directory)
    present = {p.relative_to(directory).as_posix() for p in directory.rglob('*') if p.is_file()} - {'candidate.json'}
    require(present == set(info['files']) and all(sha((directory / n).read_bytes()) == h for n, h in info['files'].items()), 'Candidate files differ from the attested list')
    attested('oci://' + info['ref'] + '@' + info['indexDigest'], WORKFLOW, commit, run, attempt, repo)
    return info, config


def fetch_candidate(directory, run, attempt):
    repo, commit = checkout()
    require(NUMBER.fullmatch(attempt), 'Invalid attempt')
    artifact(repo, commit, run, f'candidate-{attempt}-NOT-RELEASE-APPROVED', directory, CANDIDATE_FILE)
    info, _ = read_candidate(directory, run, attempt)
    print(info['image']['ref'])


def collect(candidate, packages, ci, agent, evidence, run, attempt):
    """Write the release evidence. It says READY only if the gate, run on the same files, says so too."""
    repo, commit = checkout()
    info, config = read_candidate(candidate, run, attempt)
    require(not evidence.exists(), 'Evidence already exists')
    risk = runpy.run_path(str(ROOT / 'scripts/risk-release.py'))
    # Registry bytes and the local pull are checked again on this machine.
    raw_manifest(info['ref'] + '@' + info['indexDigest'], info['indexDigest'])
    raw_manifest(info['image']['ref'], info['image']['manifestDigest'])
    verify_config_and_local(info['image'], commit, config)
    sources = {**{n: candidate / n for n in info['files']}, 'ci/ci-results.json': ci / 'ci-results.json', 'candidate/agent-container.json': agent}
    for name, source in sources.items():
        (evidence / name).parent.mkdir(parents=True, exist_ok=True)
        (evidence / name).write_bytes(source.read_bytes())
    index_raw = (packages / 'RELEASE-INDEX.json').read_bytes()
    package = json.loads((ROOT / 'package.json').read_text())
    done = json.loads((evidence / 'ci/ci-results.json').read_text())
    doc = {'schema': G['RELEASE_EVIDENCE'], 'state': 'READY', 'synthetic': False, 'product': 'patchplan-home', 'edition': 'home',
           'release': {'serverVersion': package['version'], 'agentVersion': package['agentVersion'], 'guardVersion': package['components']['guard'], 'apiVersion': package['components']['api'],
                       'gitCommit': commit, 'sourceTree': info['build']['sourceTree'], 'dockerfileSha256': info['build']['dockerfileSha256'], 'releaseIndexSha256': sha(index_raw),
                       'packages': {f['name']: f['sha256'] for f in json.loads(index_raw)['files']}},
           'workflow': {'repository': repo, 'path': WORKFLOW, 'run': str(run), 'attempt': int(os.environ['GITHUB_RUN_ATTEMPT']), 'candidateAttempt': int(attempt), 'ref': 'refs/heads/main'},
           'ci': {k: done[k] for k in ('run', 'attempt')}, 'policy': {'protectedSha256': risk['policy_digest'](ROOT, commit)},
           'plan': risk['plan'](ROOT, commit), 'build': info['build'], 'image': info['image'], 'scan': info['scan'],
           'files': {n: sha((evidence / n).read_bytes()) for n in sources},
           'startedAt': info['startedAt'], 'finishedAt': (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=1)).strftime('%Y-%m-%dT%H:%M:%SZ')}
    (evidence / 'release-evidence.json').write_text(json.dumps(doc, sort_keys=True, indent=1) + '\n')
    gate(evidence, packages, commit)
    print('READY: complete evidence for release', package['version'], 'of commit', commit, '- not published')


def gate(evidence, packages, commit):
    pub, _, _ = keys()
    done = subprocess.run([sys.executable, '-I', str(ROOT / 'scripts/release-gate.py'), str(packages), '--pubkey', pub, '--dockerfile', 'Dockerfile',
                           '--evidence', str(evidence), '--git-commit', commit], capture_output=True, text=True)
    print(done.stdout, end='')
    require(done.returncode == 0, 'The release gate refused the evidence')


def safe_extract(archive, destination, allowed):
    """Untrusted archive: only file names of the given form, no traversal, links or duplicates."""
    require(not destination.exists(), 'Destination already exists')
    destination.mkdir(mode=0o700, parents=True)
    total, seen = 0, set()
    with zipfile.ZipFile(archive) as z:
        require(len(z.infolist()) <= 200, 'Too many archive entries')
        for i in z.infolist():
            name = i.filename.rstrip('/')
            parts = name.split('/')
            require(name and not any(p in ('', '.', '..') for p in parts) and '\\' not in name and not name.startswith('/'), 'Unsafe path in archive')
            mode = (i.external_attr >> 16) & 0xffff
            require(stat.S_IFMT(mode) in (0, stat.S_IFDIR if i.is_dir() else stat.S_IFREG), 'Archive contains a nonregular entry')
            require(name.casefold() not in seen, 'Duplicate or case-colliding archive entry')
            seen.add(name.casefold())
            if i.is_dir():
                require(re.fullmatch(r'[a-z]{1,20}', name), 'Unexpected directory in archive')
                continue
            require(re.fullmatch(allowed, name), 'Unexpected file in archive')
            total += i.file_size
            require(total <= MAX_EVIDENCE and i.file_size <= 96 * 1024 * 1024, 'Archive exceeds size limits')
            out = destination.joinpath(*parts)
            out.parent.mkdir(parents=True, exist_ok=True)
            with z.open(i) as src, out.open('xb') as dst:
                while chunk := src.read(65536):
                    dst.write(chunk)


def fetch_evidence(directory, run, attempt):
    """The evidence of this release run, named by its attempt and verified by its attestation."""
    repo, commit = checkout()
    require(NUMBER.fullmatch(attempt), 'Invalid attempt')
    artifact(repo, commit, run, f'release-evidence-{attempt}', directory, EVIDENCE_FILE)
    attested(directory / 'release-evidence.json', WORKFLOW, commit, run, attempt, repo)
    doc = G['strict_json']((directory / 'release-evidence.json').read_bytes())
    require((doc['workflow']['run'], doc['workflow']['attempt'], doc['workflow']['path']) == (str(run), int(attempt), WORKFLOW), 'Evidence of another release run')
    print(doc['image']['ref'])


def approve(evidence, packages, scan, revision, run):
    """The only approval of a release. Everything is verified again, live, right before the first write."""
    repo, commit = checkout()
    doc = G['strict_json']((evidence / 'release-evidence.json').read_bytes())
    flow, img = doc['workflow'], doc['image']
    require(flow['run'] == str(run), 'Evidence of another run')
    # The revision comes from the protected environment. The workflow has already compared it with the
    # program of that revision; here it is bound to the evidence.
    risk = runpy.run_path(str(ROOT / 'scripts/risk-release.py'))
    require(doc['policy'] == {'protectedSha256': risk['approved_policy'](ROOT, revision, commit)}, 'The evidence was made with another release policy')
    main_head(repo, commit, registry_index(repo, product_version()) is not None)
    reviewers(repo)
    attested(evidence / 'release-evidence.json', WORKFLOW, commit, run, flow['attempt'], repo)
    staging = 'ghcr.io/' + repo.lower() + '-candidate'
    require(img['ref'] == staging + '@' + img['manifestDigest'], 'Evidence is for another registry')
    attested('oci://' + staging + '@' + img['indexDigest'], WORKFLOW, commit, run, flow['candidateAttempt'], repo)
    again = evidence.parent / 'ci-again'
    done = verify_ci(again, doc['ci']['run'])
    require(done['attempt'] == doc['ci']['attempt'] and sha((again / 'ci-results.json').read_bytes()) == doc['files']['ci/ci-results.json'], 'The CI run changed after the evidence was made')
    gate(evidence, packages, commit)
    top = raw_manifest(staging + '@' + img['indexDigest'], img['indexDigest'])
    require(select_manifest(top) == img['manifestDigest'], 'Registry candidate differs from the approved manifest')
    raw = raw_manifest(img['ref'], img['manifestDigest'])
    config, _ = G['image_binding'](G['strict_json']((evidence / doc['build']['metadata']['file']).read_bytes()), raw, top, img)
    verify_config_and_local(img, commit, config)
    # A new scan of the same digest, minutes old, with a database loaded now. Nothing is rebuilt.
    report = G['strict_json']((scan / 'server-image.trivy.json').read_bytes())
    summary = G['strict_json']((scan / 'summary.json').read_bytes())
    decision = G['scan_decision'](report, [], REQ['serverImage'])
    age = dt.datetime.now(dt.timezone.utc) - G['_report_time'](report['CreatedAt'])
    require(report.get('ArtifactName') == img['ref'] and (report.get('Metadata') or {}).get('ImageID') == img['imageId'] and dt.timedelta(minutes=-5) <= age <= dt.timedelta(hours=2),
            'The scan before publication is for another image or too old')
    require(not decision['errors'] and not any(decision['counts'].values()) and summary['accepted'] is True
            and G['check_database']((scan / 'database.json').read_bytes(), report['CreatedAt']), 'The CVE rule refused the scan before publication')
    print('APPROVED: evidence, live attestations, CI, registry bytes, local pull and a new scan agree')


def registry_index(repo, version):
    """Digest that the production tag names, or None. A failed question is never taken as absence."""
    endpoint = package_endpoint(False)
    api(endpoint)  # the package exists before the first release
    pages = json.loads(output('gh', 'api', '--paginate', '--slurp', endpoint + '/versions?per_page=100'))
    found = [v.get('name') for page in pages for v in page if {version, 'v' + version} & set(v.get('metadata', {}).get('container', {}).get('tags') or [])]
    require(len(found) <= 1 and all(DIGEST.fullmatch(str(x)) for x in found), 'The production tag cannot be identified')
    return found[0] if found else None


def git_tag(version):
    found = subprocess.run(['git', 'ls-remote', '--exit-code', '--tags', 'origin', 'refs/tags/v' + version], capture_output=True, text=True)
    require(found.returncode in (0, 2), 'The tags of the repository cannot be read')
    return found.stdout.split()[0] if found.returncode == 0 else None


def assets(release):
    return {a['name']: a.get('digest') for a in release.get('assets') or []}


def releases_of(repo, version):
    pages = json.loads(output('gh', 'api', '--paginate', '--slurp', f'repos/{repo}/releases?per_page=100'))
    return [r for page in pages for r in page if r.get('tag_name') == 'v' + version]


def expected_assets(packages, extra):
    return {p.name: 'sha256:' + sha(p.read_bytes()) for p in [*packages.iterdir(), extra]}


def publication_state(packages, notes, index):
    """new: nothing exists. copied, draft, published: an interrupted publication of exactly these bytes,
    to be finished. Everything else is refused: no tag, release or asset is ever replaced or deleted."""
    repo, commit = checkout()
    version = product_version()
    tag, git_ref = registry_index(repo, version), git_tag(version)
    releases = releases_of(repo, version)
    require(tag in (None, index), f'Production tag {version} already names other content ({tag}). It is never overwritten; raise the version')
    require(len(releases) <= 1 and git_ref in (None, commit), f'v{version} exists more than once or names another commit. Raise the version')
    if not releases:
        require(git_ref is None, f'Git tag v{version} exists without a release. Raise the version')
        return 'copied' if tag else 'new'
    release, wanted, found = releases[0], expected_assets(packages, notes), assets(releases[0])
    if release.get('draft') is not True:
        require(tag == index and git_ref == commit and found == wanted, f'Release v{version} is already published with other content. Raise the version')
        return 'published'
    require(tag == index and git_ref is None and release.get('target_commitish') == commit and set(found) <= set(wanted) and all(found[n] == wanted[n] for n in found),
            f'The draft of v{version} has other content. Keep it and investigate; see docs/PRODUCTION-RELEASE.md, Recovery')
    return 'draft'


def check_draft(packages, notes):
    """Every file arrived with its exact bytes, before the release becomes visible."""
    repo, commit = checkout()
    releases = releases_of(repo, product_version())
    require(len(releases) == 1 and releases[0].get('draft') is True and releases[0].get('target_commitish') == commit and assets(releases[0]) == expected_assets(packages, notes),
            'The draft release is incomplete or has other files')


def check_published(index):
    repo, _ = checkout()
    require(DIGEST.fullmatch(index), 'Invalid approved index digest')
    raw_manifest('ghcr.io/' + repo.lower() + ':' + product_version(), index)
    print('PASS: production tag names the exact approved index')


def receipt(evidence, packages, notes, destination, run):
    """What is really published, read back from GitHub and the registry. Attested by the workflow."""
    repo, commit = checkout()
    doc = json.loads((evidence / 'release-evidence.json').read_text())
    version, img = product_version(), doc['image']
    raw_manifest('ghcr.io/' + repo.lower() + ':' + version, img['indexDigest'])
    release = api(f'repos/{repo}/releases/tags/v{version}')
    require(release.get('draft') is False and assets(release) == expected_assets(packages, notes) and git_tag(version) == commit, 'The published release differs from the approved one')
    index_raw = (packages / 'RELEASE-INDEX.json').read_bytes()
    entry = {'product': version, 'packages': json.loads(index_raw)['version'], 'releaseIndexSha256': sha(index_raw), 'commit': commit}
    destination.write_text(json.dumps({'schema': 'patchplan-home-release-receipt-v1', 'state': 'PUBLISHED', 'repository': repo, 'ledgerEntry': entry, 'image': 'ghcr.io/' + repo.lower(),
        'indexDigest': img['indexDigest'], 'manifestDigest': img['manifestDigest'], 'assets': assets(release), 'evidenceSha256': sha((evidence / 'release-evidence.json').read_bytes()),
        'policy': doc['policy'], 'run': str(run), 'publishedAt': release.get('published_at')}, sort_keys=True, indent=1) + '\n')
    print('PUBLISHED: Patchplan Home', version, 'ghcr.io/' + repo.lower() + '@' + img['manifestDigest'])


def fetch_receipt(directory, run, attempt):
    repo, commit = checkout()
    require(NUMBER.fullmatch(attempt), 'Invalid attempt')
    artifact(repo, commit, run, f'release-receipt-{attempt}', directory, r'release-receipt\.json')
    attested(directory / 'release-receipt.json', WORKFLOW, commit, run, attempt, repo)


def ledger_entry(receipt_file):
    """Append the attested entry to the ledger of this checkout. The result is proposed as a pull request."""
    path = ROOT / G['LEDGER']
    entry = G['strict_json'](receipt_file.read_bytes())['ledgerEntry']
    current = G['read_ledger'](path.read_bytes())
    if entry in current:
        print('present')
        return
    raw = json.dumps({'schema': 'patchplan-home-published-packages-v1', 'releases': [*current, entry]}, indent=1) + '\n'
    G['read_ledger'](raw.encode())
    path.write_text(raw)
    print('added')


def published_releases(repo):
    """(product, package version, index SHA-256, commit) of every GitHub release of this generation, drafts included."""
    found = []
    pages = json.loads(output('gh', 'api', '--paginate', '--slurp', f'repos/{repo}/releases?per_page=100'))
    for r in (r for page in pages for r in page):
        m = re.fullmatch(r'v(\d{1,5}\.\d{1,5}\.\d{1,5})', str(r.get('tag_name')))
        if not m or tuple(map(int, m[1].split('.'))) < (3, 3, 0):
            continue
        if m[1] == product_version():
            continue  # publication_state() decides about the version that is being released
        assets = [a for a in r.get('assets') or [] if a.get('name') == 'RELEASE-INDEX.json']
        require(len(assets) == 1 and type(assets[0].get('id')) is int, f'Published release {m[1]} has no release index; its package identity cannot be proven')
        raw = output('gh', 'api', '-H', 'Accept: application/octet-stream', f"repos/{repo}/releases/assets/{assets[0]['id']}")
        require(assets[0].get('digest') in (None, 'sha256:' + sha(raw)), f'Release index of {m[1]} differs from its recorded digest')
        version = G['strict_json'](raw).get('version')
        require(isinstance(version, str) and re.fullmatch(r'\d{1,5}\.\d{1,5}\.\d{1,5}', version), f'Invalid release index of {m[1]}')
        target = api(f"repos/{repo}/git/ref/tags/{r['tag_name']}")['object'] if not r.get('draft') else {'type': 'commit', 'sha': r.get('target_commitish')}
        require(target.get('type') == 'commit' and COMMIT.fullmatch(str(target.get('sha'))), f'The tag of {m[1]} names no commit')
        found.append({'product': m[1], 'packages': version, 'releaseIndexSha256': sha(raw), 'commit': target['sha']})
    return found


def package_history(packages):
    """Before signing work is used and again before publishing: one package version is one set of bytes.

    Two independent sources must agree: the reviewed ledger in Git, including its own history, and the
    releases that GitHub really shows. A deleted release stays in the ledger; a release that nobody
    entered in the ledger stops the next one."""
    repo, commit = checkout()
    raw = (packages / 'RELEASE-INDEX.json').read_bytes()
    version, index_sha, problems = G['strict_json'](raw)['version'], sha(raw), []
    ledger = G['published_packages'](commit, lambda ok, message: ok or problems.append(message))
    public = published_releases(repo)
    problems += [f"product {r['product']} is published but not entered in {G['LEDGER']}; merge its pull request first: " + json.dumps(r, sort_keys=True) for r in public if r not in ledger]
    problems += G['package_conflicts'](version, index_sha, ledger + public)
    require(not problems, 'Published packages are immutable: ' + '; '.join(problems))
    print('PASS: package version', version, 'is new or byte-identical to what was published before')


def main():
    p = argparse.ArgumentParser(allow_abbrev=False)
    sub = p.add_subparsers(dest='operation', required=True)
    F, T = Path, str
    operations = {
        'preflight': (checkout, ()), 'private-candidate': (private_candidate, ()),
        'start': (start, (('version', T),)), 'verify-ci': (verify_ci, (('directory', F),)),
        'candidate-manifest': (candidate_manifest, (('directory', F),)), 'verify-candidate-config': (verify_candidate_config, (('directory', F),)),
        'inspect-candidate': (inspect_candidate, (('directory', F), ('started', T), ('index_sha', T))),
        'clean-build-source': (clean_build_source, (('directory', F), ('phase', T))),
        'export-scan': (export_scan, (('raw', F), ('destination', F))), 'scan-check': (scan_check, (('directory', F), ('started', T), ('database', F))),
        'fetch-candidate': (fetch_candidate, (('directory', F), ('run', T), ('attempt', T))),
        'collect': (collect, (('candidate', F), ('packages', F), ('ci', F), ('agent', F), ('evidence', F), ('run', T), ('attempt', T))),
        'fetch-evidence': (fetch_evidence, (('directory', F), ('run', T), ('attempt', T))),
        'approve': (approve, (('evidence', F), ('packages', F), ('scan', F), ('revision', T), ('run', T))),
        'package-history': (package_history, (('packages', F),)),
        'publication-state': (lambda *a: print(publication_state(*a)), (('packages', F), ('notes', F), ('index', T))),
        'check-published': (check_published, (('index', T),)), 'check-draft': (check_draft, (('packages', F), ('notes', F))),
        'receipt': (receipt, (('evidence', F), ('packages', F), ('notes', F), ('destination', F), ('run', T))), 'fetch-receipt': (fetch_receipt, (('directory', F), ('run', T), ('attempt', T))), 'ledger-entry': (ledger_entry, (('receipt', F),)),
    }
    for name, (_, arguments) in operations.items():
        o = sub.add_parser(name)
        for argument, kind in arguments:
            o.add_argument(argument, type=kind)
    a = p.parse_args()
    function, arguments = operations[a.operation]
    function(*(getattr(a, name) for name, _ in arguments))

if __name__ == '__main__':
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.CalledProcessError, zipfile.BadZipFile) as exc:
        # Never dump full API responses, credentials or evidence logs on a public runner.
        print('RELEASE BLOCKED:', str(exc) if isinstance(exc, ValueError) else type(exc).__name__, file=sys.stderr)
        sys.exit(1)
