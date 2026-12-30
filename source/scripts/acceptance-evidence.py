"""Record acceptance test runs and assemble an evidence document (cross-review K-01, K-13).

  record    run one test command (or record a manual observation) and keep its log with the
            header the release gate requires:
              acceptance-evidence.py record --dir evidence --platform debian-12 --test install-clean \\
                  --commit <40 hex> --packages release-packages --candidate candidate.json -- <command> [args...]
              acceptance-evidence.py record --dir evidence --platform debian-12 --test power-loss \\
                  --commit <40 hex> --packages release-packages --candidate candidate.json --observed PASS --notes observations.txt
            --packages and --candidate are what was tested: the log names the release index, the
            candidate image and the SHA-256 of each package and launcher read from that directory.
            Assembly and the gate refuse an observation of any other set.
            The log must also name the tested system, as read from the machine itself ("GUEST ..." line).
            The lab writes it; for a manual record, "lab.py facts" prints it for the notes.
            server-image tests also name the image (K-13): --image sha256:<manifest digest> or
            --image-metadata <buildx --metadata-file output>; the log then carries "IMAGE <digest>".
  assemble  write evidence/<platform>.json (canonical, unsigned) from the recorded tests:
              acceptance-evidence.py assemble --dir evidence --platform debian-12 --packages release-packages \\
                  --commit <40 hex> --source-kind manual --source-id <id> --operator <name> \\
                  --os Debian --os-version 12.8 --arch amd64 --kind vm --builder <host> --tool go=1.27.5 ...
            The Dockerfile SHA-256 is taken from the commit (git show <commit>:Dockerfile in --repo,
            default this checkout). server-image additionally needs, as files inside --dir:
              --build-metadata build/<f>.json (buildx --metadata-file, with --provenance=mode=min)
              --image-manifest image/<f>.json and --image-index image/<f>.json (raw bytes from
                  docker buildx imagetools inspect --raw <ref>@<digest>; no index if none was pushed)
              --image-config-verification image/config-verification.json (candidate receipt)
              --scan-report scan/<f>.json (trivy image --format json <ref>@<manifest digest>)
            and --image-ref <repo>@sha256:<digest>, --scan-version, --build-arg NAME=VALUE (each
            effective build argument), --base-image <ref>@sha256:<digest> (each resolved base
            image) and, for accepted CRITICAL findings only, --scan-exceptions <file>.json: a list of
            {id, package, installedVersion, location, imageDigest, scanReportSha256, reason, approver,
            approvedAt, expiresAt} (at most 30 days; copy the finding from scanDecision.unresolved of the
            candidate diagnostics, the imageDigest and scanReportSha256 from scanDecision itself).

A command's exit status decides PASS or FAIL; a manual result is the tester's observation and is
reviewed by the release owner before signing. Nothing here signs: the owner signs the assembled
document with the acceptance key (docs/RELEASE-ACCEPTANCE.md). The tool never writes
"synthetic": true and never invents a result; a test that was not recorded is missing and the
gate refuses the release.
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import runpy
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQ = json.loads((ROOT / 'release/acceptance-requirements.json').read_text())
PLATFORMS = {p['id']: p for p in REQ['platforms']}
GATE = runpy.run_path(str(ROOT / 'scripts/release-gate.py'))  # one definition of the log header


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def tested_release(args, platform):
    """(release index SHA-256, candidate digest, artifacts) of the files on disk, checked against each other."""
    if not (args.packages and args.candidate):
        raise SystemExit(f'{platform["id"]} needs --packages <signed release set> and --candidate <candidate.json>: every observation names what was tested')
    packages, candidate = Path(args.packages), json.loads(Path(args.candidate).read_text())
    index_raw = (packages / 'RELEASE-INDEX.json').read_bytes()
    index_sha = hashlib.sha256(index_raw).hexdigest()
    digest = candidate.get('manifestDigest')
    if candidate.get('commit') != args.commit or candidate.get('releaseIndexSha256') != index_sha or not re.fullmatch(r'sha256:[a-f0-9]{64}', str(digest)):
        raise SystemExit('The candidate was built from another commit or carries another release index than --packages')
    arts = platform_artifacts(platform, {f['name']: f for f in json.loads(index_raw)['files']})
    for a in arts:
        if hashlib.sha256((packages / a['name']).read_bytes()).hexdigest() != a['sha256']:
            raise SystemExit('Package file differs from the release index: ' + a['name'])
    return index_sha, digest, arts


def platform_artifacts(platform, entries):
    arts = []
    for need in platform['artifacts']:
        kind, _, value = need.partition(':')
        for n in sorted(entries):
            if (kind == 'package' and n.endswith('-' + value + '.zip')) or (kind == 'launcher' and n.endswith('-' + value + '-install.' + ('py' if value == 'linux' else 'ps1'))):
                arts.append({'name': n, 'sha256': entries[n]['sha256']})
    if len(arts) != len(platform['artifacts']):
        raise SystemExit('The release set lacks a package or launcher for ' + platform['id'])
    return arts


def record(args):
    platform = PLATFORMS.get(args.platform)
    if not platform or args.test not in platform['tests']:
        raise SystemExit(f'{args.test} is not a required test for {args.platform}')
    if not re.fullmatch(r'[a-f0-9]{40}', args.commit):
        raise SystemExit('--commit must be a full 40-hex commit ID')
    if platform['family'] == 'server' and not (args.image or args.image_metadata):
        raise SystemExit(f'{args.platform} needs --image sha256:<digest> or --image-metadata <file> (K-13: every log names the image)')
    if args.image and not re.fullmatch(r'sha256:[a-f0-9]{64}', args.image):
        raise SystemExit('--image must be sha256:<64 hex>')
    if 'LAB_REUSE' in os.environ:
        raise SystemExit('LAB_REUSE is for development only; nothing is recorded')
    tested = tested_release(args, platform) if platform['family'] != 'server' else None
    started = now()
    if args.command:
        run = subprocess.run(args.command, capture_output=True)
        result = 'PASS' if run.returncode == 0 else 'FAIL'
        body = (b'COMMAND ' + ' '.join(args.command).encode() + b'\nEXIT ' + str(run.returncode).encode() + b'\n--- stdout\n'
                + run.stdout + b'\n--- stderr\n' + run.stderr + b'\n')
    else:
        if args.observed not in REQ['results'] or not args.notes:
            raise SystemExit('A manual record needs --observed <result> and --notes <file>')
        result = args.observed
        body = b'MANUAL OBSERVATION\n' + Path(args.notes).read_bytes() + b'\n'
    if tested and result == 'PASS':
        try:
            print('Tested machine:', *GATE['observed_guest'](body, platform))
        except ValueError as exc:
            result = 'FAIL' if args.command else None
            if not result:
                raise SystemExit(f'{exc}. Add the output of "lab.py facts" for this machine to the notes; nothing was recorded')
            body += f'NOT ACCEPTED: {exc}\n'.encode()
    if tested and tested != tested_release(args, platform):
        raise SystemExit('The release set changed during the test; nothing was recorded')
    finished = now()
    image = ''
    if platform['family'] == 'server':
        if args.image_metadata:
            image = json.loads(Path(args.image_metadata).read_text()).get('containerimage.digest', '')
        elif args.image:
            image = args.image
    first = (GATE['observation_header'](args.commit, args.platform, args.test, *tested) if tested
             else f'COMMIT {args.commit}\nPLATFORM {args.platform}\nTEST {args.test}\nIMAGE {image}\n')
    header = (first + f'STARTED {started}\nFINISHED {finished}\n').encode()
    log = header + body + f'RESULT {result}\n'.encode()
    base = Path(args.dir) / 'logs' / args.platform
    base.mkdir(parents=True, exist_ok=True)
    (base / (args.test + '.log')).write_bytes(log)
    meta = {'id': args.test, 'result': result, 'log': f'logs/{args.platform}/{args.test}.log', 'logSha256': hashlib.sha256(log).hexdigest(),
            'startedAt': started, 'finishedAt': finished}
    (base / (args.test + '.result.json')).write_text(json.dumps(meta, sort_keys=True) + '\n')
    print(f'{args.platform} / {args.test}: {result}')
    return 0 if result == 'PASS' else 1


def assemble(args):
    platform = PLATFORMS.get(args.platform)
    if not platform:
        raise SystemExit('Unknown platform ' + args.platform)
    V = runpy.run_path(str(ROOT / 'packaging/release_verify.py'))
    d = Path(args.dir)
    index_raw = (Path(args.packages) / 'RELEASE-INDEX.json').read_bytes()
    entries = {f['name']: f for f in json.loads(index_raw)['files']}
    tests = []
    for path in sorted((d / 'logs' / args.platform).glob('*.result.json')):
        tests.append(json.loads(path.read_text()))
    missing = [t for t in platform['tests'] if t not in {x['id'] for x in tests}]
    if missing:
        print('WARNING: not recorded (the gate will refuse): ' + ', '.join(missing), file=sys.stderr)
    if platform['family'] == 'server':
        arts, candidate = [], 'sha256:' + hashlib.sha256((d / args.image_manifest).read_bytes()).hexdigest() if args.image_manifest else None
    else:
        index_sha, candidate, arts = tested_release(args, platform)
        for t in tests:
            wanted = GATE['observation_header'](args.commit, args.platform, t['id'], index_sha, candidate, arts).encode()
            log = (d / t['log']).read_bytes()
            if hashlib.sha256(log).hexdigest() != t['logSha256'] or not log.startswith(wanted):
                raise SystemExit(f"{args.platform} / {t['id']}: recorded for other packages, another release index or another candidate, or altered. Test again.")
            try:
                seen = GATE['observed_guest'](log, platform)
            except ValueError as exc:
                raise SystemExit(f"{args.platform} / {t['id']}: {exc}")
            if seen != (args.os, args.os_version, args.arch):
                raise SystemExit(f"{args.platform} / {t['id']}: tested on {' '.join(seen)}, not on {args.os} {args.os_version} {args.arch}. One document is one machine.")
    info = json.loads((ROOT / 'package.json').read_text())
    tools = dict(t.split('=', 1) for t in args.tool)
    repo = Path(args.repo or ROOT)
    try:
        dockerfile = subprocess.run(['git', '-C', str(repo), 'show', args.commit + ':Dockerfile'], capture_output=True, check=True).stdout
        tree = subprocess.run(['git', '-C', str(repo), 'rev-parse', args.commit + '^{tree}'], capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        raise SystemExit('The Dockerfile of commit ' + args.commit + ' cannot be read from ' + str(repo) + ' (a git checkout is required)')
    build = image = scan = None
    if platform['family'] == 'server':
        for name in ('build_metadata', 'image_ref', 'image_manifest', 'scan_report', 'scan_version'):
            if not getattr(args, name):
                raise SystemExit('server-image needs --' + name.replace('_', '-'))

        def ref(path):
            data = (d / path).read_bytes()
            return data, {'file': path, 'sha256': hashlib.sha256(data).hexdigest()}
        manifest_raw, _ = ref(args.image_manifest)
        index_digest = 'sha256:' + hashlib.sha256((d / args.image_index).read_bytes()).hexdigest() if args.image_index else None
        policy = REQ['serverImage']
        build = {'dockerfile': policy['dockerfile'], 'dockerfileSha256': hashlib.sha256(dockerfile).hexdigest(), 'sourceTree': tree,
                 'target': policy['target'], 'platform': policy['platform'], 'buildArgs': dict({'PATCHPLAN_RELEASE_INDEX_SHA256': hashlib.sha256(index_raw).hexdigest()}, **dict(a.split('=', 1) for a in args.build_arg)),
                 'buildContexts': {'release-input': hashlib.sha256(index_raw).hexdigest()}, 'baseImages': [{'ref': r.split('@')[0], 'digest': r.split('@')[1]} for r in sorted(args.base_image)],
                 'metadata': ref(args.build_metadata)[1]}
        image = {'ref': args.image_ref, 'indexDigest': index_digest, 'indexFile': args.image_index,
                 'manifestDigest': 'sha256:' + hashlib.sha256(manifest_raw).hexdigest(), 'manifestFile': args.image_manifest,
                 'imageId': json.loads(manifest_raw)['config']['digest'], 'platform': policy['platform']}
        receipt = args.image_config_verification
        # Auto-detect the fixed candidate receipt for existing assembly commands.
        if receipt is None and (d / 'image/config-verification.json').is_file():
            receipt = 'image/config-verification.json'
        if receipt is not None:
            if receipt != 'image/config-verification.json':
                raise SystemExit('Config verification receipt must be image/config-verification.json')
            image['configVerification'] = ref(receipt)[1]
        if 'containerimage.config.digest' not in json.loads((d / args.build_metadata).read_bytes()) and receipt is None:
            raise SystemExit('Buildx config digest absent: verified registry config and local pull receipt required')
        scan = {'scanner': policy['scanner'], 'version': args.scan_version, 'target': json.loads((d / args.scan_report).read_bytes()).get('ArtifactName'),
                'report': ref(args.scan_report)[1], 'exceptions': json.loads(Path(args.scan_exceptions).read_text()) if args.scan_exceptions else []}
    attestation = None
    if args.source_kind == 'ci':
        bundle = d / args.attestation
        attestation = {'type': 'sigstore-bundle', 'file': args.attestation, 'sha256': hashlib.sha256(bundle.read_bytes()).hexdigest()}
    doc = {
        'schema': REQ['evidenceSchema'], 'synthetic': False, 'product': 'patchplan-home', 'edition': 'home',
        'release': {'serverVersion': info['version'], 'agentVersion': info['agentVersion'], 'guardVersion': info['components']['guard'],
                    'apiVersion': info['components']['api'], 'gitCommit': args.commit, 'releaseIndexSha256': hashlib.sha256(index_raw).hexdigest(),
                    'dockerfileSha256': hashlib.sha256(dockerfile).hexdigest(), 'candidateManifestDigest': candidate},
        'source': {'kind': args.source_kind, 'id': args.source_id, 'url': args.source_url, 'operator': args.operator, 'attestation': attestation},
        'environment': {'builder': args.builder, 'tools': tools},
        'platform': {'id': args.platform, 'os': args.os, 'osVersion': args.os_version, 'arch': args.arch, 'kind': args.kind},
        'build': build, 'image': image, 'scan': scan,
        'startedAt': min(t['startedAt'] for t in tests) if tests else now(), 'finishedAt': max(t['finishedAt'] for t in tests) if tests else now(),
        'artifacts': arts, 'tests': tests,
    }
    out = d / (args.platform + '.json')
    out.write_bytes(V['canonical'](doc))
    print('Wrote', out, '- review the logs, then sign it with the acceptance key')
    return 0


def main(argv):
    ap = argparse.ArgumentParser(allow_abbrev=False)
    sub = ap.add_subparsers(dest='cmd', required=True)
    r = sub.add_parser('record')
    r.add_argument('--dir', required=True); r.add_argument('--platform', required=True); r.add_argument('--test', required=True)
    r.add_argument('--commit', required=True); r.add_argument('--observed'); r.add_argument('--notes')
    r.add_argument('--image'); r.add_argument('--image-metadata')
    r.add_argument('--packages'); r.add_argument('--candidate')
    r.add_argument('command', nargs=argparse.REMAINDER)
    a = sub.add_parser('assemble')
    for name in ('--dir', '--platform', '--packages', '--commit', '--source-id', '--operator', '--os', '--os-version', '--arch', '--builder'):
        a.add_argument(name, required=True)
    a.add_argument('--source-kind', choices=REQ['sourceKinds'], required=True)
    a.add_argument('--source-url')
    a.add_argument('--attestation', help='path inside --dir, required for --source-kind ci')
    a.add_argument('--candidate', help='candidate.json of the tested candidate (native platforms)')
    a.add_argument('--kind', choices=REQ['platformKinds'], required=True)
    a.add_argument('--tool', action='append', default=[], help='name=version, repeatable')
    a.add_argument('--repo', help='git checkout holding --commit (default: this checkout)')
    a.add_argument('--image-ref'); a.add_argument('--base-image', action='append', default=[])
    a.add_argument('--build-metadata'); a.add_argument('--image-manifest'); a.add_argument('--image-index')
    a.add_argument('--image-config-verification');
    a.add_argument('--scan-report'); a.add_argument('--scan-version')
    a.add_argument('--build-arg', action='append', default=[]); a.add_argument('--scan-exceptions', help='JSON list of reviewed, time-limited waivers')
    args = ap.parse_args(argv)
    if args.cmd == 'record':
        if args.command and args.command[0] == '--':
            args.command = args.command[1:]
        return record(args)
    return assemble(args)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
