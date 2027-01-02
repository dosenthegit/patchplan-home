"""The parts of the release pipeline with fixtures: keys, archives, digests, diagnostics, scans, history.
No registry, credential or publication. The whole flow is simulated by scripts/release-flow.test.py."""
import base64
import contextlib
import io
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
import tarfile
import tempfile
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
P = runpy.run_path(str(ROOT / 'scripts/production-pipeline.py'))
M = P['keys'].__globals__
COMMIT = 'a' * 40
D1 = 'sha256:' + '1' * 64
D2 = 'sha256:' + '2' * 64
D3 = 'sha256:' + '3' * 64
REPO = 'example/patchplan-home'
VARS = ('PRODUCTION_PUBKEY', 'ACCEPTANCE_PUBKEY', 'LAB_PUBKEY')


def reject(fn, needle):
    try:
        fn()
    except (ValueError, subprocess.CalledProcessError) as e:
        assert needle in str(e), (needle, str(e))
    else:
        raise AssertionError('Expected rejection: ' + needle)


def core(work):
    trust=json.loads((ROOT/'release/trust-roots.json').read_text())
    env={k:trust['roots'][r]['publicKey'] for k,r in zip(VARS,('production','acceptance','lab'))}
    with patch.dict(os.environ, env):
        assert len(P['keys']()) == 3
        with patch.dict(os.environ, {VARS[1]: env[VARS[0]]}):
            reject(P['keys'], 'distinct')
        with patch.dict(os.environ, {VARS[2]: ''}):
            reject(P['keys'], 'key')
        with patch.dict(os.environ, {VARS[0]: base64.b64encode(bytes([1])*32).decode()}):
            reject(P['keys'], 'differs')
        with patch.dict(M,{'ROOT':work}):
            reject(P['keys'],'Missing or invalid committed')
            (work/'release').mkdir()
            (work/'release/trust-roots.json').write_text(json.dumps(trust))
            assert P['keys']()==list(env.values())
            trust['roots']['production']['sha256']='0'*64
            (work/'release/trust-roots.json').write_text(json.dumps(trust))
            reject(P['keys'],'differs')
    evidence=work/'source-check'/'candidate-metadata'
    evidence.mkdir(parents=True)
    with patch.dict(M,{'checkout':lambda:(REPO,COMMIT),'output':lambda *args:b'','cmd':lambda *args:None}):
        P['clean_build_source'](evidence,'before')
    with patch.dict(M,{'checkout':lambda:(REPO,COMMIT),'output':lambda *args:b'!! ignored-sensitive-fixture\0','cmd':lambda *args:None}):
        reject(lambda:P['clean_build_source'](evidence,'after'),'ignored entries')
    diag=(evidence.parent/'candidate-digest-diagnostics.json').read_text()
    assert 'ignored-sensitive-fixture' not in diag
    assert json.loads(diag)['sourceChecks']=={'before':{'clean':True,'statusRecords':0},'after':{'clean':False,'statusRecords':1}}
    index = {'mediaType':'application/vnd.oci.image.index.v1+json','manifests':[
        {'digest':D1,'platform':{'os':'linux','architecture':'amd64'}},
        {'digest':D2,'platform':{'os':'unknown','architecture':'unknown'}}]}
    raw = json.dumps(index).encode()
    assert P['select_manifest'](raw) == D1
    with patch.dict(M, {'output':lambda *args: raw+b'\n'}):
        assert P['raw_manifest']('example.invalid/image', 'sha256:'+hashlib.sha256(raw).hexdigest()) == raw
        reject(lambda:P['raw_manifest']('example.invalid/image',D3),'differ')
    index['manifests'].append(index['manifests'][0])
    reject(lambda:P['select_manifest'](json.dumps(index).encode()),'exactly one')
    # Archives: only the expected names, as plain files, within the limits.
    allowed=P['EVIDENCE_FILE']
    for n, (names,mode,needle) in enumerate(((['../bad'],None,'Unsafe path'), (['scan/../bad'],None,'Unsafe path'), (['/bad'],None,'Unsafe path'), (['scan\\\\x'],None,'Unsafe path'),
        (['scan/x.json'],stat.S_IFLNK|0o777,'nonregular'), (['scan/x.json'],stat.S_IFIFO|0o600,'nonregular'), (['private.pem'],None,'Unexpected file'), (['scan/x.json:ads'],None,'Unexpected file'),
        (['release-evidence.json.sig'],None,'Unexpected file'), (['logs/deep/x.log'],None,'Unexpected file'), (['scan/x.json','SCAN/X.json'],None,'case-colliding'), (['a/b/'],None,'Unexpected directory'),
        ([f'scan/{i}' for i in range(201)],None,'Too many'))):
        z=work/f'bad{n}.zip'
        with zipfile.ZipFile(z,'w') as f:
            for name in names:
                i=zipfile.ZipInfo(name)
                if mode: i.external_attr=mode<<16
                f.writestr(i,b'fixture')
        reject(lambda:P['safe_extract'](z,work/f'bad{n}',allowed),needle)
    z=work/'large.zip'
    with zipfile.ZipFile(z,'w',zipfile.ZIP_DEFLATED) as f:
        f.writestr('scan/large',bytes(97*1024*1024))
    reject(lambda:P['safe_extract'](z,work/'large',allowed),'size limits')
    z=work/'good.zip'
    with zipfile.ZipFile(z,'w') as f:
        f.writestr('release-evidence.json','{}')
        f.writestr('ci/ci-results.json','fixture')
    out=work/'good'
    P['safe_extract'](z,out,allowed)
    assert (out/'ci/ci-results.json').read_text()=='fixture'
    reject(lambda:P['safe_extract'](z,out,allowed),'already exists')
    # CI and candidate repository-side constraints use isolated API fixtures.
    with patch.dict(M, {'package_endpoint':lambda *_:'fixture','api':lambda _: {'visibility':'public'}}):
        reject(P['private_candidate'],'private')
    with patch.dict(M, {'package_endpoint':lambda *_:'fixture','api':lambda _: {'visibility':'private'}}):
        P['private_candidate']()
    print('PASS: independent key roles, registry privacy, digest validation, safe extraction of archives')


def oci_fixture():
    # Recreate the actual shape using synthetic bytes and calculated hashes.
    # The marker is intentionally private-looking fixture data, never a secret.
    secret_marker = 'SYNTHETIC-PRIVATE-VALUE-MUST-NOT-BE-EXPORTED'
    manifest_type = 'application/vnd.oci.image.manifest.v1+json'
    index_type = 'application/vnd.oci.image.index.v1+json'
    def raw(obj): return json.dumps(obj, sort_keys=True).encode()
    def digest(b): return 'sha256:' + hashlib.sha256(b).hexdigest()
    cfg_raw = raw({'os':'linux','architecture':'amd64','config':{'Env':[secret_marker]}})
    cfg = {'mediaType': 'application/vnd.oci.image.config.v1+json', 'digest': digest(cfg_raw), 'size': len(cfg_raw)}
    manifest = raw({'schemaVersion': 2, 'mediaType': manifest_type, 'config': cfg,
                    'layers': [], 'annotations': {'fixture': secret_marker}})
    manifest_digest = digest(manifest)
    index_doc = {'schemaVersion': 2, 'mediaType': index_type, 'manifests': [
        {'mediaType': manifest_type, 'digest': manifest_digest, 'size': len(manifest),
         'platform': {'os': 'linux', 'architecture': 'amd64', 'os.version': secret_marker}},
        {'mediaType': manifest_type, 'digest': D2, 'size': 512,
         'platform': {'os': 'unknown', 'architecture': 'unknown'},
         'annotations': {'vnd.docker.reference.type': 'attestation-manifest',
                         'vnd.docker.reference.digest': manifest_digest, 'private': secret_marker}}]}
    index = raw(index_doc)
    index_digest = digest(index)
    meta = {'containerimage.digest': index_digest, 'containerimage.config.digest': cfg['digest'],
            'containerimage.descriptor': {'mediaType': index_type, 'digest': index_digest, 'size': len(index),
                                          'annotations': {'private': secret_marker}},
            'buildx.build.provenance': {'invocation': {'parameters': {'fixture': secret_marker}}},
            secret_marker: secret_marker}
    image = {'ref':'ghcr.io/'+REPO+'-candidate@'+manifest_digest, 'indexDigest':index_digest,
             'manifestDigest':manifest_digest, 'imageId':cfg['digest'], 'platform':'linux/amd64'}
    return cfg_raw, cfg, manifest, index, meta, image, secret_marker


def frontend_diagnostics(work):
    gm = P['G']
    policy = P['REQ']['serverImage']
    marker = 'synthetic-value-never-export'
    private_names = ('fixture-person.invalid', 'fixture-name', 'fixture@example.invalid',
                     'unexpected\n::warning::fixture', '/' + 'fixture/path',
                     'x' * 120, '192.0.2.1', 'fixture_token_' + 'q' * 54)
    args = {k: marker for k in private_names}
    args.update({'frontend.caps': marker, 'image-resolve-mode': {'private': marker},
                 'build-arg:FIXTURE_PRIVATE': marker, 'context:fixture-private': marker,
                 'input:fixture-private': marker, 'input-metadata:fixture-private': marker,
                 'filename': 'Dockerfile'})
    assert gm['unexpected_frontend_parameters'](args, policy) == sorted(
        (*private_names, 'frontend.caps', 'image-resolve-mode'))
    expected = {'argumentsPresent': True, 'unexpectedCount': 10,
                'unexpectedPublicNames': ['frontend.caps', 'image-resolve-mode'],
                'withheldCount': 8, 'namedInputOptions':{'frontend.caps':'invalid-value','sharedkey:localdir:release-input':'absent'}}
    # Both supported SLSA forms, with identical gate/diagnostic classification.
    for provenance in (
        {'invocation': {'parameters': {'args': args}}},
        {'buildDefinition': {'externalParameters': {'request': {'args': args}}}},
    ):
        result = P['provenance_diagnostic']({'buildx.build.provenance': provenance}, COMMIT)
        assert result['frontendParameters'] == expected
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            P['print_frontend_diagnostic'](result)
        raw = json.dumps(result) + stderr.getvalue()
        assert marker not in raw and 'FIXTURE_PRIVATE' not in raw and 'fixture-private' not in raw
        assert all(name not in raw for name in private_names)
    # Missing/malformed argument shapes are distinct from an empty valid map.
    for meta in ({}, {'buildx.build.provenance': {'invocation': 'fixture'}},
                 {'buildx.build.provenance': {'invocation': {'parameters': {'args': []}}}}):
        d = P['provenance_diagnostic'](meta, COMMIT)['frontendParameters']
        assert d == {'argumentsPresent':False,'unexpectedCount':None,
                     'unexpectedPublicNames':[],'withheldCount':None,
                     'namedInputOptions':{'frontend.caps':'absent','sharedkey:localdir:release-input':'absent'}}
    assert gm['frontend_parameter_diagnostic']({},policy)['unexpectedCount'] == 0
    # More than 32 public names, plus arbitrary keys, cannot inflate the export.
    lots = {k: marker for k in gm['_PUBLIC_FRONTEND_DIAGNOSTIC_NAMES']}
    lots.update({'fixture-' + str(i): marker for i in range(1000)})
    d = gm['frontend_parameter_diagnostic'](lots, policy)
    assert len(d['unexpectedPublicNames']) == 32
    assert d['unexpectedCount'] == len(gm['unexpected_frontend_parameters'](lots, policy))
    assert d['withheldCount'] == d['unexpectedCount'] - 32
    assert marker not in json.dumps(d)
    shared = 'sharedkey:localdir:release-input'
    pair = {'frontend.caps':'moby.buildkit.frontend.contexts+forward',
            shared:'release-input:'+'a1'*8, 'context:release-input':'local:release-input'}
    assert gm['unexpected_frontend_parameters'](pair, policy) == []
    assert set(gm['named_input_option_states'](pair).values()) == {'accepted'}
    probe = runpy.run_path(str(ROOT/'scripts/check-buildkit-provenance.py'))
    def check_probe(a):
        return probe['verify_probe']({'buildx.build.provenance':{'invocation':{
            'configSource':{'entryPoint':'Dockerfile'},'parameters':{'args':a,
            'locals':[{'name':'context'},{'name':'dockerfile'},{'name':'release-input'}]}}}})
    assert check_probe(pair)
    for k,v in (('frontend.caps','extra'),(shared,'private-directory:'+ 'a1'*8),
                (shared,'release-input:'+'A1'*8),(shared,'release-input:'+'a1'*9),
                ('context:release-input','local:another'),(shared,{})):
        bad = dict(pair, **{k:v})
        assert gm['unexpected_frontend_parameters'](bad,policy)
        assert not check_probe(bad)
    assert not check_probe({'context:release-input':'local:release-input'})
    assert not check_probe(dict(pair, **{'sharedkey:localdir:unknown':'unknown:'+'a1'*8}))
    print('PASS: constrained paired named-context parameters and BuildKit probe fixtures')
    print('PASS: frontend diagnostic projection, both SLSA forms, redaction, bounded output and shared strict classification')


def digest_diagnostics(work):
    cfg_raw, cfg, manifest, index, meta, image, marker = oci_fixture()
    ref = image['ref'].split('@')[0]
    index_digest, manifest_digest = image['indexDigest'], image['manifestDigest']
    auth = work/'docker'; auth.mkdir(); (auth/'config.json').write_text('{}')
    def registry_output(*args):
        assert args[:5] == ('docker','buildx','imagetools','inspect','--raw')
        if args[5] == ref+'@'+index_digest:
            return index+b'\n'
        assert args[5] == image['ref']
        return manifest
    def local_identity(**changes):
        return dict({'localId':cfg['digest'],'os':'linux','architecture':'amd64','repoDigests':[image['ref']]}, **changes)
    def commands(config_bytes=cfg_raw, identity=None):
        def executed(*args, **kw):
            assert kw.get('capture') and kw.get('stderr') == subprocess.PIPE
            if args[0]=='skopeo':
                assert args[1:] == ('inspect','--authfile',str(auth/'config.json'),'--config','--raw','docker://'+image['ref'])
                data=config_bytes
            else:
                assert args[:4]==('docker','image','inspect','--format') and args[-1]==image['ref']
                data=json.dumps(local_identity() if identity is None else identity).encode()
            return subprocess.CompletedProcess(args,0,data,b'')
        return executed
    def run(label, metadata, state, accepted, matches, needle=None, registry=registry_output):
        folder=work/label/'candidate-metadata'
        (folder/'build').mkdir(parents=True)
        (folder/'build/server-image.metadata.json').write_text(json.dumps(metadata))
        stdout,stderr=io.StringIO(),io.StringIO()
        with patch.dict(M,{'checkout':lambda:(REPO,COMMIT),'output':registry}), \
             contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
            if accepted:
                P['candidate_manifest'](folder)
                candidate=json.loads((folder/'candidate.json').read_text())
                assert candidate['configVerified'] is False and candidate['releaseApproved'] is False
                assert candidate['configDigestSource'] == ('metadata' if matches else 'verified-index')
            else:
                reject(lambda:P['candidate_manifest'](folder),needle)
        report_bytes=(folder.parent/'candidate-digest-diagnostics.json').read_text()
        assert marker not in report_bytes+stdout.getvalue()+stderr.getvalue()
        report=json.loads(report_bytes)
        assert report['diagnosticOnly'] and not report['releaseApproved'] and report['commit']==COMMIT
        assert report['metadata']['configDigest']['state']==state
        assert report['metadata']['outputDigest']['digest']==index_digest
        if registry==registry_output:
            assert report['checkpoint']=='manifest-verified'
            assert report['index']['verifiedSha256']==index_digest
            assert report['index']['manifests'][1]['attestationSubject']['digest']==manifest_digest
            assert report['manifest']['verifiedSha256']==manifest_digest
            assert report['manifest']['config']['digest']['digest']==cfg['digest']
            assert report['configDigestMatches'] is matches
        assert (folder/'candidate.json').is_file() is accepted
        assert not (folder/P['G']['CONFIG_VERIFICATION_FILE']).exists()
        assert stdout.getvalue().strip()==(image['ref'] if accepted else '')
        return folder
    matching=run('matching',meta,'valid',True,True)
    missing=dict(meta); del missing['containerimage.config.digest']
    absent=run('missing',missing,'missing',True,False)
    run('mismatch',dict(meta,**{'containerimage.config.digest':D1}),'valid',False,False,'build metadata names another image ID')
    for i,invalid in enumerate((marker, {'private':marker}, None, '', False)):
        run('invalid-'+str(i),dict(meta,**{'containerimage.config.digest':invalid}),'invalid',False,False,'build metadata names another image ID')
    run('tampered-index',meta,'valid',False,False,'Registry manifest bytes differ',registry=lambda *_: index+b'altered')
    early=json.loads(json.dumps(meta))
    early['buildx.build.provenance']={'invocation':{'parameters':{'args':{
        'frontend.caps':marker,'fixture-private-name.invalid':marker}}}}
    stopped=run('early-provenance',early,'valid',False,False,'Registry manifest bytes differ',
                registry=lambda *_:index+b'altered')
    d=json.loads((stopped.parent/'candidate-digest-diagnostics.json').read_text())
    assert d['checkpoint']=='metadata-read' and d['provenance']['frontendParameters']=={
        'argumentsPresent':True,'unexpectedCount':2,
        'unexpectedPublicNames':['frontend.caps'],'withheldCount':1,
        'namedInputOptions':{'frontend.caps':'invalid-value','sharedkey:localdir:release-input':'absent'}}

    run('tampered-manifest',meta,'valid',False,False,'Registry manifest bytes differ',registry=lambda *a:index if a[-1].endswith(index_digest) else manifest+b'altered')
    gm=P['G']
    def binding(md=missing, ix=index, manifest_bytes=manifest, img=image):
        return gm['image_binding'](md,manifest_bytes,ix,img)
    assert binding()[1]=='verified-index'
    for field in ('containerimage.descriptor','buildx.build.provenance'):
        bad=dict(missing);bad.pop(field)
        reject(lambda:binding(bad),'requires')
    for value in (None, {}, dict(meta['containerimage.descriptor'],digest=D1),
                  dict(meta['containerimage.descriptor'],size=1)):
        reject(lambda:binding(dict(missing,**{'containerimage.descriptor':value})),'output descriptor')
    # Recompute the index/metadata digests around malformed but hash-consistent content.
    def index_mutation(fn):
        obj=json.loads(index);fn(obj);raw=json.dumps(obj,sort_keys=True).encode()
        new_index='sha256:'+hashlib.sha256(raw).hexdigest()
        md=dict(missing,**{'containerimage.digest':new_index,'containerimage.descriptor':
                dict(missing['containerimage.descriptor'],digest=new_index,size=len(raw))})
        return lambda:binding(md,raw,img=dict(image,indexDigest=new_index))
    reject(index_mutation(lambda x:x['manifests'].append(x['manifests'][0])),'exactly this manifest')
    reject(index_mutation(lambda x:x['manifests'].pop()),'linked attestation')
    reject(index_mutation(lambda x:x['manifests'][1]['annotations'].__setitem__('vnd.docker.reference.digest',D1)),'linked BuildKit attestation')
    reject(index_mutation(lambda x:x['manifests'][0].__setitem__('size',1)),'size or media type differs')
    reject(index_mutation(lambda x:x['manifests'][1]['platform'].__setitem__('architecture','arm64')),'linked BuildKit attestation')
    # A missing field on a direct/single manifest output cannot use this path.
    direct=dict(missing,**{'containerimage.digest':manifest_digest,'containerimage.descriptor':
                {'mediaType':json.loads(manifest)['mediaType'],'digest':manifest_digest,'size':len(manifest)}})
    reject(lambda:binding(direct,None,img=dict(image,indexDigest=None)),'requires a verified OCI index')
    reject(lambda:gm['strict_json'](b'{"digest":"first","digest":"second"}'),'Duplicate JSON')
    # A manifest reference with an invalid config descriptor is never a config binding.
    wrong_cfg=json.loads(manifest);wrong_cfg['config']['mediaType']='application/octet-stream'
    wrong_raw=json.dumps(wrong_cfg).encode()
    reject(lambda:binding(missing,index,wrong_raw,dict(image,manifestDigest='sha256:'+hashlib.sha256(wrong_raw).hexdigest())), 'invalid config descriptor')
    # The real config identity operation: byte hash and size independently checked,
    # then exact local manifest reference, platform and store-specific ID verified.
    with patch.dict(os.environ,{'DOCKER_CONFIG':str(auth)}), patch.dict(M,{'checkout':lambda:(REPO,COMMIT)}):
        for bad in (cfg_raw+b'\n', bytes([cfg_raw[0]^1])+cfg_raw[1:]):
            with patch.dict(M,{'cmd':commands(config_bytes=bad)}):
                reject(lambda:P['verify_candidate_config'](absent),'config blob size or SHA-256 differs')
        for bad in (local_identity(localId=D1),local_identity(localId=index_digest),local_identity(os='windows'),
                    local_identity(architecture='arm64'),local_identity(repoDigests=[ref+'@'+index_digest])):
            with patch.dict(M,{'cmd':commands(identity=bad)}):
                reject(lambda:P['verify_candidate_config'](absent),'Pulled image platform')
        assert not (absent/gm['CONFIG_VERIFICATION_FILE']).exists()
        assert json.loads((absent/'candidate.json').read_text())['configVerified'] is False
        for folder,identity in ((matching,local_identity()),(absent,local_identity(localId=manifest_digest))):
            with patch.dict(M,{'cmd':commands(identity=identity)}):
                P['verify_candidate_config'](folder)
            receipt_raw=(folder/gm['CONFIG_VERIFICATION_FILE']).read_text()
            diagnostic=(folder.parent/'candidate-digest-diagnostics.json').read_text()
            assert marker not in receipt_raw+diagnostic
            receipt=json.loads(receipt_raw);assert gm['verify_config_receipt'](receipt,image,COMMIT,cfg['size'])
            candidate=json.loads((folder/'candidate.json').read_text())
            assert candidate['configVerified'] is True and candidate['releaseApproved'] is False
            assert json.loads(diagnostic)['checkpoint']=='config-verified'
            assert receipt['imageId']==cfg['digest'] and receipt['localId']==identity['localId']
            assert not (folder/'image/config.json').exists()
    # Exercise the actual candidate inspector (not a stub) with a complete,
    # synthetic provenance/scan and the verified receipt from the preceding test.
    pub = base64.b64encode(bytes([1])*32).decode()
    _,images=gm['check_dockerfile']((ROOT/'Dockerfile').read_text())
    tree='e'*40
    path=absent/'build/server-image.metadata.json'
    md=json.loads(path.read_bytes()); md['buildx.build.provenance']={
        'materials':[{'uri':'pkg:docker/'+r.split('@')[0],'digest':{'sha256':r.split('@sha256:')[1]}} for r in images],
        'invocation':{'configSource':{'entryPoint':'Dockerfile'},'parameters':{'args':{
            'build-arg:PATCHPLAN_PACKAGES':'prebuilt','build-arg:PATCHPLAN_RELEASE_PUBKEY':pub,
            'build-arg:PATCHPLAN_RELEASE_INDEX_SHA256':'f'*64,'context:release-input':'local:release-input'},
            'locals':[{'name':'context'},{'name':'dockerfile'},{'name':'release-input'}]}},
        'metadata':{'https://mobyproject.org/buildkit@v1#metadata':{'vcs':{'revision':COMMIT}}}}
    path.write_text(json.dumps(md))
    started=(dt.datetime.now(dt.timezone.utc)-dt.timedelta(seconds=10)).strftime('%Y-%m-%dT%H:%M:%SZ')
    rep={'SchemaVersion':2,'CreatedAt':started,'ArtifactName':image['ref'],'ArtifactType':'container_image',
         'Metadata':{'ImageID':image['imageId'],'RepoDigests':[image['ref']],'ImageConfig':{'Env':[marker]}},
         'Results':[{'Target':'fixture','Class':'os-pkgs','Type':'alpine','Packages':[{'Name':'musl'}],'Vulnerabilities':[]}]+covered()[1:]}
    scan_dir=absent/'scan';scan_dir.mkdir(); (scan_dir/'version.txt').write_text('fixture')
    src=work/'raw-scan.json';dst=scan_dir/'server-image.trivy.json'
    src.write_text(json.dumps(rep));P['export_scan'](src,dst)
    for name in ('server-image.cdx.json','database.json','summary.json'):(scan_dir/name).write_text('{}')
    exported=json.loads(dst.read_bytes())
    expected=json.loads(src.read_bytes());expected['Metadata'].pop('ImageConfig')
    assert exported==expected and marker not in dst.read_text()
    with patch.dict(M,{'checkout':lambda:(REPO,COMMIT),'keys':lambda:(pub,'accept','lab'),'approved_policy':lambda revision,commit:{'revision':revision,'protectedSha256':'0'*64},
                       'output':lambda *args:tree.encode()}):
        P['inspect_candidate'](absent,started,'f'*64,COMMIT)
        assert 'scan/server-image.trivy.json' in json.loads((absent/'candidate.json').read_text())['files']
        paired = json.loads(json.dumps(md))
        paired['buildx.build.provenance']['invocation']['parameters']['args'].update({
            'frontend.caps':'moby.buildkit.frontend.contexts+forward',
            'sharedkey:localdir:release-input':'release-input:'+'a1'*8})
        path.write_text(json.dumps(paired))
        P['inspect_candidate'](absent,started,'f'*64,COMMIT)
        # The real candidate gate blocks a known-but-unapproved frontend option
        # and a private-looking key. The failure artifact survives without raw
        # names/values, and the same check remains mandatory on publication.
        unexpected=json.loads(json.dumps(md))
        args=unexpected['buildx.build.provenance']['invocation']['parameters']['args']
        args.update({'frontend.caps':marker,'fixture-private-name.invalid':marker})
        path.write_text(json.dumps(unexpected))
        stderr=io.StringIO()
        with contextlib.redirect_stderr(stderr):
            reject(lambda:P['inspect_candidate'](absent,started,'f'*64,COMMIT),'unrecognised build parameters')
        raw=(absent.parent/'candidate-digest-diagnostics.json').read_text()
        d=json.loads(raw)
        assert d['checkpoint']=='gate-inspection' and d['candidateGate']['blocked']
        assert d['candidateGate']['blockerCount']==1
        assert d['provenance']['frontendParameters']=={
            'argumentsPresent':True,'unexpectedCount':2,
            'unexpectedPublicNames':['frontend.caps'],'withheldCount':1,
        'namedInputOptions':{'frontend.caps':'invalid-value','sharedkey:localdir:release-input':'absent'}}
        assert not d['releaseApproved'] and 'frontend.caps' in stderr.getvalue()
        assert marker not in raw+stderr.getvalue() and 'fixture-private-name.invalid' not in raw+stderr.getvalue()
        path.write_text(json.dumps(md))
        for bad in (dict(exported['Metadata'],ImageID=manifest_digest),
                    dict(exported['Metadata'],RepoDigests=['registry.invalid/other@'+manifest_digest])):
            dst.write_text(json.dumps(dict(exported,Metadata=bad)))
            reject(lambda:P['inspect_candidate'](absent,started,'f'*64,COMMIT),'scan report covers another image')
        # Any finding stops the candidate; there is no review state in between.
        for severity in ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'):
            found=json.loads(json.dumps(exported));found['Results'][0]['Vulnerabilities']=[{'VulnerabilityID':'CVE-0000-0001','Severity':severity}]
            dst.write_text(json.dumps(found))
            reject(lambda:P['inspect_candidate'](absent,started,'f'*64,COMMIT),'unresolved findings')
        dst.write_text(json.dumps(exported))
        dirty=json.loads(json.dumps(md))
        dirty['buildx.build.provenance']['metadata']['https://mobyproject.org/buildkit@v1#metadata']['vcs']['revision']=COMMIT+'-dirty'
        assert P['provenance_diagnostic'](dirty,COMMIT)['revisionState']=='dirty'
        path.write_text(json.dumps(dirty))
        reject(lambda:P['inspect_candidate'](absent,started,'f'*64,COMMIT),'modified source revision')
        path.write_text(json.dumps(md))
        reject(lambda:P['inspect_candidate'](absent,started,'a'*64,COMMIT),'build arguments differ')
        P['inspect_candidate'](absent,started,'f'*64,COMMIT)
        assert json.loads((absent/'candidate.json').read_text())['releaseApproved'] is False
        dst.write_text(json.dumps(exported));(absent/gm['CONFIG_VERIFICATION_FILE']).write_text('{}')
        reject(lambda:P['inspect_candidate'](absent,started,'f'*64,COMMIT),'config verification receipt does not bind')
    print('PASS: actual candidate inspector, exact scan identity and all findings retained; raw image config excluded from public scan evidence')
    print('PASS: OCI index regression; missing-only path, exact registry bytes, raw config, local pull, safe diagnostics, malformed/mismatch refusal')


def covered():
    return [{'Target':'fixture (alpine 3.25)','Type':'alpine','Class':'os-pkgs','Packages':[{'Name':'musl'}]},
            {'Target':'Node.js','Type':'node-pkg','Class':'lang-pkgs','Packages':[{'Name':'pdf-lib'}]},
            {'Target':'usr/local/bin/trivy','Class':'lang-pkgs','Type':'gobinary',
             'Packages':[{'Name':'stdlib','Version':'v1.27.5'},{'Name':'golang.org/x/net','Version':'v0.64.0'}, *({'Name': 'go.opentelemetry.io/otel/exporters/otlp/' + n, 'Version': 'v1.48.0'} for n in ('otlptrace', 'otlptrace/otlptracegrpc', 'otlpmetric/otlpmetricgrpc'))]}]


def scan_rule(work):
    """The check right after a scan, as CI, the candidate and the publication run it."""
    now=dt.datetime.now(dt.timezone.utc);z=lambda hours=0:(now+dt.timedelta(hours=hours)).strftime('%Y-%m-%dT%H:%M:%SZ')
    def run(needle=None,report=(),database=(),bill=(),results=None):
        d=work/str(len(list(work.iterdir())));d.mkdir()
        (d/'server-image.trivy.json').write_text(json.dumps({**{'CreatedAt':z(),'Metadata':{'ImageID':D1},'Results':covered() if results is None else results},**dict(report)}))
        (d/'server-image.cdx.json').write_text(json.dumps({**{'bomFormat':'CycloneDX','components':[{'name':'fixture'}]},**dict(bill)}))
        (d/'db.json').write_text(json.dumps({**{'Version':2,'UpdatedAt':z(-6),'NextUpdate':z(18),'DownloadedAt':z(-0.01)},**dict(database)}))
        check=lambda:P['scan_check'](d,z(-0.02),d/'db.json')
        reject(check,needle) if needle else check()
        summary=json.loads((d/'summary.json').read_text())
        assert summary['accepted'] is (needle is None) and set(summary['severities'])=={'CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'}
        return summary
    assert run()['imageId']==D1
    def finding(severity,**k):
        r=covered();r[0]['Vulnerabilities']=[dict(dict(VulnerabilityID='CVE-0000-0001',PkgName='fixture',InstalledVersion='1.0',Severity=severity),**k)];return r
    for severity in ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'):
        assert run('CVE-0000-0001 in fixture 1.0',results=finding(severity))['severities'][severity]==1
    run('malformed scan Results',results=finding('SEVERE'))
    run('malformed scan Results',results=[])
    run('missing OS package scan result',results=covered()[1:])
    run('missing node-pkg package scan result',results=[covered()[0],covered()[2]])
    run('bundled scanner binary missing',results=covered()[:2])
    run('previously fixed findings are back',results=finding('LOW',VulnerabilityID='CVE-2026-97044'))
    run('out of security support',report={'Metadata':{'ImageID':D1,'OS':{'EOSL':True}}})
    for database in ({'UpdatedAt':z(-97),'NextUpdate':z(-73)},{'DownloadedAt':z(-5)},{'UpdatedAt':z(2)},{'Version':1},{'NextUpdate':z(-7)},{'DownloadedAt':None}):
        run('the vulnerability database is not current',database=database)
    run(database={'UpdatedAt':z(-95),'NextUpdate':z(-71)}) # past its next update, and within 96 hours
    for bill in ({'components':[]},{'bomFormat':'other'},{'vulnerabilities':[{'id':'x'}]}):
        run('incomplete bill of materials',bill=bill)
    print('PASS: every severity, missing coverage, a returned finding, a stale, future or cached database and an incomplete bill of materials fail the scan')


def package_history(work):
    """G2: the ledger in Git and the releases on GitHub must both agree with the packages."""
    packages=work/'packages';packages.mkdir()
    raw=json.dumps({'version':'3.3.1','files':[]}).encode();(packages/'RELEASE-INDEX.json').write_bytes(raw)
    digest=lambda b:hashlib.sha256(b).hexdigest()
    older=json.dumps({'version':'3.3.0','files':[]}).encode();changed=json.dumps({'version':'3.3.1','files':[1]}).encode()
    entry=lambda product,b,c=COMMIT:{'product':product,'packages':json.loads(b)['version'],'releaseIndexSha256':digest(b),'commit':c}
    def run(ledger,releases,problem=None,reserved=None,images=()):
        blobs={i:b for i,(_,b) in enumerate(releases,1)}
        listing=[[{'tag_name':tag,'draft':False,'assets':[{'name':'RELEASE-INDEX.json','id':i,'digest':'sha256:'+digest(b)}] if b else []} for i,(tag,b) in enumerate(releases,1)]]
        def out(*args):
            return json.dumps(listing).encode() if '--paginate' in args else blobs[int(args[-1].rsplit('/',1)[1])]
        def published(commit,check):
            if problem:check(False,problem)
            return ledger
        with patch.dict(M,{'checkout':lambda:(REPO,COMMIT),'product_version':lambda:'3.9.9','api':lambda e:{'object':{'type':'commit','sha':COMMIT}},'output':out,'reservations':lambda:reserved or {},'registry_versions':lambda repo:set(images),'G':{**M['G'],'published_packages':published}}):P['package_history'](packages)
    run([],[])
    run([entry('3.3.0',older)],[('v3.3.0',older),('v3.2.3',b''),('nightly',b'')])
    run([entry('3.3.1',raw)],[('v3.3.1',raw)])  # server-only release: byte-identical packages
    reject(lambda:run([entry('3.3.1',changed)],[('v3.3.1',changed)]),'other content')
    reject(lambda:run([entry('3.3.1',changed)],[]),'other content')  # the release was deleted, the ledger remembers
    reject(lambda:run([],[('v3.3.0',older)]),'not entered')
    reject(lambda:run([entry('3.3.0',older,'b'*40)],[('v3.3.0',older)]),'not entered')  # the tag names another commit
    run([],[('v3.9.9',older)])  # the version being released is judged by publication_state
    reject(lambda:run([entry('3.3.0',older)],[('v3.3.0',changed)]),'not entered')
    reject(lambda:run([],[('v3.3.0',b'')]),'no release index')
    reject(lambda:run([],[],problem='an entry of an earlier commit was changed'),'earlier commit')
    # An interrupted publication: only the reservation or only the image tells of it.
    reject(lambda:run([],[],reserved={'3.3.0':[entry('3.3.0',older)]}),'is reserved in the branch ledger/v3.3.0')
    reject(lambda:run([],[],reserved={'3.3.0':[entry('3.3.1',changed)]}),'other content')
    run([entry('3.3.0',older)],[],reserved={'3.3.0':[entry('3.3.0',older)]})
    run([],[],reserved={'3.9.9':[entry('3.9.9',raw)]},images=['3.9.9'])  # the version being released
    reject(lambda:run([],[],images=['3.3.0']),'the image 3.3.0 is in the production registry but not in')
    run([entry('3.3.0',older)],[],images=['3.3.0'])
    print('PASS: package history needs agreement of ledger, reservations, registry and GitHub releases; changed content, missing entries and unprovable releases are refused')


def ledger_check(work):
    """Rapid CI: the ledger of a change against the commit before, with the real program and real Git commits."""
    repo=work/'repo';(repo/'scripts').mkdir(parents=True);(repo/'release').mkdir()
    for name in ('check-ledger.py','release-gate.py'):(repo/'scripts'/name).write_bytes((ROOT/'scripts'/name).read_bytes())
    git=lambda *a:subprocess.run(['git','-C',repo,'-c','user.name=t','-c','user.email=t@t',*a],check=True,capture_output=True,text=True).stdout.strip()
    git('init','-q','-b','main')
    one,two,three=({'product':v,'packages':'3.3.0','releaseIndexSha256':'a'*64,'commit':c*40} for v,c in (('3.3.0','a'),('3.4.0','b'),('3.5.0','c')))
    def commit(entries,raw=None):
        (repo/'release/published-packages.json').write_text(raw if raw is not None else json.dumps({'schema':'patchplan-home-published-packages-v1','releases':entries}))
        git('add','-A');git('commit','-q','--allow-empty','-m','x')
    commit([one,two]);start=git('rev-parse','HEAD')
    def check(entries,needle=None,raw=None,between=None):
        git('reset','-q','--hard',start)
        if between:commit(between)
        commit(entries,raw)
        done=subprocess.run([sys.executable,'-I',repo/'scripts/check-ledger.py',git('rev-parse','HEAD^1')],capture_output=True,text=True)
        assert (done.returncode==0)==(needle is None) and (needle or 'PASS') in done.stdout+done.stderr,(done.stdout,done.stderr,needle)
    check([one,two]);check([one,two,three])
    check([one],'was changed or removed');check([one,{**two,'commit':'d'*40}],'was changed or removed');check([two,one],'not the first ones')
    check([three,one,two],'not the first ones');check([one,two,{**three,'product':'3.4.0'}],'twice');check([one,two,{**three,'commit':'x'}],'invalid entry')
    check(None,'cannot be verified',raw='{}');check(None,'cannot be verified',raw='')
    check([one,two],'was changed or removed',between=[one,two,three])  # removed again by a later commit of the same change
    # A merge commit, as GitHub makes it for a pull request that began before the newest entry.
    git('reset','-q','--hard',start);git('checkout','-q','-b','old');(repo/'x').write_text('x');git('add','-A');git('commit','-qm','x')
    git('checkout','-q','main');commit([one,two,three]);git('merge','-q','--no-ff','-m','m','old')
    assert '3 published versions, 0 new' in subprocess.run([sys.executable,'-I',repo/'scripts/check-ledger.py',git('rev-parse','HEAD^1')],check=True,capture_output=True,text=True).stdout
    print('PASS: a change of the ledger may only add entries at the end; changed, removed, moved, repeated and malformed ones are refused')


def registry_access(work):
    """SIMULATED: the one-time check of the package rights against a fake registry that only answers."""
    fake=work/'bin';fake.mkdir();calls=work/'calls'
    (fake/'curl').write_text(f"""#!/usr/bin/python3
import base64,json,os,re,sys
from pathlib import Path
a=sys.argv[1:];url=a[-1];config=Path(a[a.index('--config')+1]).read_text();who=re.search(r'user = "([^:]+):credential"|Bearer ([a-z]+)',config)
who=who[1] or who[2];Path({str(calls)!r}).open('a').write(who+' '+(a[a.index('--request')+1] if '--request' in a else 'GET')+' '+url+chr(10))
assert 'credential' not in ' '.join(a) and '--force' not in a
name=re.search(r'example/(patchplan-home[a-z-]*)',url)[1];rule=json.loads(os.environ['ACCESS'])
code,body='500',''
if 'token?' in url:code,body='200',json.dumps({{'token':who}})
elif '--request' in a and a[a.index('--request')+1]=='DELETE':code='204'
elif url.endswith('/blobs/uploads/'):
    code=str(rule.get(who+' '+name,403))
    Path(a[a.index('--dump-header')+1]).write_text('HTTP/2 '+code+chr(13)+chr(10)+'Location: /v2/example/'+name+'/blobs/upload/1'+chr(13)+chr(10))
Path(a[a.index('--output')+1]).write_text(body);print(code,end='')
""");(fake/'curl').chmod(0o755)
    def run(user,package,wanted,access,ok=True,needle=''):
        done=subprocess.run(['bash',str(ROOT/'scripts/registry-access-check.sh'),'check',package,wanted],env=dict(os.environ,PATH=f'{fake}:'+os.environ['PATH'],GITHUB_REPOSITORY='Example/patchplan-home',REGISTRY_USER=user,REGISTRY_TOKEN='credential',RUNNER_TEMP=str(work),ACCESS=json.dumps(access)),capture_output=True,text=True)
        text=done.stdout+done.stderr
        assert (done.returncode==0)==ok and needle in text and 'credential' not in text,(user,package,wanted,text)
    right={'workflow patchplan-home-candidate':202,'publisher patchplan-home-acl-test':202}
    for user,package,wanted in (('workflow','candidate','allowed'),('workflow','acl-test','refused'),('publisher','acl-test','allowed'),('publisher','candidate','refused')):
        run(user,package,wanted,right,needle=f'PASS: writing example/patchplan-home-{package} is {wanted}')
    run('workflow','acl-test','refused',dict(right,**{'workflow patchplan-home-acl-test':202}),False,'NOT ISOLATED: writing example/patchplan-home-acl-test is allowed for workflow, it must be refused')
    run('publisher','candidate','refused',dict(right,**{'publisher patchplan-home-candidate':202}),False,'NOT ISOLATED')
    run('publisher','acl-test','allowed',{},False,'NOT ISOLATED')
    run('workflow','acl-test','refused',{'workflow patchplan-home-acl-test':500},False,'the registry answered 500 to the upload')  # no answer is no refusal
    run('workflow','','refused',right,False,'Usage')
    log=calls.read_text()
    assert log.count(' DELETE ')==4,log
    assert not [l for l in log.splitlines() if re.search(r'example/patchplan-home(?![a-z-])',l)],'the public package was asked'
    print('PASS (simulated): the one-time check finds each wrong package right, asks only the disposable and the private package, and cancels every upload that it may begin')


def rapid_ci(rapid,ci):
    """One job without a condition, for every change, that only reads; its tests are started as in the complete CI."""
    head,body=rapid.split('\njobs:\n',1)
    assert head.split('\non:\n',1)[1]=='  pull_request:\n    branches: [main]\n  push:\n    branches: [main]\n  workflow_dispatch:\npermissions:\n  contents: read'
    assert re.findall(r'^  ([a-z-]+):$',body,re.M)==['rapid-readiness'] and 'permissions' not in body and not re.search(r'secrets\.|github\.token|environment:|upload-artifact|attest|matrix',body)
    assert re.findall(r'^ +if: .*$',body,re.M)==['        if: always()'] and body.index('if: always()')>body.index('- name: Summary')
    assert re.findall(r'runs-on: (.*)',body)==['ubuntu-24.04'] and body.count('actions/checkout@')==body.count('persist-credentials: false')==1
    assert body.index('test "$(git rev-parse HEAD)" = "$GITHUB_SHA"')<body.index('check-ledger.py "$(git rev-parse HEAD^1)"')<body.index('setup-go')
    assert set(re.findall(r'uses: .*',rapid))<=set(re.findall(r'uses: .*',ci))
    for command in re.findall(r'^ +(python3 -I scripts/ci-evidence\.py run .*|GOOS=.*|go -C .*|npm ci .*|GOBIN=.*)$',rapid,re.M):
        assert ' '+command+'\n' in ci or 'run: '+command+'\n' in ci,command
    suites=lambda text:re.search(r'for t in ([a-z0-9 -]+); do',text)[1].split()
    # Left to the complete CI: the simulated releases (minutes) and the lab driver (needs qemu-img).
    assert sorted(suites(rapid))==sorted(set(suites(ci))-{'release-flow','lab-driver'})
    assert rapid.count('        run: sudo /usr/bin/python3 -I scripts/home-totp.test.py\n')==1
    assert 'set -euo pipefail\n          for t in ' in rapid and 'done | xargs -P 4 -I{} bash -c ' in rapid and rapid.count('set -euo pipefail')==rapid.count('run: |')-1 and '|| true' not in rapid


def static():
    """The workflow itself: one start, the order of the jobs, the rights and the secret of each."""
    names={p.name for p in (ROOT/'.github/workflows').glob('*')}
    assert names=={'ci.yml','rapid-ci.yml','security-scan.yml','production-release.yml','registry-access.yml','trivy-review.yml'},names
    wf=(ROOT/'.github/workflows/production-release.yml').read_text()
    ci=(ROOT/'.github/workflows/ci.yml').read_text()
    head,body=wf.split('\njobs:\n',1)
    assert re.search(r'\non:\n  workflow_dispatch:\n    inputs:\n      version:\n',head) and not re.search(r'\n  (push|pull_request|schedule|workflow_run|repository_dispatch|release|workflow_call):',head)
    assert re.findall(r'^      ([a-z_]+):$',head,re.M)==['version'] and 'required: false' in head  # no artifact ID or run ID is asked for
    assert '\npermissions: {}\n' in head and 'group: patchplan-home-production\n  cancel-in-progress: false' in head
    jobs={m[1]:m[2] for m in re.finditer(r'^  ([a-z]+):\n(.*?)(?=^  [a-z]+:\n|\Z)',body,re.M|re.S)}
    assert list(jobs)==['plan','candidate','accept','publish']
    needs={n:(re.search(r'^    needs: ([a-z]+)$',b,re.M) or [None,None])[1] for n,b in jobs.items()}
    assert needs=={'plan':None,'candidate':'plan','accept':'candidate','publish':'accept'}
    assert "if: github.ref == 'refs/heads/main'" in jobs['plan'] and wf.count('\n    if: ')==1  # a job that needs a skipped one is skipped too
    environment={n:(re.search(r'^    environment: ([a-z-]+)$',b,re.M) or [None,None])[1] for n,b in jobs.items()}
    assert environment=={'plan':None,'candidate':'production-signing','accept':None,'publish':'production-publish'}
    # Two secrets, each behind its own approval and each given to one step. The signing job cannot write to
    # the repository, and neither it nor any other job has a right that reaches the public package.
    assert re.findall(r'secrets\.([A-Z_]+)',wf)==['PATCHPLAN_PRODUCTION_RELEASE_KEY','PATCHPLAN_PUBLISH_TOKEN','PATCHPLAN_PUBLISH_TOKEN']
    named=lambda job,name:jobs[job].split('- name: '+name+'\n',1)[1].split('      - name:',1)[0].strip()
    assert named('candidate','Sign release packages using the protected production key')=='env:\n          PRODUCTION_KEY: ${{ secrets.PATCHPLAN_PRODUCTION_RELEASE_KEY }}\n        run: bash scripts/production-sign.sh'
    assert named('publish','Reserve the version, then publish only the approved digest')=='env:\n          PUBLISH_TOKEN: ${{ secrets.PATCHPLAN_PUBLISH_TOKEN }}\n          PUBLISH_USER: ${{ vars.PATCHPLAN_PUBLISH_USER }}\n        run: bash scripts/production-publish.sh copy'
    assert "PUBLISHER_PRESENT: ${{ secrets.PATCHPLAN_PUBLISH_TOKEN != '' }}" in named('publish','Verify the full release gate again, with new scans of both images')
    rights=lambda blocks:{n:set(re.findall(r'([a-z-]+): write',re.search(r'^    permissions: \{(.*)\}$',b,re.M)[1])) for n,b in blocks.items()}
    assert rights(jobs)=={'plan':set(),'candidate':{'packages','attestations','id-token'},'accept':{'attestations','id-token'},'publish':{'contents','pull-requests','attestations','id-token'}}
    # The approved policy judges in both protected jobs, first of all, by its own program and with the same text.
    step='      - name: The approved release policy judges this commit\n'
    assert wf.count(step)==2 and wf.count('vars.PATCHPLAN_POLICY_REVISION')==2
    texts={jobs[n].split(step,1)[1].split('      - ',1)[0] for n in ('candidate','publish')}
    assert len(texts)==1 and '"$RUNNER_TEMP/approved-policy/scripts/risk-release.py" policy' in next(iter(texts))
    for n in ('candidate','publish'):
        b=jobs[n];before=b[:b.index(step)]
        assert 'vars.PATCHPLAN_POLICY_REVISION' in before and 'secrets.' not in before and before.count('      - ')==2 and 'scripts/' not in before,'something of the candidate runs before the policy'
        assert b.index(step)<b.index('secrets.')
    # The one-time check of the package rights: the same identities, only a disposable and the private package.
    access=(ROOT/'.github/workflows/registry-access.yml').read_text()
    parts={m[1]:m[2] for m in re.finditer(r'^  ([a-z-]+):\n(.*?)(?=^  [a-z-]+:\n|\Z)',access.split('\njobs:\n',1)[1],re.M|re.S)}
    assert rights(parts)=={'workflow-identity':{'packages'},'publishing-identity':set()} and '\npermissions: {}\n' in access and re.search(r'\non:\n  workflow_dispatch:\n    inputs:\n      create:\n',access)
    assert "if: github.ref == 'refs/heads/main'" in parts['workflow-identity'] and 'needs: workflow-identity' in parts['publishing-identity'] and 'environment: production-publish' in parts['publishing-identity']
    assert re.findall(r'secrets\.([A-Z_]+)',access)==['PATCHPLAN_PUBLISH_TOKEN']==re.findall(r'secrets\.([A-Z_]+)',parts['publishing-identity'])
    assert set(re.findall(r'registry-access-check\.sh (.*)',access))=={'create','check candidate allowed','check acl-test refused','check acl-test allowed','check candidate refused'}
    # The publishing token there is behind the same comparison as in the release, with the same text (no scanner runs here).
    job=parts['publishing-identity'];steps=re.split(r'^      - ',job.split('    steps:\n',1)[1],flags=re.M)[1:]
    assert "if: ${{ github.ref == 'refs/heads/main' && !inputs.create }}" in job and len(steps)==3,steps
    assert re.fullmatch(r"uses: actions/checkout@[0-9a-f]{40} # v[0-9.]+\n        with:\n          ref: \$\{\{ github\.sha \}\}\n          fetch-depth: 0 .*\n          persist-credentials: false\n",steps[0]),steps[0]
    scanner='          echo "SCANNER_SOURCE=$RUNNER_TEMP/approved-policy" >> "$GITHUB_ENV"\n'
    assert next(iter(texts)).count(scanner)==1 and '      - '+steps[1]==step+next(iter(texts)).replace(scanner,''),steps[1]
    assert re.search(r'^    env:\n      POLICY_REVISION: \$\{\{ vars\.PATCHPLAN_POLICY_REVISION \}\}\n    steps:$',job,re.M) and access.count('POLICY_REVISION:')==1
    assert 'secrets.' not in job.split(steps[2],1)[0] and 'scripts/registry-access-check.sh' in steps[2]
    assert not re.search(r'^        if:|always\(\)|failure\(\)|cancelled\(\)|success\(\)',job,re.M) and 'POLICY' not in parts['workflow-identity']
    others=[(ROOT/'.github/workflows'/n).read_text() for n in ('ci.yml','rapid-ci.yml','security-scan.yml','trivy-review.yml')]
    assert not any('secrets.' in x or 'packages: write' in x or 'environment:' in x or 'production-' in x.replace('production-pipeline','').replace('production-release.yml','') for x in others)
    for n in ('candidate','accept','publish'):
        block=jobs[n];env=block.split('    env:\n',1)[1].split('    steps:\n',1)[0]
        assert 'runner.' not in env and 'DOCKER_CONFIG:' not in env and block.index('Set runner-local Docker configuration path')<block.index('uses: actions/checkout')
    assert wf.count('persist-credentials: false')==wf.count('actions/checkout@')==4 and wf.count('fetch-depth: 0')==4
    # Artifacts are named by the attempt that made them, and the next job is told that attempt.
    for name in ('candidate-${{ github.run_attempt }}-NOT-RELEASE-APPROVED','release-evidence-${{ github.run_attempt }}','release-receipt-${{ github.run_attempt }}'):
        assert wf.count('name: '+name+'\n')==1,name
    assert all(f'needs.{n}.outputs.attempt' in wf and '      attempt: ${{ github.run_attempt }}\n' in jobs[n] for n in ('candidate','accept'))
    rapid=(ROOT/'.github/workflows/rapid-ci.yml').read_text()
    rapid_ci(rapid,ci)
    # The complete CI starts by hand only. The weekly scan only reads, and no condition can hide its result.
    assert ci.split('\non:\n',1)[1].startswith('  workflow_dispatch:\npermissions:\n  contents: read\njobs:\n') and M['CI_EVENT']=='workflow_dispatch'
    weekly=(ROOT/'.github/workflows/security-scan.yml').read_text();top,job=weekly.split('\njobs:\n',1)
    assert top.split('\non:\n',1)[1]=="  schedule:\n    - cron: '23 3 * * 1'\n  workflow_dispatch:\npermissions:\n  contents: read\n  packages: read\n  attestations: read"
    assert re.findall(r'^  ([a-z-]+):$',job,re.M)==['security-scan'] and 'permissions' not in job and 'integration-image.sh runtime' not in job and 'docker push' not in job
    order=['production-pipeline.py published-image)','scan-image.sh remote "$IMAGE"','integration-image.sh build','integration-image.sh scan','npm audit --omit=dev','upload-artifact','rm -rf']
    assert [job.index(x) for x in order]==sorted(job.index(x) for x in order)
    assert re.findall(r'^ +if: (.*)$',job,re.M)==['${{ !cancelled() }}','${{ !cancelled() }}','always()','always()','always()']
    for workflow in (wf,ci,access,rapid,weekly):
        assert all(re.fullmatch(r'actions/[a-z-]+@[0-9a-f]{40}',ref) for ref in re.findall(r'uses:\s*(\S+)',workflow))
        assert not any(x in workflow for x in ('continue-on-error','|| true','set +e','self-hosted','pull_request_target'))
    assert 'actionlint@v1.7.7' in ci and '.github/workflows/*.yml' in ci
    candidate_job=jobs['candidate']
    diagnostics=candidate_job.split('- name: Keep safe digest diagnostics even when the candidate fails',1)[1].split('      - name:',1)[0]
    assert 'always()' in diagnostics and "steps.candidate.outcome == 'failure'" in diagnostics
    assert 'path: ${{ runner.temp }}/patchplan-release/candidate-digest-diagnostics.json' in diagnostics
    assert 'candidate-metadata/' not in diagnostics and 'release-packages' not in diagnostics
    order=['Verify actual BuildKit named-context provenance before signing','Sign release packages using the protected production key','Build, push privately, smoke-test and scan','Attest the privately staged candidate digest','Attest the description of the candidate','Keep the non-secret description','Remove local private material']
    assert [candidate_job.index(x) for x in order]==sorted(candidate_job.index(x) for x in order)
    script=lambda n:(ROOT/'scripts'/n).read_text()
    sign,candidate,accept,publish,scan,integration=map(script,('production-sign.sh','production-candidate.sh','production-accept.sh','production-publish.sh','scan-image.sh','integration-image.sh'))
    assert 'unset PRODUCTION_KEY' in sign and 'docker ' not in sign.lower().split('set -euo pipefail',1)[1]
    assert all('test -z "${PRODUCTION_KEY:-}"' in x for x in (candidate,accept,publish))
    assert 'BUILDX_METADATA_PROVENANCE=max' in candidate and '--provenance=mode=max' in candidate
    assert 'BUILDX_GIT_CHECK_DIRTY=true' in candidate and 'BUILDX_GIT_INFO=true' in candidate
    assert '--build-context "release-input=$work/release-input"' in candidate and 'PATCHPLAN_RELEASE_INDEX_SHA256="$index_sha"' in candidate
    assert 'clean-build-source "$evidence" before' in candidate and 'clean-build-source "$evidence" after' in candidate
    assert '"$work/bin-home" "$work/release-input"' in sign
    steps=['candidate-manifest','docker pull --platform linux/amd64','verify-candidate-config','image-runtime-smoke.sh','scan-image.sh remote "$ref"','inspect-candidate']
    assert [candidate.index(x) for x in steps]==sorted(candidate.index(x) for x in steps)
    # One scan script and one rule for CI, candidate and publication; nothing filters a finding.
    # No program of a workflow or script takes modules from the folder that it is started in.
    for f in [*(ROOT/'.github/workflows').glob('*.yml'),*(ROOT/'scripts').glob('*.sh')]:
        loose=[l.strip() for l in f.read_text().splitlines() if not l.lstrip().startswith('#') and re.search(r'(^|[\s(;&"])python3?\s+(?!-I\b)(-|\S+\.py\b)',l)]
        assert not loose,(f.name,loose)
    assert sign.index('! -type f ! -type d')<sign.index('printf \'%s\\n\' "$PRODUCTION_KEY"')<sign.index('python3 -I -B packaging/build.py')
    verify,copy,release,documentation=(publish.split(f'\n{n}() {{\n',1)[1].split('\n}\n',1)[0] for n in ('verify','copy','release','documentation'))
    assert 'scan-image.sh local patchplan-home:ci-signed' in ci and 'scan-image.sh remote "$ref"' in verify and '--image-src remote' in scan and 'scan-check' in scan
    assert 'INTEGRATION_IMAGE: "${{ runner.temp }}/integration-image"' in ci and 'name: "integration-image-${{ github.run_attempt }}"' in ci
    for text in (scan,integration):
        for forbidden in ('--severity','--ignore-unfixed','--vex','--ignore-policy','--skip-files','--skip-dirs','.trivyignore'):
            assert forbidden not in text,forbidden
        # The scanner of a release comes from the approved revision, and no other scanner is used.
        assert text.count('--target scanner-export')==1 and '"${SCANNER_SOURCE:-.}"\n' in text.split('--target scanner-export',1)[1].split('\n',1)[0]+'\n' and text.count('"$work/scanner/trivy" "$@"')==1
        # Its database is accepted before the first scan, and every scan reads that one (behaviour: integration-scan.test.py).
        load='python3 -I scripts/vulnerability-database.py load "$work/scanner/trivy" "$work" "$started"\n'
        assert text.count(load)==1 and '--db-repository' not in text and '--download-db-only' not in text and text.count(' --skip-db-update ')==text.count('trivy image ')==(4 if text is integration else 2)
        assert text.count('python3 -I scripts/vulnerability-database.py unchanged "$work"\n')==(2 if text is integration else 1) and (text is integration or text.index(load)<text.index('trivy image '))
    # Everything is verified once, behind the approval and before the first write; no switch makes it weaker.
    assert wf.count('production-publish.sh verify')==1 and 'production-publish.sh' not in jobs['accept'] and 'REHEARSAL' not in wf+publish
    assert [jobs['publish'].index('production-publish.sh '+x) for x in ('verify','copy','release','documentation')]==sorted(jobs['publish'].index('production-publish.sh '+x) for x in ('verify','copy','release','documentation'))
    assert jobs['publish'].index('Keep the receipt') < jobs['publish'].index('production-publish.sh documentation')
    # Decision and history; reservation before the first public byte; copy; draft, check, publish. Nothing is replaced or forced.
    for text,steps in ((verify,['pipeline preflight','docs-sync.py notes','fetch-evidence','PUBLISHER_PRESENT','scan-image.sh remote','fetch-integration','integration-image.sh rescan','pipeline approve','pipeline package-history','pipeline publication-state']),
                       (copy,['pipeline publication-state','pipeline publisher','pipeline reserve','skopeo copy --all --preserve-digests','pipeline check-published']),
                       (release,['pipeline check-published','pipeline publication-state','gh release create','gh release upload','pipeline check-draft','--draft=false','pipeline receipt']),
                       (documentation,['scripts/publish-docs.py','gh pr list','gh pr create'])):
        assert [text.index(x) for x in steps]==sorted(text.index(x) for x in steps)
    # What can write is only where it belongs, and the step with the publishing token runs no container.
    assert not any(x in verify for x in ('skopeo','gh release','gh pr','pipeline reserve','token')) and not any(x in copy+release for x in ('docker ','scan-image','integration-image')) and 'token' not in release+documentation and 'gh pr' not in release
    assert publish.index('unset PUBLISH_TOKEN')<publish.index('pipeline()') and copy.count('$token')==2
    source=(ROOT/'scripts/production-pipeline.py').read_text()
    assert re.findall(r"remote_git\('push'.*",source)==["remote_git('push', '--quiet', 'origin', f'{made}:refs/heads/ledger/v{version}')"]
    for text in (publish,source,script('publish-docs.py'),wf,access,script('registry-access-check.sh')):
        assert not any(x in text for x in ('--force','--clobber','push -f','gh release delete','origin main:','HEAD:main','git push origin main','--method','-X ')),'overwrite'
    assert not any('docker push' in x for x in (publish,source,wf))
    probe=script('check-buildkit-provenance.sh')
    assert '--push' not in probe and 'docker login' not in probe and '--provenance=mode=max' in probe
    assert '--build-context "release-input=$work/release-input"' in probe and 'bash scripts/check-buildkit-provenance.sh existing' in wf and 'bash scripts/check-buildkit-provenance.sh' in ci
    failures,refs=P['G']['check_dockerfile']((ROOT/'Dockerfile').read_text())
    assert not failures and len(refs)==4,failures
    print('PASS (static): one workflow, started by hand on main; two protected environments; the approved policy judges before either secret; each secret in one step; only the publishing account reaches the public package; nothing is overwritten')


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        for func in (core,frontend_diagnostics,digest_diagnostics,scan_rule,package_history,ledger_check,registry_access):
            d=root/func.__name__;d.mkdir();func(d)
    static()
