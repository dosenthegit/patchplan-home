"""regression fixtures. No registry, release credentials, native evidence or publication."""
import base64
import contextlib
import io
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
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
    ci = {'commit': COMMIT, 'run': f'https://github.com/{REPO}/actions/runs/123', 'jobs': {'linux':'PASS','windows':'PASS'}}
    P['ci_check'](ci, REPO, COMMIT, '123')
    for change in ({'commit':'b'*40}, {'jobs':{'linux':'PASS'}}, {'jobs':{'linux':'PASS','windows':'FAIL'}}, {'jobs':{'linux':'PASS','windows':'PASS','extra':'FAIL'}},
                   {'run':'https://example.invalid/'}):
        reject(lambda: P['ci_check'](dict(ci, **change), REPO, COMMIT, '123'), 'CI')
    trusted_run={'head_sha':COMMIT,'head_branch':'main','path':'.github/workflows/ci.yml',
                 'event':'push','status':'completed','conclusion':'success',
                 'head_repository':{'full_name':REPO}}
    ci_calls=[]
    def fake_cmd(*args, **kw):
        ci_calls.append(args)
        if args[:3]==('gh','run','download'):
            Path(args[-1], 'ci-results.json').write_text(json.dumps(ci))
        if args[:3]==('gh','attestation','verify'):
            assert '--source-digest' in args and COMMIT in args
            assert REPO+'/.github/workflows/ci.yml' in args and '--deny-self-hosted-runners' in args
            kw['stdout'].write(b'fixture verification')
    with patch.dict(M,{'checkout':lambda:(REPO,COMMIT),'api':lambda _:trusted_run,'cmd':fake_cmd}):
        P['verify_ci']('123',work/'ci-verified')
        assert len(ci_calls)==2
    for bad_run in ({'head_sha':'b'*40},{'event':'pull_request'},{'path':'.github/workflows/other.yml'},
                    {'head_repository':{'full_name':'another/fork'}},{'conclusion':'failure'}):
        with patch.dict(M,{'checkout':lambda:(REPO,COMMIT),'api':lambda _:dict(trusted_run,**bad_run),'cmd':fake_cmd}):
            reject(lambda:P['verify_ci']('123',work/'ci-invalid'),'trusted CI')
    assert len(ci_calls)==2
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
    for n, (name,mode) in enumerate([('../bad',None), ('logs/../bad',None), ('/bad',None),
        ('logs/debian-12/x.log',stat.S_IFLNK|0o777), ('private.pem',None), ('logs/debian-12/x.log:ads',None)]):
        z=work/f'bad{n}.zip'
        with zipfile.ZipFile(z,'w') as f:
            i=zipfile.ZipInfo(name)
            if mode: i.external_attr=mode<<16
            f.writestr(i,b'fixture')
        reject(lambda:P['safe_extract'](z,work/f'bad{n}'),'evidence' if n!=3 else 'nonregular')
    z=work/'good.zip'
    with zipfile.ZipFile(z,'w') as f:
        f.writestr('debian-12.json','{}')
        f.writestr('debian-12.json.sig','fixture signature')
        f.writestr('logs/debian-12/install-clean.log','fixture log')
    out=work/'good'
    P['safe_extract'](z,out)
    assert (out/'logs/debian-12/install-clean.log').read_text()=='fixture log'
    # CI and candidate repository-side constraints use isolated API fixtures.
    with patch.dict(M, {'package_endpoint':lambda *_:'fixture','api':lambda _: {'visibility':'public'}}):
        reject(P['private_candidate'],'private')
    with patch.dict(M, {'package_endpoint':lambda *_:'fixture','api':lambda _: {'visibility':'private'}}):
        P['private_candidate']()
    print('PASS: independent key roles, exact CI/pinned baseline, registry privacy, digest validation, safe private evidence extraction')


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
         'Results':[{'Target':'fixture','Class':'os-pkgs','Type':'alpine','Packages':[{'Name':'musl'}],'Vulnerabilities':[{'VulnerabilityID':'CVE-0000-0001','Severity':'HIGH'}]}]+covered()[1:]}
    scan_dir=absent/'scan';scan_dir.mkdir(); (scan_dir/'version.txt').write_text('fixture')
    src=work/'raw-scan.json';dst=scan_dir/'server-image.trivy.json'
    src.write_text(json.dumps(rep));P['export_scan'](src,dst)
    exported=json.loads(dst.read_bytes())
    expected=json.loads(src.read_bytes());expected['Metadata'].pop('ImageConfig')
    assert exported==expected and marker not in dst.read_text()
    with patch.dict(M,{'checkout':lambda:(REPO,COMMIT),'keys':lambda:(pub,'accept','lab'),
                       'output':lambda *args:tree.encode()}):
        P['inspect_candidate'](absent,started,'f'*64)
        assert json.loads((absent/'candidate.json').read_text())['criticalReviewRequired'] is False
        paired = json.loads(json.dumps(md))
        paired['buildx.build.provenance']['invocation']['parameters']['args'].update({
            'frontend.caps':'moby.buildkit.frontend.contexts+forward',
            'sharedkey:localdir:release-input':'release-input:'+'a1'*8})
        path.write_text(json.dumps(paired))
        P['inspect_candidate'](absent,started,'f'*64)
        # The real candidate gate blocks a known-but-unapproved frontend option
        # and a private-looking key. The failure artifact survives without raw
        # names/values, and the same check remains mandatory on publication.
        unexpected=json.loads(json.dumps(md))
        args=unexpected['buildx.build.provenance']['invocation']['parameters']['args']
        args.update({'frontend.caps':marker,'fixture-private-name.invalid':marker})
        path.write_text(json.dumps(unexpected))
        stderr=io.StringIO()
        with contextlib.redirect_stderr(stderr):
            reject(lambda:P['inspect_candidate'](absent,started,'f'*64),'unrecognised build parameters')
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
            reject(lambda:P['inspect_candidate'](absent,started,'f'*64),'scan report covers another image')
        critical=json.loads(json.dumps(exported));critical['Results'][0]['Vulnerabilities'][0]['Severity']='CRITICAL'
        dst.write_text(json.dumps(critical))
        dirty=json.loads(json.dumps(md))
        dirty['buildx.build.provenance']['metadata']['https://mobyproject.org/buildkit@v1#metadata']['vcs']['revision']=COMMIT+'-dirty'
        assert P['provenance_diagnostic'](dirty,COMMIT)['revisionState']=='dirty'
        path.write_text(json.dumps(dirty))
        reject(lambda:P['inspect_candidate'](absent,started,'f'*64),'modified source revision')
        path.write_text(json.dumps(md))
        reject(lambda:P['inspect_candidate'](absent,started,'a'*64),'build arguments differ')
        P['inspect_candidate'](absent,started,'f'*64)
        assert json.loads((absent/'candidate.json').read_text())['criticalReviewRequired'] is True
        dst.write_text(json.dumps(dict(exported,Results=covered())))
        P['scan_diagnostics'](absent)
        # Every CRITICAL finding is treated alike: kept for review, exactly the fields a signed
        # exception must name are exported, and no free text from the report.
        critical['Results'][0]['Vulnerabilities'][0].update(VulnerabilityID='CVE-2023-45853',PkgName='zlib',InstalledVersion='1.3.2-r0',Title=marker)
        dst.write_text(json.dumps(critical))
        P['scan_diagnostics'](absent)
        diag_raw=(absent.parent/'candidate-digest-diagnostics.json').read_text()
        diag=json.loads(diag_raw)['scanDecision']
        assert marker not in diag_raw and diag['identityMatches'] and diag['passed'] and diag['reviewRequired']
        assert diag['unresolved']==[{'id':'CVE-2023-45853','package':'zlib','installedVersion':'1.3.2-r0','location':critical['Results'][0]['Vulnerabilities'][0].get('PkgPath') or critical['Results'][0]['Target']}]
        assert diag['scanReportSha256']==hashlib.sha256(dst.read_bytes()).hexdigest() and json.loads((absent/'candidate.json').read_text())['manifestDigest']==diag['imageDigest']
        assert diag['counts']['CRITICAL']==1
        dst.write_text(json.dumps(dict(exported,Results=covered()[:2])))
        reject(lambda:P['scan_diagnostics'](absent),'refused by the CVE decision rule')

        assert json.loads((absent/'candidate.json').read_text())['releaseApproved'] is False
        dst.write_text(json.dumps(exported));(absent/gm['CONFIG_VERIFICATION_FILE']).write_text('{}')
        reject(lambda:P['inspect_candidate'](absent,started,'f'*64),'config verification receipt does not bind')
    print('PASS: actual candidate inspector, exact scan identity and all findings retained; raw image config excluded from public scan evidence')
    print('PASS: OCI index regression; missing-only path, exact registry bytes, raw config, local pull, safe diagnostics, malformed/mismatch refusal')


def covered():
    return [{'Target':'fixture (alpine 3.25)','Type':'alpine','Class':'os-pkgs','Packages':[{'Name':'musl'}]},
            {'Target':'Node.js','Type':'node-pkg','Class':'lang-pkgs','Packages':[{'Name':'pdf-lib'}]},
            {'Target':'usr/local/bin/trivy','Class':'lang-pkgs','Type':'gobinary',
             'Packages':[{'Name':'stdlib','Version':'v1.27.5'},{'Name':'golang.org/x/net','Version':'v0.64.0'}]}]


def promotion(work):
    packages=work/'packages'; packages.mkdir()
    evidence=work/'evidence'; evidence.mkdir()
    cfg_raw,cfg,manifest,index,meta,img,_=oci_fixture()
    meta.pop('containerimage.config.digest')
    img['configVerification']={'file':P['G']['CONFIG_VERIFICATION_FILE'],'sha256':'0'*64}  # mocked full gate below
    now=dt.datetime.now(dt.timezone.utc)
    doc={'build':{'metadata':{'file':'build/metadata.json'}},'image':img,'scan':{'target':img['ref'],'report':{'file':'scan/report.json'},'exceptions':[]}}
    (evidence/'build').mkdir(); (evidence/'build/metadata.json').write_text(json.dumps(meta))
    (evidence/'scan').mkdir()
    (evidence/'server-image.json').write_text(json.dumps(doc))
    report=evidence/'scan/report.json';report.write_text(json.dumps({'CreatedAt':now.isoformat(),'Results':covered()}))
    calls=[];checks=[]
    def gate(args,**kw):
        calls.append(args)
        assert '--scope' not in args and '--evidence' in args and '--evidence-pubkey' in args
        return subprocess.CompletedProcess(args,0,b'fixture gate output',b'')
    def verify(image,commit,config):
        assert image==img and commit==COMMIT and config==cfg
        checks.append(image['ref'])
    mocks={'checkout':lambda:(REPO,COMMIT),'keys':lambda:('pub','accept','lab'),
           'raw_manifest':lambda ref,digest:index if digest==img['indexDigest'] else manifest,
           'verify_config_and_local':verify}
    with patch.dict(M,mocks):
        with patch('subprocess.run',side_effect=gate):
            P['promotion_preflight'](evidence,packages,img['indexDigest'])
            reject(lambda:P['promotion_preflight'](evidence,packages,D1),'selected private candidate')
            report.write_text(json.dumps({'CreatedAt':(now-dt.timedelta(days=8)).isoformat()}))
            reject(lambda:P['promotion_preflight'](evidence,packages,img['indexDigest']),'older than seven')
            report.write_text(json.dumps({'CreatedAt':now.isoformat(),'Results':covered()}))
            # publication repeats the gate's rule, including the expiry of signed exceptions.
            found=covered();found[0]['Vulnerabilities']=[{'VulnerabilityID':'CVE-0000-0002','Severity':'CRITICAL','PkgName':'fixture','InstalledVersion':'1.0'}]
            report.write_text(json.dumps({'CreatedAt':now.isoformat(),'Results':found}))
            z=lambda t:t.strftime('%Y-%m-%dT%H:%M:%SZ')
            waiver=dict(id='CVE-0000-0002',package='fixture',installedVersion='1.0',location=found[0]['Target'],imageDigest=img['manifestDigest'],
                        scanReportSha256=hashlib.sha256(report.read_bytes()).hexdigest(),reason='Synthetic waiver, fixture only',approver='Fixture Owner',
                        approvedAt=z(now-dt.timedelta(days=5)),expiresAt=z(now+dt.timedelta(days=5)))
            for exceptions,accepted in (([],False),([waiver],True),([dict(waiver,expiresAt=z(now-dt.timedelta(minutes=1)))],False),
                                         ([dict(waiver,imageDigest=D1)],False),([dict(waiver,scanReportSha256='0'*64)],False)):
                doc['scan']['exceptions']=exceptions
                (evidence/'server-image.json').write_text(json.dumps(doc))
                run=lambda:P['promotion_preflight'](evidence,packages,img['indexDigest'])
                run() if accepted else reject(run,'CVE decision rule refused')
            doc['scan']['exceptions']=[]
            (evidence/'server-image.json').write_text(json.dumps(doc))
            report.write_text(json.dumps({'CreatedAt':now.isoformat(),'Results':covered()}))
            with patch.dict(M,{'verify_config_and_local':lambda *a: (_ for _ in ()).throw(ValueError('config blob differs'))}):
                reject(lambda:P['promotion_preflight'](evidence,packages,img['indexDigest']),'config blob differs')
            no_receipt=json.loads(json.dumps(doc));no_receipt['image'].pop('configVerification')
            (evidence/'server-image.json').write_text(json.dumps(no_receipt))
            reject(lambda:P['promotion_preflight'](evidence,packages,img['indexDigest']),'requires signed config verification receipt')
        with patch('subprocess.run',return_value=subprocess.CompletedProcess([],1,b'private gate diagnostic',b'')):
            reject(lambda:P['promotion_preflight'](evidence,packages,img['indexDigest']),'Full release gate refused')
    assert len(calls)==10 and checks==[img['ref']]*2
    print('PASS: full gate and independent config verification required before candidate approval; wrong digest, stale scan and gate failure refused')


def package_history(work):
    """G2: the ledger in Git and the releases on GitHub must both agree with the packages."""
    packages=work/'packages';packages.mkdir()
    raw=json.dumps({'version':'3.3.1','files':[]}).encode();(packages/'RELEASE-INDEX.json').write_bytes(raw)
    digest=lambda b:hashlib.sha256(b).hexdigest()
    older=json.dumps({'version':'3.3.0','files':[]}).encode();changed=json.dumps({'version':'3.3.1','files':[1]}).encode()
    entry=lambda product,b:{'product':product,'packages':json.loads(b)['version'],'releaseIndexSha256':digest(b)}
    def run(ledger,releases,problem=None):
        blobs={i:b for i,(_,b) in enumerate(releases,1)}
        listing=[[{'tag_name':tag,'draft':False,'assets':[{'name':'RELEASE-INDEX.json','id':i,'digest':'sha256:'+digest(b)}] if b else []} for i,(tag,b) in enumerate(releases,1)]]
        def out(*args):
            return json.dumps(listing).encode() if '--paginate' in args else blobs[int(args[-1].rsplit('/',1)[1])]
        def published(commit,check):
            if problem:check(False,problem)
            return ledger
        with patch.dict(M,{'checkout':lambda:(REPO,COMMIT),'output':out,'G':{**M['G'],'published_packages':published}}):P['package_history'](packages)
    run([],[])
    run([entry('3.3.0',older)],[('v3.3.0',older),('v3.2.3',b''),('nightly',b'')])
    run([entry('3.3.1',raw)],[('v3.3.1',raw)])  # server-only release: byte-identical packages
    reject(lambda:run([entry('3.3.1',changed)],[('v3.3.1',changed)]),'other content')
    reject(lambda:run([entry('3.3.1',changed)],[]),'other content')  # the release was deleted, the ledger remembers
    reject(lambda:run([],[('v3.3.0',older)]),'not entered')
    reject(lambda:run([entry('3.3.0',older)],[('v3.3.0',changed)]),'not entered')
    reject(lambda:run([],[('v3.3.0',b'')]),'no release index')
    reject(lambda:run([],[],problem='an entry of an earlier commit was changed'),'earlier commit')
    print('PASS: package history needs agreement of ledger and GitHub releases; changed content, missing entries and unprovable releases are refused')


def publication_order(work):
    # Execute the real shell orchestration with isolated executable stubs. The
    # real gate, signer, Docker, registry and GitHub are NOT invoked by this test.
    fake=work/'fake';fake.mkdir()
    log=work/'calls'
    stub='''#!/bin/bash
set -eu
tool=${0##*/}
printf '%s %s\n' "$tool" "$*" >> "$CALLS"
if [[ $tool == python3 ]]; then
  case "${3:-}" in
    approve) test "${MODE:-}" != gate-fail ;;
    package-history) test "${MODE:-}" != other-packages ;;
    resolve-index) echo "ghcr.io/example/patchplan-home-candidate@sha256:$(printf '2%.0s' {1..64})" ;;
    check-published) test "${MODE:-}" != copy-mismatch ;;
  esac
  if [[ ${1:-} == -c ]]; then echo 3.3.0; fi
elif [[ $tool == docker ]]; then
  if [[ ${1:-} == create ]]; then echo disposable; fi
  if [[ ${1:-} == cp ]]; then mkdir -p "$3"; touch "$3/RELEASE-INDEX.json"; fi
elif [[ $tool == skopeo ]]; then
  test "${MODE:-}" != copy-fail
fi
'''
    for n in ('python3','docker','skopeo','gh'):
        p=fake/n;p.write_text(stub);p.chmod(0o700)
    temp=work/'temporary';pub=temp/'patchplan-release-publish';pub.mkdir(parents=True)
    (pub/'evidence').mkdir()
    env=dict(os.environ,PATH=str(fake)+':'+os.environ['PATH'],CALLS=str(log),RUNNER_TEMP=str(temp),
             GITHUB_REPOSITORY=REPO,GITHUB_SHA=COMMIT,CANDIDATE_INDEX=D1,DOCKER_CONFIG=str(temp))
    env.pop('PRODUCTION_KEY',None)
    for mode in ('gate-fail','other-packages','copy-fail','copy-mismatch','success'):
        log.write_text('')
        r=subprocess.run(['bash',str(ROOT/'scripts/production-publish.sh')],cwd=ROOT,
                         env=dict(env,MODE=mode),capture_output=True,text=True)
        calls=log.read_text()
        if mode in ('gate-fail','other-packages'):
            assert r.returncode and 'skopeo ' not in calls and 'gh release' not in calls,calls
        elif mode in ('copy-fail','copy-mismatch'):
            assert r.returncode and 'skopeo copy' in calls and 'gh release' not in calls,calls
        else:
            assert r.returncode==0,(r.stderr,calls)
            assert calls.index(' approve ') < calls.index(' package-history ') < calls.index('skopeo copy') < calls.index('check-published') < calls.index('gh release create') < calls.index('gh release edit')
    print('PASS: publication orchestration never copies or publishes after failed gate; failed copy/mismatch never publishes release')


def static():
    wf=(ROOT/'.github/workflows/production-candidate.yml').read_text()
    pub=(ROOT/'.github/workflows/production-publish.yml').read_text()
    assert 'workflow_dispatch:' in wf and 'workflow_dispatch:' in pub and 'pull_request:' not in wf+pub
    assert 'environment: production-signing' in wf and 'environment: production-publish' in pub
    assert wf.count('secrets.PATCHPLAN_PRODUCTION_RELEASE_KEY')==1 and 'PATCHPLAN_PRODUCTION_RELEASE_KEY' not in pub
    export = wf.split('- name: Export non-secret candidate evidence inputs only',1)[1].split('      - name:',1)[0]
    expected_paths = {'candidate.json','build/server-image.metadata.json','image/index.json','image/manifest.json','image/config-verification.json','scan/version.txt','scan/server-image.trivy.json','scan/server-image.cdx.json'}
    assert {line.split('candidate-metadata/',1)[1].strip() for line in export.splitlines() if 'candidate-metadata/' in line} == expected_paths
    assert 'server-image.trivy.raw.json' not in export
    for workflow, suffix in ((wf, 'docker'), (pub, 'publish-docker')):
        job_env = workflow.split('    env:\n', 1)[1].split('    steps:\n', 1)[0]
        assert 'runner.' not in job_env and 'DOCKER_CONFIG:' not in job_env
        assert f'patchplan-release-{suffix}' in workflow
        assert '"$RUNNER_TEMP" >> "$GITHUB_ENV"' in workflow
        assert workflow.index('Set runner-local Docker configuration path') < workflow.index('uses: actions/checkout')
    ci = (ROOT/'.github/workflows/ci.yml').read_text()
    import re
    for workflow in (wf,pub,ci):
        assert all(re.fullmatch(r'actions/[a-z-]+@[0-9a-f]{40}', ref) for ref in re.findall(r'uses:\s*(\S+)',workflow))
    for lab in (ROOT/'.github/workflows').glob('rc*-lab.yml'):
        content=lab.read_text()
        assert 'permissions: {}' in content and 'Retired.' in content
        assert all(x not in content for x in ('uses:','secrets.','docker ','upload-artifact','LAB_KEY'))

    assert 'actionlint@v1.7.7' in ci and '.github/workflows/*.yml' in ci
    diagnostics = wf.split('- name: Keep safe digest diagnostics even when the candidate fails', 1)[1].split('      - name:', 1)[0]
    assert 'always()' in diagnostics and "steps.candidate.outcome == 'failure'" in diagnostics
    assert 'path: ${{ runner.temp }}/patchplan-release/candidate-digest-diagnostics.json' in diagnostics
    assert 'candidate-metadata/' not in diagnostics and 'release-packages' not in diagnostics
    assert wf.index('Keep safe digest diagnostics') < wf.index('Attest the privately staged candidate digest') < wf.index('Remove local private material')
    assert 'private-evidence' in pub and 'secrets.PATCHPLAN_PRIVATE_EVIDENCE_TOKEN' in pub
    assert not any(s in wf+pub for s in ('continue-on-error','|| true','set +e'))
    sign=(ROOT/'scripts/production-sign.sh').read_text()
    candidate=(ROOT/'scripts/production-candidate.sh').read_text()
    assert 'unset PRODUCTION_KEY' in sign and 'docker ' not in sign.lower().split('set -euo pipefail',1)[1]
    assert 'BUILDX_METADATA_PROVENANCE=max' in candidate and '--provenance=mode=max' in candidate
    assert '--image-src remote' in candidate and 'private-candidate' in candidate
    assert 'BUILDX_GIT_CHECK_DIRTY=true' in candidate and 'BUILDX_GIT_INFO=true' in candidate
    assert '--build-context "release-input=$work/release-input"' in candidate
    assert 'PATCHPLAN_RELEASE_INDEX_SHA256="$index_sha"' in candidate
    assert 'clean-build-source "$evidence" before' in candidate and 'clean-build-source "$evidence" after' in candidate
    assert '"$work/bin-home" "$work/release-input"' in sign
    assert 'scan-diagnostics "$evidence"' in candidate
    assert wf.index('Verify actual BuildKit named-context provenance before signing') < wf.index('Sign release packages using the protected production key')
    assert 'bash scripts/check-buildkit-provenance.sh existing' in wf
    assert 'bash scripts/check-buildkit-provenance.sh' in ci
    probe = (ROOT/'scripts/check-buildkit-provenance.sh').read_text()
    assert '--push' not in probe and 'docker login' not in probe and '--provenance=mode=max' in probe
    assert '--build-context "release-input=$work/release-input"' in probe
    assert candidate.index('candidate-manifest') < candidate.index('docker pull --platform linux/amd64') < candidate.index('verify-candidate-config') < candidate.index('image-runtime-smoke.sh') < candidate.index('--image-src remote') < candidate.index('inspect-candidate')
    assert 'install -y --no-install-recommends skopeo' in wf
    assert 'production-pipeline; do' in (ROOT/'.github/workflows/ci.yml').read_text()
    failures,refs=P['G']['check_dockerfile']((ROOT/'Dockerfile').read_text())
    assert not failures and len(refs)==4,failures
    print('PASS: independent protected workflows, private-only signing/candidate stage, pinned Dockerfile, mandatory CI fixture')


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        for func in (core,frontend_diagnostics,digest_diagnostics,promotion,package_history,publication_order):
            d=root/func.__name__;d.mkdir();func(d)
    static()
