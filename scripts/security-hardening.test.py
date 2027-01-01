"""security regression tests using synthetic data only."""
import runpy
from pathlib import Path
root = Path(__file__).resolve().parents[1]
pipeline = runpy.run_path(str(root/'scripts/production-pipeline.py'))
docker = (root/'Dockerfile').read_text().split('ENV NODE_ENV=production')[-1]
assert docker.index('npm ci --omit=dev') < docker.index('rm -rf /usr/local/lib/node_modules/npm') < docker.index('USER 1000')
print('PASS: runtime packaging')

# Execute the actual post-removal check with a primed shell command cache.
import subprocess
import tempfile
check = docker.split(' /root/.npm',1)[1].split('&& node --input-type',1)[0].replace('\\\n',' ').strip()
assert check.startswith('&& ') and 'hash -r' in check
with tempfile.TemporaryDirectory() as tmp:
    for remaining in ('none','npm','npx'):
        script = """
        set -e
        PATH="$1"
        export PATH
        /bin/ln -s /bin/true "$1/npm"
        /bin/ln -s /bin/true "$1/npx"
        npm
        npx
        if [ "$2" != npm ]; then /bin/rm "$1/npm"; fi
        if [ "$2" != npx ]; then /bin/rm "$1/npx"; fi
        """ + check[3:]
        result = subprocess.run(['/bin/sh','-c',script,'fixture',tmp,remaining],capture_output=True)
        assert result.returncode == (0 if remaining=='none' else 1), result
        for name in ('npm','npx'):
            (Path(tmp)/name).unlink(missing_ok=True)
print('PASS: cached tool paths cleared and residual npm or npx rejected')

# one CVE decision rule. No second rule, CVE or package name may appear in any other script.
import json
gate=pipeline['G']
rule=json.loads((root/'release/acceptance-requirements.json').read_text())['serverImage']
for name in ('production-pipeline.py','production-candidate.sh','production-accept.sh','production-publish.sh','scan-image.sh','vulnerability-database.py','acceptance-evidence.py'):
    text=(root/'scripts'/name).read_text()
    assert 'zlib' not in text and "'CRITICAL'" not in text and not __import__('re').search(r'CVE-\d{4}-\d{4,}',text), name
text=(root/'scripts/production-pipeline.py').read_text()
assert text.count("G['scan_decision'](")==2 and "G['verify_server_image'](" in text
assert (root/'scripts/release-gate.py').read_text().count('scan_decision(report')==2  # definition and the gate's own call


otlp='go.opentelemetry.io/otel/exporters/otlp/'
exporters=tuple((otlp+name,'v1.48.0') for name in ('otlptrace','otlptrace/otlptracegrpc','otlpmetric/otlpmetricgrpc'))
reviewed=(('stdlib','v1.27.5'),('golang.org/x/net','v0.64.0'),*exporters)


def rows(vulnerabilities=(), modules=reviewed):
    return {'Results':[{'Target':'fixture','Type':'alpine','Class':'os-pkgs','Packages':[{'Name':'musl'}],'Vulnerabilities':list(vulnerabilities)},
                       {'Target':'Node.js','Type':'node-pkg','Class':'lang-pkgs','Packages':[{'Name':'pdf-lib'}]},
                       {'Target':'usr/local/bin/trivy','Class':'lang-pkgs','Type':'gobinary',
                        'Packages':[{'Name':n,'Version':v} for n,v in modules]}]}


def decide(report):
    return gate['scan_decision'](report,[],rule)


clean=decide(rows())
assert not clean['errors'] and not clean['unresolved']
assert not decide(rows(modules=(('stdlib','v1.28.0'),('golang.org/x/net','v0.70.1'),*((name,'v1.49.0') for name,_ in exporters))))['errors']  # newer is accepted
older={'stdlib':'v1.27.4','golang.org/x/net':'v0.63.0',**{name:'v1.47.0' for name,_ in exporters}}
for modules in (((name,wrong if name==bad else version) for name,version in reviewed) for bad in older for wrong in (older[bad],'devel')):
    assert decide(rows(modules=tuple(modules)))['errors']
for modules in (*(tuple(m for m in reviewed if m[0]!=name) for name in older),*(reviewed+(m,) for m in reviewed)):  # missing, and there twice
    assert decide(rows(modules=modules))['errors'], modules
for missing in range(3):
    report=rows();del report['Results'][missing]
    assert decide(report)['errors']
for finding in rule['scan']['refusedFindings']:
    assert decide(rows([dict(Severity='LOW',VulnerabilityID=finding)]))['errors']
for package in ('zlib','zlib1g','openssl'):  # the former Debian zlib special case is an ordinary finding
    found=decide(rows([dict(Severity='CRITICAL',VulnerabilityID='CVE-2023-45853',PkgName=package,InstalledVersion='1')]))
    assert not found['errors'] and [f[:3] for f in found['unresolved']]==[('CVE-2023-45853',package,'1')]
for bad in (None,{},{'Results':[]},{'Results':{}}):
    assert decide(bad)['errors']
print('PASS: single CVE decision rule: coverage, scanner modules, regressed findings, no special cases')

# the build of the scanner looks at the finished program: every corrected module once, in its version, never replaced.
build=(root/'scripts/build-scanner.sh').read_text()
wanted=dict(line.split('@') for line in subprocess.run(['bash','-c',build.split('# Corrected versions',1)[1].split('\nfor each',1)[0].split('\n',1)[1]+'\nprintf "%s\\n" $fixed'],
    capture_output=True,text=True,check=True).stdout.split())
assert {n:v[1:] for n,v in wanted.items()}=={n:v for n,v in rule['scan']['scannerModules'].items() if n!='stdlib'}  # the build and the rule name the same versions
look='awk '+build.split('\nawk ',1)[1].split(' /tmp/metadata\n',1)[0]


def accepted(modules, go='go1.27.5', path='github.com/aquasecurity/trivy/cmd/trivy'):
    text=f'/out/trivy: {go}\n\tpath\t{path}\n'+''.join('\t'+'\t'.join(m)+'\n' for m in modules)
    return subprocess.run(['bash','-c','fixed=$1\n'+look,'look',' '.join('@'.join(m) for m in wanted.items())],input=text,text=True).returncode==0


built=[('dep','github.com/spf13/cobra','v1.10.1','h1:x'),*(('dep',n,v,'h1:x') for n,v in wanted.items())]
assert accepted(built) and not accepted(built,go='go1.27.4') and not accepted(built,path='example.org/other')
for i in range(1,len(built)):
    module=built[i]
    for other in ([],[(*module[:2],'v0.1.0','h1:x')],[module,module],[module,(*module[:2],'v0.1.0','h1:x')],[module,('=>','example.org/fork','v1.0.0','h1:x')]):
        assert not accepted(built[:i]+other+built[i+1:]),(module,other)
print('PASS: the scanner build refuses a missing, older, repeated or replaced module')

# the Node.js floor really runs in the image build and refuses the vulnerable releases.
floor=docker.split('RUN node -e "',1)[1].split('"\n',1)[0]
for version,accepted in (('26.15.1',True),('26.16.0',True),('26.15.0',False),('26.2.9',False),('27.0.0',False),('24.19.0',False)):
    code=floor.replace('process.versions.node',repr(version))
    assert (subprocess.run(['node','-e',code],capture_output=True).returncode==0) is accepted, version
print('PASS: Node.js security floor in the server image')

# the BusyBox packages of the server image and of the separate integration image: exact versions,
# never below the corrected one, from the signed repositories of the base image. The commands run here
# against a simulated apk; the real installation is part of every image build in CI.
import os
import re


def busybox_step(runtime):
    steps=[line[4:] for line in runtime.replace('\\\n',' ').splitlines() if line.startswith('RUN ') and re.search(r'\bapk\b',line)]
    assert len(steps)==1 and steps[0].count('apk add ')==1, 'one package step in the runtime stage'
    step=steps[0]
    revision=re.search(r'\bfixed=(\d+)\.(\d+)\.(\d+)-r(\d+);',step)
    assert revision and tuple(map(int,revision.groups()))>=(1,38,0,13), 'BusyBox below the corrected version'
    version=revision.group(0)[6:-1]
    assert 'apk add --no-cache "busybox=$fixed" "busybox-binsh=$fixed" "ssl_client=$fixed";' in step
    for refused in ('--allow-untrusted','--repository','-X ','edge','apk upgrade','--force','--no-verify','http','|| '):
        assert refused not in step, refused
    others=['alpine-release-3.25.1-r0','libssl3-3.5.10-r0','musl-1.2.6-r7']
    family=['busybox','busybox-binsh','ssl_client']
    old=others+[name+'-1.38.0-r9' for name in family]
    new=others+[name+'-'+version for name in family]
    cases={'corrected':(new,0,True),'version not offered':(old,1,False),'nothing changed':(old,0,False),
           'one package left':(new[:-1]+old[-1:],0,False),'one package missing':(new[:-1],0,False),
           'other package changed':(['alpine-release-3.25.1-r0','libssl3-3.5.11-r0','musl-1.2.6-r7']+new[3:],0,False),
           'other package added':(new+['curl-8.24.0-r0'],0,False),'other package removed':(new[1:],0,False),
           'longer revision':(others+[name+'-'+version+'0' for name in family],0,False)}
    for name,(result,code,accepted) in cases.items():
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp)/'installed').write_text('\n'.join(old)+'\n');(Path(tmp)/'result').write_text('\n'.join(result)+'\n')
            (Path(tmp)/'apk').write_text(f'''#!/bin/sh
case "$*" in
 'info -v') cat "{tmp}/installed" ;;
 'add --no-cache busybox={version} busybox-binsh={version} ssl_client={version}') cp "{tmp}/result" "{tmp}/installed"; exit {code} ;;
 *) echo "unexpected: $*" >&2; exit 9 ;;
esac
''');(Path(tmp)/'apk').chmod(0o755)
            run=subprocess.run(['/bin/sh','-c',step],capture_output=True,env={'PATH':tmp+':'+os.environ['PATH'],'TMPDIR':tmp})
            assert (run.returncode==0) is accepted, (name,run)
    return step


server_step=busybox_step(docker.split('USER 1000')[0])
print('PASS: BusyBox packages of the server image: exact corrected version, no other package changes (apk simulated)')

# the integration image has the same steps with its own pins, and stays as small as it was.
sidecar=(root/'integrations/Dockerfile').read_text()
failures,bases=gate['check_dockerfile'](sidecar)
assert not failures and len(bases)==1 and re.fullmatch(r'node:26\.\d+\.\d+-alpine3\.\d+@sha256:[0-9a-f]{64}',bases[0]), (failures,bases)
sidecar_step=busybox_step(sidecar.split('USER node')[0])
pin=re.compile(r'fixed=[^;]+;')
assert pin.sub('',sidecar_step)==pin.sub('',server_step), 'the package steps of the two images must check the same things'
assert sidecar.split('RUN node -e "',1)[1].split('"\n',1)[0]==floor, 'the Node.js floors of the two images differ'
assert sidecar.rstrip().endswith('WORKDIR /app\nCOPY sbom.mjs service.mjs ./\nRUN install -d -o node -g node /state /feedback /exports\nUSER node\nCMD ["node","service.mjs"]')
assert sidecar.count('COPY ')==1 and sidecar.count('RUN ')==4 and not re.search(r'^(ENV|ARG|EXPOSE|VOLUME|ADD|ENTRYPOINT)\b',sidecar,re.M)
assert 'rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx /root/.npm' in sidecar
assert '! command -v npm && ! command -v npx' in sidecar and 'test -z "$(ls -A /usr/local/lib/node_modules)"' in sidecar
for name in ('service.mjs','sbom.mjs'):  # why npm is not needed: the service imports only Node.js itself and its own file
    imports=re.findall(r"^import .* from '([^']+)'",(root/'integrations'/name).read_text(),re.M)
    assert imports and all(x.startswith('node:') or x=='./sbom.mjs' for x in imports) and 'child_process' not in str(imports), (name,imports)
print('PASS: integration image: pinned base, Node.js floor, corrected BusyBox, no npm, unchanged service, user and command')


def upgrade_commit_order():
    """power loss at any step after a verified upgrade must leave a state that repair can handle."""
    import contextlib, io, os, runpy, shutil, tempfile
    ROOT = __import__("pathlib").Path(__file__).resolve().parents[1]
    from pathlib import Path

    class PowerLoss(BaseException):
        pass

    for crash_at in ('rename', 'after-rename', 'rmtree', None):
        with tempfile.TemporaryDirectory() as tmp:
            u = runpy.run_path(str(ROOT / 'packaging/upgrade-linux.py'), run_name='fixture')
            ns = u['apply_changes'].__globals__
            work, state, target = Path(tmp) / 'maint', Path(tmp) / 'state', Path(tmp) / 'installed'
            for d in (work, state):
                d.mkdir(mode=0o700)
            target.write_bytes(b'old'); (work / 'previous').mkdir()
            ns.update(WORK=work, PREVIOUS=work / 'previous', S=state, MARKER=state / 'upgrade.json',
                      protected=lambda *a, **k: None, read=lambda p, limit=0: Path(p).read_bytes())

            class Os:  # the production module, except for one simulated power loss
                def __getattr__(self, name):
                    return getattr(os, name)

                def rename(self, *a):
                    if crash_at == 'rename':
                        raise PowerLoss
                    os.rename(*a)
                    if crash_at == 'after-rename':
                        raise PowerLoss

            class Sh:
                def __getattr__(self, name):
                    return getattr(shutil, name)

                def rmtree(self, *a, **k):
                    if crash_at == 'rmtree':
                        raise PowerLoss
                    shutil.rmtree(*a, **k)
            ns.update(os=Os(), shutil=Sh())
            try:
                u['apply_changes']({target: (b'new', 0o600)}, {'operation': 'upgrade', 'from': {'pin': '0'*64}, 'to': {}}, lambda: None, False)
                assert crash_at is None
            except PowerLoss:
                assert crash_at
            ns.update(os=os, shutil=shutil)
            # Whatever happened, a marker may only remain together with the backup that it names.
            with contextlib.redirect_stdout(io.StringIO()):
                u['recover_interrupted'](False)
            assert target.read_bytes() in (b'old', b'new') and not (state / 'upgrade.json').exists(), crash_at
    ps = (ROOT / 'packaging/Upgrade-Windows.ps1').read_text()
    commit = ps.split('$complete=$true', 1)[1]
    assert commit.index('Remove-Item -LiteralPath $marker -Force') < commit.index('[IO.Directory]::Move($txDir,$previous)'), 'Windows commit order'
    print('PASS: upgrade commit order survives power loss after verification (Linux functional, Windows static)')


upgrade_commit_order()
