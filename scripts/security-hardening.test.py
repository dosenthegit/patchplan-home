"""K37.7 security regression tests using synthetic data only."""
import runpy
from pathlib import Path
root = Path(__file__).resolve().parents[1]
pipeline = runpy.run_path(str(root/'scripts/production-pipeline.py'))
docker = (root/'Dockerfile').read_text().split('ENV NODE_ENV=production')[-1]
assert docker.index('npm ci --omit=dev') < docker.index('rm -rf /usr/local/lib/node_modules/npm') < docker.index('USER 1000')
print('PASS: K37.7 runtime packaging')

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

# K38: one CVE decision rule. No second rule, CVE or package name may appear in any other script.
import json
gate=pipeline['G']
rule=json.loads((root/'release/acceptance-requirements.json').read_text())['serverImage']
for name in ('production-pipeline.py','candidate-observations.py','production-candidate.sh','production-publish.sh','acceptance-evidence.py'):
    text=(root/'scripts'/name).read_text()
    assert 'zlib' not in text and "'CRITICAL'" not in text and not __import__('re').search(r'CVE-\d{4}-\d{4,}',text), name
text=(root/'scripts/production-pipeline.py').read_text()
assert text.count("G['scan_decision'](")==2 and "G['verify_server_image'](" in text
assert (root/'scripts/release-gate.py').read_text().count('scan_decision(report')==2  # definition and the gate's own call


def rows(vulnerabilities=(), modules=(('stdlib','v1.27.5'),('golang.org/x/net','v0.64.0'))):
    return {'Results':[{'Target':'fixture','Type':'alpine','Class':'os-pkgs','Packages':[{'Name':'musl'}],'Vulnerabilities':list(vulnerabilities)},
                       {'Target':'Node.js','Type':'node-pkg','Class':'lang-pkgs','Packages':[{'Name':'pdf-lib'}]},
                       {'Target':'usr/local/bin/trivy','Class':'lang-pkgs','Type':'gobinary',
                        'Packages':[{'Name':n,'Version':v} for n,v in modules]}]}


def decide(report):
    return gate['scan_decision'](report,[],rule)


clean=decide(rows())
assert not clean['errors'] and not clean['unresolved']
assert not decide(rows(modules=(('stdlib','v1.28.0'),('golang.org/x/net','v0.70.1'))))['errors']  # newer is accepted
for modules in ((('stdlib','v1.27.5'),),(('stdlib','v1.27.4'),('golang.org/x/net','v0.64.0')),
                (('stdlib','devel'),('golang.org/x/net','v0.64.0')),(('stdlib','v1.27.5'),)*2+(('golang.org/x/net','v0.64.0'),)):
    assert decide(rows(modules=modules))['errors'], modules
for missing in range(3):
    report=rows();del report['Results'][missing]
    assert decide(report)['errors']
for finding in rule['scan']['refusedFindings']:
    assert decide(rows([dict(Severity='LOW',VulnerabilityID=finding)]))['errors']
for package in ('zlib','zlib1g','openssl'):  # the former Debian zlib special case is an ordinary finding
    found=decide(rows([dict(Severity='CRITICAL',VulnerabilityID='CVE-2023-45853',PkgName=package,InstalledVersion='1')]))
    assert not found['errors'] and found['unresolved']==[('CVE-2023-45853',package,'1')]
for bad in (None,{},{'Results':[]},{'Results':{}}):
    assert decide(bad)['errors']
print('PASS: K38 single CVE decision rule: coverage, scanner modules, regressed findings, no special cases')

# K38: the Node.js floor really runs in the image build and refuses the vulnerable releases.
floor=docker.split('RUN node -e "',1)[1].split('"\n',1)[0]
for version,accepted in (('26.15.1',True),('26.16.0',True),('26.15.0',False),('26.2.9',False),('27.0.0',False),('24.19.0',False)):
    code=floor.replace('process.versions.node',repr(version))
    assert (subprocess.run(['node','-e',code],capture_output=True).returncode==0) is accepted, version
print('PASS: K38 Node.js security floor in the server image')


def upgrade_commit_order():
    """K38: power loss at any step after a verified upgrade must leave a state that repair can handle."""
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
                u['apply_changes']({target: (b'new', 0o600)}, {'operation': 'upgrade', 'from': {}, 'to': {}}, lambda: None, False)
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
    print('PASS: K38 upgrade commit order survives power loss after verification (Linux functional, Windows static)')


upgrade_commit_order()
