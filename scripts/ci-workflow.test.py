"""K-02/K-11 (static): the CI workflow masks no failure and release readiness needs every job.

Reads .github/workflows/ci.yml, which .dockerignore admits into the build context as the only
file under .github, so this check runs both in docker build and in CI.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def job_blocks(text):
    jobs = text[text.index('\njobs:\n') + 7:]
    return {m.group(1): m.group(2) for m in re.finditer(r'^  ([a-z0-9-]+):\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)', jobs, re.M | re.S)}


def main():
    wf = (ROOT / '.github/workflows/ci.yml').read_text()
    for bad in ('|| true', '|| echo', 'continue-on-error', '|| :', 'set +e', '|| exit 0'):
        assert bad not in wf, 'failure masking in the workflow: ' + bad
    jobs = job_blocks(wf)
    assert {'linux', 'migration-323', 'windows', 'release-readiness'} <= set(jobs), sorted(jobs)
    m = re.search(r'needs: \[([^\]]*)\]', jobs['release-readiness'])
    needs = {x.strip() for x in m.group(1).split(',')} if m else set()
    assert needs == set(jobs) - {'release-readiness'}, f'release-readiness must depend on every other job: {needs}'
    for m in re.finditer(r'if: always\(\)\n(.*)\n', wf):
        assert 'uses: actions/upload-artifact' in m.group(1), 'if: always() is only allowed for keeping results: ' + m.group(1)
    migration = jobs['migration-323']
    assert 'sudo python3 -I scripts/ci-migration-test.py --url "${{ vars.PATCHPLAN_HOME_323_ZIP_URL }}" --result migration-result.json' in migration
    assert 'PATCHPLAN_HOME_323_ZIP_SHA256' not in wf, 'the baseline digest must come from the repository, not a CI variable'
    readiness = jobs['release-readiness']
    assert "migration['result'] == 'PASS'" in readiness and "migration['commit'] == os.environ['GITHUB_SHA']" in readiness
    # K-16/K-18: the isolated Node stage needs the OpenSSL executable.
    dockerfile = (ROOT / 'Dockerfile').read_text()
    node_stage = dockerfile.split('FROM build AS test-node\n', 1)[1].split('\nFROM ', 1)[0]
    for package in ('openssl', 'curl', 'python3', 'ca-certificates', 'bash', 'coreutils'):
        assert re.search(r'(?:apt-get install|apk add)[^\n]*\b' + package + r'\b', node_stage), 'Node test stage needs ' + package
    assert 'command -v "$tool" || exit 1' in node_stage
    # K-22: the cross-language Guard test needs Python and the actual bootstrap verifier.
    go_stage = dockerfile.split(' AS go-agent\n', 1)[1].split('\nFROM ', 1)[0]
    assert re.search(r'(?:apt-get install|apk add)[^\n]*\bpython3\b', go_stage)
    assert 'COPY packaging/release_verify.py ./packaging/release_verify.py' in go_stage
    assert 'command -v python3; test -r packaging/release_verify.py;' in go_stage
    # K-23: the analyzer accepts one directory at a time; errors and findings must fail CI.
    analyzer = jobs['windows'].split('- name: PSScriptAnalyzer\n', 1)[1].split('- name:', 1)[0]
    assert "$ErrorActionPreference = 'Stop'" in analyzer
    assert "foreach ($path in 'agents/windows','packaging','scripts')" in analyzer
    assert 'Test-Path -LiteralPath $path -PathType Container' in analyzer
    assert 'Invoke-ScriptAnalyzer -Path $path -Recurse -Severity Error -ErrorAction Stop' in analyzer
    assert '$issues = foreach' in analyzer and 'if ($issues) { exit 1 }' in analyzer
    assert '-Path agents/windows,packaging,scripts' not in analyzer
    # K-24: acceptance credentials are synthetic and built directly as SecureString.
    acceptance = (ROOT / 'scripts/home-windows-acceptance.ps1').read_text()
    helper = (ROOT / 'scripts/windows-acceptance-token.ps1').read_text()
    token_test = (ROOT / 'scripts/windows-acceptance-token.test.ps1').read_text()
    for source in (acceptance, helper, token_test):
        assert '-AsPlainText' not in source, 'acceptance fixture must not use plaintext conversion'
        assert 'SuppressMessage' not in source, 'acceptance fixture must not suppress analyzer rules'
    for source in (acceptance, token_test):
        assert "Join-Path $PSScriptRoot 'windows-acceptance-token.ps1'" in source
        assert 'New-HomeAcceptanceEnrollmentSecret' in source
    for required in ('[System.Security.SecureString]::new()', 'RandomNumberGenerator]::Create()',
                     '$rng.GetBytes($bytes)', '$secret.AppendChar(', '$secret.MakeReadOnly()'):
        assert required in helper, 'synthetic SecureString fixture missing ' + required
    assert '$secret.Dispose()' in acceptance and '^home-[a-f0-9]{64}$' in token_test
    assert 'ZeroFreeBSTR' in token_test
    # K-25: check the real function fixtures, launcher expansion and native bridge wiring.
    runner = (ROOT / 'agents/windows/Runner.ps1').read_text()
    defined = set(re.findall(r'^function ([\w-]+)', runner, re.M))
    for filename in ('home-guard.test.ps1', 'windows-command-policy.test.ps1'):
        test = (ROOT / 'scripts' / filename).read_text()
        names = re.search(r"foreach \(\$name in ([^\n]+)\) \{", test)
        assert names, filename
        imported = set(re.findall(r"'([\w-]+)'", names.group(1)))
        assert imported <= defined, (filename, imported - defined)
        assert {'Test-JobPackages', 'Test-PackageName'} <= imported, filename
        assert 'Missing runner function' in test
    lifecycle = (ROOT / 'scripts/home-windows-lifecycle.test.ps1').read_text()
    launcher = (ROOT / 'packaging/install-online-windows.ps1').read_text()
    for marker in set(re.findall(r'@@[A-Z_]+@@', launcher)):
        assert "Replace('" + marker + "'," in lifecycle, 'Unexpanded launcher fixture marker ' + marker
    assert '.agentVersion' in lifecycle and 'ReleaseVerify.ps1' in lifecycle
    journal = (ROOT / 'scripts/windows-journal.test.ps1').read_text()
    names = re.search(r"foreach \(\$name in ([^\n]+)\) \{", journal)
    assert names
    for name in re.findall(r"'([^']+)'", names.group(1)):
        assert (ROOT / 'agents/windows' / name).is_file(), 'Missing journal fixture source ' + name
    assert "$PSVersionTable.PSEdition -eq 'Core'" in journal and "'pwsh.exe'" in journal
    bridge = (ROOT / 'scripts/windows-go-bridge.test.ps1').read_text()
    assert 'httpStatus":401' in bridge and '$first.code -ne 12' in bridge
    assert 'last-result-go.json' in bridge and 'claim,execute,report,report' in bridge
    windows = jobs['windows']
    assert 'go build -trimpath -o $bridge .' in windows
    assert "@('-Executable',$bridge)" in windows
    assert "foreach ($shell in 'powershell.exe','pwsh.exe')" in windows
    assert '& $shell @testArgs' in windows and 'if ($LASTEXITCODE -ne 0)' in windows
    assert '$failures.Add(' in windows and 'if ($failures.Count) { throw' in windows
    # K-26: both installed transport callers and the bridge fixture use the same
    # encoding-aware process startup and exact-byte writer. Preserve Guard's prior encoding fix.
    transport = (ROOT / 'agents/windows/Transport.ps1').read_text()
    start_helper = transport.split('function Start-HomeUtf8InputProcess',1)[1].split('function Send-HomeUtf8ProcessInput',1)[0]
    send_helper = transport.split('function Send-HomeUtf8ProcessInput',1)[1].split('function Get-PatchplanCurl',1)[0]
    assert '[Text.UTF8Encoding]::new($false,$true)' in start_helper
    assert "$StartInfo.PSObject.Properties['StandardInputEncoding']" in start_helper
    assert '$StartInfo.StandardInputEncoding = $utf8' in start_helper
    assert '[Console]::InputEncoding = $utf8' in start_helper and 'finally { [Console]::InputEncoding = $previousInput }' in start_helper
    assert 'GetPreamble().Length -ne 0' in send_helper
    assert '[Text.UTF8Encoding]::new($false,$true).GetBytes($Text)' in send_helper
    assert '$stream.Write($bytes,0,$bytes.Length)' in send_helper and 'finally { $stream.Dispose() }' in send_helper
    go_job = runner.split('function Invoke-GoJob',1)[1].split('function Invoke-GoWorker',1)[0]
    curl_request = transport.split('function Invoke-PatchplanRequest',1)[1]
    for name, body in (('Go job',go_job), ('curl',curl_request), ('bridge fixture',bridge)):
        assert 'Start-HomeUtf8InputProcess $start' in body and 'Send-HomeUtf8ProcessInput $process' in body, name
        assert '[Diagnostics.Process]::Start($start)' not in body and '$process.StandardInput.Close()' not in body, name
    assert '$process.WaitForExit()' in go_job and '$process.Kill()' not in go_job
    guard_admit = runner.split('function Invoke-HomeGuardAdmission',1)[1].split('function Get-GuardDenial',1)[0]
    assert '$start.StandardInputEncoding = $utf8' in guard_admit and 'GetPreamble().Length -ne 0' in guard_admit
    raw_test = (ROOT / 'scripts/windows-stdin-encoding.test.ps1').read_text()
    assert '[Console]::OpenStandardInput().CopyTo($buffer)' in raw_test
    assert 'Start-HomeUtf8InputProcess $start' in raw_test and 'Send-HomeUtf8ProcessInput $process $payload' in raw_test
    assert 'UTF8Encoding]::new($true)' in raw_test and 'ToBase64String($utf8.GetBytes($payload))' in raw_test
    assert 'try { [Console]::InputEncoding = $original } finally {' in raw_test
    pins = {'checkout': 'fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09', 'setup-go': '924ae3a1cded613372ab5595356fb5720e22ba16', 'setup-node': 'a0853c24544627f65ddf259abe73b1d18a591444', 'setup-python': 'ece7cb06caefa5fff74198d8649806c4678c61a1', 'upload-artifact': 'cf430e030ddbb5b0abf93d22962f4752f3646cd9', 'download-artifact': '9000827ccba6bdab643e8b6fd33ac0654aef8333', 'attest-build-provenance': '977bb373ede98d70efdf65b84cb5f73e068dcc2a'}
    for action, commit in pins.items():
        assert set(re.findall(r'actions/' + action + r'@([^\s]+)', wf)) == {commit}, action
    assert all(re.fullmatch(r'actions/[a-z-]+@[0-9a-f]{40}', ref) for ref in re.findall(r'uses:\s*(\S+)', wf))
    assert 'Install-Module PSScriptAnalyzer -RequiredVersion 1.25.0' in analyzer
    assert 'Import-Module PSScriptAnalyzer -RequiredVersion 1.25.0' in analyzer
    for block in (jobs['linux'], jobs['migration-323'], jobs['windows']):
        assert re.search(r'uses: actions/setup-go@[0-9a-f]{40} # v6\n(?:[^\n]*\n)*?[^\n]*with: \{go-version: \'1\.27\.5\', cache: false\}', block), 'Go cache must be disabled for modules without go.sum'
    linux = jobs['linux']
    for suite in ('ci-migration', 'ci-workflow', 'docker-build-sim', 'windows-task-policy', 'release-gate'):
        assert suite in linux, 'Linux job does not run ' + suite
    assert re.search(r"Get-ChildItem scripts -Filter '\*\.test\.ps1'", jobs['windows']), 'Windows job must run every PowerShell test'
    # K-13/K-27: CI builds both modes, but its signed image is a throwaway
    # regression build only. Neither CI image is a release image or published.
    assert 'docker buildx build --load --metadata-file dev-image-metadata.json' in linux and 'name: dev-image-metadata' in linux
    dev_smoke = 'bash scripts/image-runtime-smoke.sh patchplan-home:ci build'
    signed_build = 'bash scripts/build-lab-image.sh ci'
    signed_smoke = 'bash scripts/image-runtime-smoke.sh patchplan-home:ci-signed prebuilt'
    for command in (dev_smoke, signed_build, signed_smoke):
        assert linux.count('run: ' + command) == 1, command
    assert linux.index(dev_smoke) < linux.index(signed_build) < linux.index(signed_smoke)
    assert 'name: signed-test-image-metadata' in linux and 'path: signed-test-image-metadata.json' in linux
    build_script = (ROOT / 'scripts/build-lab-image.sh').read_text()
    smoke = (ROOT / 'scripts/image-runtime-smoke.sh').read_text()
    for source in (wf, build_script, smoke):
        for forbidden in ('--push', 'docker push', 'docker login', 'continue-on-error', '|| true'):
            assert forbidden not in source, forbidden
    assert 'secrets.' not in wf, 'mandatory CI must not receive repository signing secrets'
    assert 'PATCHPLAN_PACKAGES=prebuilt' not in wf, 'mandatory CI must use the dedicated disposable-key build'
    for required in ('set -euo pipefail', 'umask 077', 'ci) image=patchplan-home:ci-signed',
                     'test -z "${LAB_KEY:-}"', '"$work/release-sign" keygen "$key"',
                     '--target go-agent', 'docker cp "$container":/out', 'python3 -B packaging/build.py',
                     '--scope signing', 'rm -f "$key"', '== 0o600', 'PATCHPLAN_PACKAGES=prebuilt'):
        assert required in build_script, 'missing signed regression build boundary: ' + required
    assert build_script.index('rm -f "$key"') < build_script.index('PATCHPLAN_PACKAGES=prebuilt')
    for required in ('set -euo pipefail', 'docker run --detach --init --network none',
                     '--read-only --cap-drop ALL --security-opt no-new-privileges:true',
                     '--mount "type=volume,source=$volume,target=/data"', '1000:1000',
                     'PATCHPLAN_TRUSTED_PROXIES=192.0.2.1/32',
                     'test "$healthy" = true', 'node healthcheck.mjs', "assert.equal(process.getuid(), 1000)",
                     'assert.equal(stat.uid, 0', 'directory ? 0o555 : 0o444',
                     'constants.W_OK', "check('/app')", 'RELEASE-STATUS'):
        assert required in smoke, 'missing runtime smoke boundary: ' + required
    assert '--entrypoint' not in smoke and 'docker run --user' not in smoke
    package_stage = dockerfile.split('FROM packages-${PATCHPLAN_PACKAGES} AS packages\n', 1)[1].split('\nFROM ', 1)[0]
    assert 'find /packages -mindepth 1 ! -type f' in package_stage
    assert 'find /packages -type f -exec chmod 0444 {} +' in package_stage
    assert 'chmod 0555 /packages' in package_stage
    assert 'COPY --from=packages --chown=0:0 /packages/ /app/home-packages/' in dockerfile
    assert dockerfile.index('USER 1000:1000') < dockerfile.index("check('/app')")
    print('PASS (static): no failure masking; all CI jobs are mandatory; both final image modes have mandatory non-root runtime checks and no publication')



if __name__ == '__main__':
    main()
