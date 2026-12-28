"""K-02/K-11 (static): the CI workflow masks no failure and release readiness needs every job.

Reads .github/workflows/ci.yml, which .dockerignore admits into the build context as the only
file under .github, so this check runs both in docker build and in CI.
"""
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def job_blocks(text):
    jobs = text[text.index('\njobs:\n') + 7:]
    return {m.group(1): m.group(2) for m in re.finditer(r'^  ([a-z0-9-]+):\n(.*?)(?=^  [a-z0-9-]+:\n|\Z)', jobs, re.M | re.S)}


def check_apt_install(wf):
    """CI-01: the package index is read before the installation, a failure is tried again at most
    twice and is never hidden. Runs the real script; sudo, apt-get, dpkg-query and sleep are fakes."""
    script = ROOT / 'scripts/ci-apt-install.sh'
    assert 'bash scripts/ci-apt-install.sh qemu-utils\n          qemu-img --version\n' in wf
    assert wf.index('ci-apt-install.sh qemu-utils') < wf.index(' lab-driver ')
    assert 'apt-get' not in wf, 'the workflow installs packages only through ci-apt-install.sh'
    for bad in ('|| true', '|| :', '|| echo', 'set +e', 'continue-on-error', '--allow-', '--force', '--no-check'):
        assert bad not in script.read_text(), bad
    fakes = {
        'sudo': 'exec "$@"',
        'apt-get': 'echo "$1" >> "$LOG"\nif [ "$1" = install ]; then for last; do :; done; test "$last" = qemu-utils; fi\n'
                   'n=$(grep -c "^$1$" "$LOG")\nif [ "$1" = "$FAIL" ] && [ "$n" -le "$TIMES" ]; then echo "E: 404 Not Found" >&2; exit 100; fi',
        'dpkg-query': 'printf %s "$STATE"',
        'sleep': 'echo "sleep $1" >> "$LOG"',
    }
    update, install = 'update', 'install'
    # failing command, number of failures, package state -> exit code, calls
    cases = [
        ('', 0, 'installed', 0, [update, install]),
        (install, 1, 'installed', 0, [update, install, 'sleep 15', update, install]),
        (update, 2, 'installed', 0, [update, 'sleep 15', update, 'sleep 30', update, install]),
        (install, 9, 'installed', 100, [update, install, 'sleep 15', update, install, 'sleep 30', update, install]),
        (update, 9, 'installed', 100, [update, 'sleep 15', update, 'sleep 30', update]),
        ('', 0, 'not-installed', 1, [update, install]),
    ]
    with tempfile.TemporaryDirectory() as tmp:
        bin_dir = Path(tmp, 'bin')
        bin_dir.mkdir()
        for name, body in fakes.items():
            (bin_dir / name).write_text('#!/bin/sh\nset -e\n' + body + '\n')
            (bin_dir / name).chmod(0o755)
        for number, (fail, times, state, code, calls) in enumerate(cases):
            log = Path(tmp, f'log{number}')
            env = {'PATH': f'{bin_dir}:{os.environ["PATH"]}', 'LOG': str(log), 'FAIL': fail, 'TIMES': str(times), 'STATE': state}
            run = subprocess.run(['bash', str(script), 'qemu-utils'], env=env, capture_output=True, text=True, timeout=60)
            assert run.returncode == code, (number, run.returncode, run.stdout, run.stderr)
            assert log.read_text().splitlines() == calls, (number, log.read_text())
            assert ('::error::' in run.stdout) == (code == 100), (number, run.stdout)
            assert ('404 Not Found' in run.stderr) == bool(fail), 'the message of apt-get must stay visible'
    assert subprocess.run(['bash', str(script)], capture_output=True).returncode == 2


def check_contract(jobs, wf):
    """Every test of release/ci-contract.json is started in its job, and nothing else is recorded."""
    contract = json.loads((ROOT / 'release/ci-contract.json').read_text())
    matrix = jobs['agent']
    archs = re.search(r'arch: \[([^\]]*)\]', matrix)[1].split(', ')
    parts = {m[1]: m[2].split(',') for m in re.finditer(r"- \{part: (\d), cases: '([^']*)'\}", matrix)}
    assert re.search(r'part: \[([^\]]*)\]', matrix)[1].split(', ') == sorted(parts)
    started = {f'agent-{a}-{p}': {f'agent-{a}.{c}' for c in cases} for a in archs for p, cases in parts.items()}
    started['agent-arm64-1'].add('agent-arm64.reproducible-build')
    assert "matrix.arch == 'arm64' && matrix.part == 1" in matrix and "matrix.arch == 'arm64' && 'ubuntu-24.04-arm' || 'ubuntu-24.04'" in matrix
    linux = jobs['linux']
    ids = set(re.findall(r'ci-evidence\.py run ([a-z0-9.-]+) -- ', linux))
    suites = re.search(r'for t in ([a-z0-9 -]+); do\n            python3 -I scripts/ci-evidence\.py run "python\.\$t" -- python3 -I "scripts/\$t\.test\.py"', linux)[1].split()
    modules = re.search(r'for m in ([a-z/: -]+); do', linux)[1].split()
    started['linux'] = ids | {'python.' + t for t in suites} | {'go.' + m.split(':')[1] for m in modules}
    windows = jobs['windows']
    names = [f.name[:-len('.test.ps1')] for f in (ROOT / 'scripts').glob('*.test.ps1')]
    single = lambda name: set(re.findall(r'ci-evidence\.py run ([a-z0-9.-]+) -- ', jobs[name]))
    started['packages'], started['windows-package'] = single('packages'), single('windows-package')
    started['windows'] = {*single('windows'), *re.findall(r"id='([a-z.-]+)'", windows)} | {s + n for s in ('ps51.', 'ps7.') for n in names}
    for name, job in contract['jobs'].items():
        assert set(job['tests']) == started[name], (name, sorted(set(job['tests']) ^ started[name]))
    assert set(started) == set(contract['jobs'])
    # Every Python suite of the repository is started somewhere; no file is a forgotten test.
    # home-totp tests a tool of the Docker host, which no image or package contains; rapid-ci.yml runs it.
    others = {'home-setup-isolated', 'agent-container', 'reproducible-build', 'windows-package', 'home-totp'}
    assert {f.name[:-len('.test.py')] for f in (ROOT / 'scripts').glob('*.test.py')} == {*suites, *others}
    for name in ('linux', 'windows', 'agent', 'packages', 'windows-package'):
        block = jobs[name]
        assert block.count('evidence-' + ('agent-${{ matrix.arch }}-${{ matrix.part }}' if name == 'agent' else name) + '-${{ github.run_attempt }}') == 1 and block.count('ci-evidence.py job ') == 1
        assert block.rindex('ci-evidence.py run ' if name != 'agent' else 'ci-evidence.py cases') < block.index('ci-evidence.py job ')
    ready = jobs['release-readiness']
    assert 'pattern: "evidence-*-${{ github.run_attempt }}"' in ready and ready.index('ci-evidence.py assemble') < ready.index('attest-build-provenance') < ready.index('name: "ci-results-${{ github.run_attempt }}"')
    # Fixed runners, no stored token in a checkout, and rights only where something is attested.
    assert set(re.findall(r'runs-on: (?!\$)(\S+)', wf)) == {'ubuntu-24.04', 'windows-2025'} and 'self-hosted' not in wf
    assert wf.count('persist-credentials: false') == wf.count('actions/checkout@') == 6 and wf.count('write') == ready.count('write') == 2


def main():
    wf = (ROOT / '.github/workflows/ci.yml').read_text()
    for bad in ('|| true', '|| echo', 'continue-on-error', '|| :', 'set +e', '|| exit 0'):
        assert bad not in wf, 'failure masking in the workflow: ' + bad
    check_apt_install(wf)
    # No Node or Go test is skipped, neither as the ordinary user of the runner nor as root: they are
    # counted (scripts/ci-evidence.test.py), and the contract says how many there must be.
    counted = {t: w['count'] for j in json.loads((ROOT / 'release/ci-contract.json').read_text())['jobs'].values() for t, w in j['tests'].items()}
    assert 'run node.suite -- node --test --test-reporter=tap' in wf and 'node.database-root -- sudo env' in wf and '--count' not in wf
    assert {counted['node.suite'], counted['node.database-root']} == {'tap'} and all((counted[t] == 'go') == t.startswith('go.') for t in counted)
    # The exit status alone is enough only for tools whose whole result it is, never for a test of this repository.
    assert {t for t, c in counted.items() if c == 'exit'} == {'actionlint', 'npm-audit', 'image.build', 'image.signed-build', 'integration.build'}
    for test in (ROOT / 'scripts').glob('*.test.mjs'):
        assert not re.search(r'getuid[^\n]*skip|skip:[^\n]*getuid|\.(skip|todo)\(', test.read_text()), test.name
    # CI-02/CI-03: Windows PowerShell 5.1 needs the real SystemRoot for its cryptographic provider, and
    # only the noted end of the child process counts as a simulated power loss.
    for test in (ROOT / 'scripts').glob('*.test.ps1'):
        assert not re.search(r'\$env:SystemRoot\s*[,=]', test.read_text()), test.name + ' changes SystemRoot'
    entry = (ROOT / 'scripts/windows-maintenance-entry.test.ps1').read_text()
    assert '$count -ne 34' in entry and '$entries.Count -ne 8' in entry
    recovery = (ROOT / 'scripts/windows-upgrade-recovery.test.ps1').read_text()
    assert "$code -eq $killed -and $found['cut'] -ceq [string]$At" in recovery and '$points -ne $r.steps' in recovery
    jobs = job_blocks(wf)
    assert set(jobs) == {'linux', 'agent', 'windows', 'packages', 'windows-package', 'release-readiness'}, sorted(jobs)
    check_contract(jobs, wf)
    m = re.search(r'needs: \[([^\]]*)\]', jobs['release-readiness'])
    needs = {x.strip() for x in m.group(1).split(',')} if m else set()
    assert needs == set(jobs) - {'release-readiness'}, f'release-readiness must depend on every other job: {needs}'
    for m in re.finditer(r'if: always\(\)\n(.*)\n', wf):
        assert 'uses: actions/upload-artifact' in m.group(1), 'if: always() is only allowed for keeping results: ' + m.group(1)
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
    assert '-- pwsh -NoProfile -NonInteractive -File scripts/ps-analysis.ps1\n          if ($LASTEXITCODE) { exit 1 }' in analyzer
    analysis = (ROOT / 'scripts/ps-analysis.ps1').read_text()
    assert "$ErrorActionPreference = 'Stop'" in analysis and 'Import-Module PSScriptAnalyzer -RequiredVersion 1.25.0' in analysis
    assert "foreach ($path in 'agents/windows','packaging','scripts')" in analysis
    assert 'Test-Path -LiteralPath $path -PathType Container' in analysis
    assert 'Invoke-ScriptAnalyzer -Path $path -Recurse -Severity Error -ErrorAction Stop' in analysis
    assert '$issues = foreach' in analysis and 'if ($issues) { exit 1 }' in analysis
    assert '-Path agents/windows,packaging,scripts' not in analysis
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
    assert 'run $id -- $shell @testArgs' in windows and 'if ($LASTEXITCODE -ne 0)' in windows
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
    guard_admit = runner.split('function Invoke-HomeGuardAdmission',1)[1].split('function ConvertFrom-GuardExit',1)[0]
    assert '$start.StandardInputEncoding = $utf8' in guard_admit and 'GetPreamble().Length -ne 0' in guard_admit
    raw_test = (ROOT / 'scripts/windows-stdin-encoding.test.ps1').read_text()
    assert '[Console]::OpenStandardInput().CopyTo($buffer)' in raw_test
    assert 'Start-HomeUtf8InputProcess $start' in raw_test and 'Send-HomeUtf8ProcessInput $process $payload' in raw_test
    assert 'UTF8Encoding]::new($true)' in raw_test and 'ToBase64String($utf8.GetBytes($payload))' in raw_test
    assert 'try { [Console]::InputEncoding = $original } finally {' in raw_test
    pins = {'checkout': '3d3c42e5aac5ba805825da76410c181273ba90b1', 'setup-go': 'd8cbb8045d7f43706b9177cceb36c1f91a6644d5', 'setup-node': '8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce', 'setup-python': '6d4fd22b20465ccc0f7354476588e8df7c9ca0e0', 'upload-artifact': 'cf430e030ddbb5b0abf93d22962f4752f3646cd9', 'attest-build-provenance': '4d101475d8b20a2381f78447822ac1eab6504dd8', 'download-artifact': '9000827ccba6bdab643e8b6fd33ac0654aef8333'}
    for action, commit in pins.items():
        assert set(re.findall(r'actions/' + action + r'@([^\s]+)', wf)) == {commit}, action
    assert all(re.fullmatch(r'actions/[a-z-]+@[0-9a-f]{40}', ref) for ref in re.findall(r'uses:\s*(\S+)', wf))
    assert 'Install-Module PSScriptAnalyzer -RequiredVersion 1.25.0' in analyzer
    assert 'Import-Module PSScriptAnalyzer -RequiredVersion 1.25.0' in analyzer
    for block in (jobs['linux'], jobs['windows'], jobs['agent']):
        assert re.search(r'uses: actions/setup-go@[0-9a-f]{40} # v7\.1\.0\n(?:[^\n]*\n)*?[^\n]*with: \{go-version: \'1\.27\.5\', cache: false\}', block), 'Go cache must be disabled for modules without go.sum'
    linux = jobs['linux']
    for suite in ('ci-workflow', 'upgrade-recovery', 'image-packages', 'windows-task-policy', 'release-gate'):
        assert suite in linux, 'Linux job does not run ' + suite
    assert re.search(r"Get-ChildItem scripts -Filter '\*\.test\.ps1'", jobs['windows']), 'Windows job must run every PowerShell test'
    # K-13/K-27: CI builds both modes, but its signed image is a throwaway
    # regression build only. Neither CI image is a release image or published.
    assert 'docker buildx build --load --metadata-file dev-image-metadata.json' in linux and 'cp dev-image-metadata.json signed-test-image-metadata.json "$CI_EVIDENCE/"' in linux
    dev_smoke = 'bash scripts/image-runtime-smoke.sh patchplan-home:ci build'
    signed_build = 'bash scripts/build-lab-image.sh ci'
    signed_smoke = 'bash scripts/image-runtime-smoke.sh patchplan-home:ci-signed prebuilt'
    # Both starts of the signed image are one result: the first failure ends the shell with its exit code.
    signed_start = f"bash -c 'set -e; {signed_smoke}; sudo env \"PATH=$PATH\" python3 -I scripts/image-acceptance-start.py patchplan-home:ci-signed'"
    for command in (dev_smoke, signed_build, signed_start):
        assert linux.count(' -- ' + command + '\n') == 1, command
    assert linux.count(signed_smoke) == 1 and linux.count(' run image.signed-start -- ' + signed_start + '\n') == 1
    assert linux.index(dev_smoke) < linux.index(signed_build) < linux.index(signed_smoke)
    # The integration image is built, run, scanned and compared by every run, in this order.
    steps = [f'run integration.{part} -- bash scripts/integration-image.sh {part} "$CI_EVIDENCE/images/integration"\n' for part in ('build', 'runtime', 'scan', 'compare')]
    assert all(linux.count(step) == 1 for step in steps), 'mandatory integration image steps'
    positions = [linux.index(signed_smoke), *map(linux.index, steps), linux.index('name: "evidence-linux-')]
    assert positions == sorted(positions)
    integration = (ROOT / 'scripts/integration-image.sh').read_text()
    for required in ('set -euo pipefail', 'baseline=819c72a39187480c3591392c6bd750b6cf901819', '--platform linux/amd64', '--no-cache', '--target scanner-export',
                     'env -i ', '--scanners vuln --list-all-pkgs --ignorefile /dev/null', 'docker save', '--format cyclonedx',
                     'verify "$work/corrected.trivy.json" "$out/corrected" "$out/scanner.json" || failed=1', 'return "$failed"',
                     'runtime.test.py "$(image corrected)" "$server"', 'runtime.test.py "$(image baseline)" "$server"', '${PATCHPLAN_SERVER_IMAGE:-patchplan-home:ci}',
                     '"$out/$name/archive.sha256"', 'cmp "$work/$name/$file" "$out/$name/$file"'):
        assert required in integration, 'integration image check: ' + required
    # The comparison reads the account files in the images themselves, and its refusal fails the step.
    comparison = integration[integration.index('\ncompare() {'):integration.rindex('\ncase ')]
    for required in ('for name in baseline corrected rebuilt; do', 'identify "$name" "$work/$name" "$(image "$name")"', 'cmp "$work/$name/$file" "$out/$name/$file"',
                     'compare "$out/baseline" "$out/corrected" "$out/rebuilt" "$work" "$out/comparison.json" || failed=1', 'return "$failed"'):
        assert comparison.count(required) == 1, 'integration image comparison: ' + required
    assert integration.count('--record-findings') == 1 and '/baseline" "$out/scanner.json" --record-findings' in integration
    for forbidden in ('--severity', '--ignore-unfixed', '--vex', '--ignore-policy', '--skip-files', '--skip-dirs', '--push', 'docker push', 'docker login',
                      '|| true', '|| :', 'set +e', '--allow-untrusted'):
        assert forbidden not in integration, 'integration image check: ' + forbidden
    assert 'PATCHPLAN_SERVER_IMAGE' not in wf, 'the end-to-end test in CI uses the server image that CI built'
    # G09: no container of these tests may load an image, have a way out or ask for names outside.
    assert integration.count('docker run ') == integration.count('docker run --pull never "${sandbox[@]}"') > 3 and '--network none' in integration
    containers = (ROOT / 'scripts/integration/runtime.test.py').read_text()
    runs = re.findall(r"'run', [^\n]*(?:\n[^\n]*)?", containers)
    assert len(runs) == containers.count("'run', '") > 6
    for run in runs:
        assert "'--pull', 'never'" in run or '*SANDBOX' in run, 'container may load an image: ' + run[:120]
        assert "'--dns', DNS" in run or '*SANDBOX' in run or "'container:'" in run, 'container may ask for names outside: ' + run[:120]
    assert containers.count("'internal': self.internal") == 1 and containers.count("'default': {'internal': True") == 1 and containers.count("'dns': [DNS]") == 2
    assert containers.count('network(internal=False)') == 1 and "'ip', 'route', 'del', 'default'" in containers and containers.count('== CLOSED') >= 4
    for part in ('combined', 'published', 'push_only', 'failing_destinations', 'dead_letter', 'upgrade', 'refused_policies', 'end_to_end'):
        assert re.search(r'for part in \([^)]*\b' + part + r'\b', containers), 'missing part of the integration test: ' + part
    build_script = (ROOT / 'scripts/build-lab-image.sh').read_text()
    smoke = (ROOT / 'scripts/image-runtime-smoke.sh').read_text()
    for source in (wf, build_script, smoke):
        for forbidden in ('--push', 'docker push', 'docker login', 'continue-on-error', '|| true'):
            assert forbidden not in source, forbidden
    assert 'secrets.' not in wf, 'mandatory CI must not receive repository signing secrets'
    assert 'PATCHPLAN_PACKAGES=prebuilt' not in wf, 'mandatory CI must use the dedicated disposable-key build'
    for required in ('set -euo pipefail', 'umask 077', 'ci) image=patchplan-home:ci-signed',
                     'test -z "${LAB_KEY:-}"', '"$work/release-sign" keygen "$key"',
                     '--target go-agent', 'docker cp "$container":/out', 'python3 -I -B packaging/build.py',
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
    print('PASS (static): no failure masking; every test of the contract runs in its job; both final image modes have mandatory non-root runtime checks and no publication')



if __name__ == '__main__':
    main()
