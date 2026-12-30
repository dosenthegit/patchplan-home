#!/usr/bin/env python3
"""The real signed Windows package on a disposable Windows machine: the server, the command that it shows,
the installer, the agent as a scheduled task, Guard, local policy, upgrade, rollback and removal.

  windows-package.test.py --releases DIR     DIR is the output of scripts/test-packages.sh

Uses the class and cases of lab/windows/cases.py. Three things differ from the lab: commands run on this
machine instead of through ssh, "reset" removes the product and what it keeps on purpose, and Read-Host,
the keyboard, is answered by a list. No update is ordered and automatic updates are switched off, so this
does not show a real installation by Windows Update, a restart, a power loss or a restart window.
Refuses to run anywhere but on a runner of GitHub, because it installs a certificate and a service task.
"""
import argparse, contextlib, json, os, re, runpy, secrets, shutil, socket, subprocess, sys, tempfile, time, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOST, ORIGIN_PORT, REAL_PORT = 'patchplan-lab.example', 3443, 3000
AU = r'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
KEYBOARD = r'''
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$in=[Console]::In.ReadToEnd() | ConvertFrom-Json
$global:PphAnswers=[Collections.Queue]::new();foreach ($a in $in.answers) {$global:PphAnswers.Enqueue($a)}
function global:Read-Host {
 param([Parameter(Position=0)][object]$Prompt,[switch]$AsSecureString)
 if (!$global:PphAnswers.Count) {throw "Unexpected question: $Prompt"}
 $next=$global:PphAnswers.Dequeue()
 if ("${Prompt}: " -cnotmatch $next.question) {throw "Another question than expected: $Prompt"}
 Write-Host "${Prompt}: "
 if ($AsSecureString) {return (ConvertTo-SecureString $next.reply -AsPlainText -Force)}
 return $next.reply
}
Invoke-Expression $in.command
'''
# Everything that must belong to SYSTEM or Administrators and must not be writable by anyone else.
RIGHTS = r'''
$trusted='S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464';$n=0;$bad=@()
foreach ($root in ROOTS) {
 foreach ($item in @(Get-Item -LiteralPath $root -Force)+@(Get-ChildItem -LiteralPath $root -Recurse -Force)) {
  $n++;$acl=Get-Acl -LiteralPath $item.FullName
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {$bad+="link $($item.FullName)"}
  if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cnotin $trusted) {$bad+="owner of $($item.FullName)"}
  foreach ($r in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
   $mask=if ($item.Name -match '^runner\.json|^(pending|last-result)') {-1} else {0x500d0156}
   if ($r.AccessControlType -eq 'Allow' -and $r.IdentityReference.Value -cnotin $trusted -and !($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and ($r.FileSystemRights.value__ -band $mask)) {$bad+="$($r.IdentityReference.Value) on $($item.FullName)"}
  }
 }
}
"$n|"+($bad -join '; ')
'''


# What the maintenance tool says when the task, which starts every minute, runs just then. It has changed nothing and
# the same command is run again. PowerShell writes its errors in lines of a fixed width, in the middle of a word.
BUSY = 'PPH_TASK_BUSY', 'task is running', 'Task became active', 'when idle', 'when it is idle', 'Wait until both channels are idle', 'Wait until the agent is idle', 'Channel became active'
def readable(text): return re.sub(r'\s*_x000D__x000A_(\s*</S><S S="\w+">\s*)?|</?(S|Objs|Obj)\b[^>]*>', '\n', text)
def busy(text): return any(re.sub(r'\s', '', said) in re.sub(r'\s', '', readable(text)) for said in BUSY)


def run(*a, **k): return subprocess.run([str(x) for x in a], check=True, **k)
def powershell(text): return run('powershell', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';" + text, capture_output=True, text=True).stdout.strip()


def guest(cases, work, lab):
    need = cases['need']

    class Runner(cases['Windows']):
        """This machine. It is not called a lab platform: results here are results of GitHub's runner."""
        def __init__(self):
            self.platform, self.c, self.root = 'windows-runner', lab, work / 'state'
            self.state = self.root / 'windows'; self.state.mkdir(parents=True)
            self.formal, self.reuse, self.slow, self.cookie, self.host, self.gaps = False, True, 1, None, None, []
            self.index = (Path(self.c['packages']) / 'RELEASE-INDEX.json').read_bytes()

        def marker(self): pass
        def wait_up(self, old_boot=None): return self.boot()

        def sh(self, cmd, ok=True, timeout=600, stdin=None):
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=stdin)
            if ok and r.returncode: raise SystemExit(f'COMMAND FAILED ({r.returncode}):\n{r.stdout[-3000:]}\n{r.stderr[-3000:]}')
            return r if not ok else r.stdout.strip()

        def put(self, data, path, chmod=True): Path(path).write_bytes(data)

        def vm(self, op):
            assert op == 'reset', op
            if self.exists(cases['G'] + r'\Maint-Windows.ps1'): self.remove_all()
            # A clean machine: also what the product keeps after a full removal (history, trust, results).
            self.ps(r"Get-ChildItem 'C:\Program Files' -Force | ? Name -match '^Patchplan' | Remove-Item -Recurse -Force")

        def maint(self, operation, *more, ok=True, **k):
            for _ in range(8):  # the tool refuses while the task of this minute runs, as it should
                r = super().maint(operation, *more, ok=False, **k)
                self.last = f'{operation}: exit {r.returncode}\n{readable(r.stdout + r.stderr)}'
                if not r.returncode or not busy(r.stdout + r.stderr): break
                time.sleep(15)
            if ok and r.returncode: raise SystemExit(f'{operation} FAILED ({r.returncode}):\n{r.stdout[-3000:]}\n{r.stderr[-3000:]}')
            return r if not ok else r.stdout.strip()

        def remove_all(self): return self.maint('Uninstall', '-Full', '-Confirm FULL')

        def tty(self, cmd, answers, timeout=900):
            script = work / 'keyboard.ps1'; script.write_text(KEYBOARD, encoding='utf-8-sig')
            doc = json.dumps(dict(command=cmd, answers=[dict(question=q, reply=a) for q, a in answers]))
            r = subprocess.run(['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', str(script)], input=doc, capture_output=True, text=True, timeout=timeout)
            out = re.sub(r'home-[a-f0-9]{64}', 'home-[redacted]', r.stdout + r.stderr)
            if r.returncode: print(out[-4000:])
            return r.returncode, out

        def leftovers(self):
            return self.ps(r"@(Get-ChildItem 'C:\Program Files' -Force | ? Name -match '^Patchplan' | % Name)+@(Get-ScheduledTask | ? TaskName -like 'Patchplan*' | % TaskName)+@(Get-Process | ? Name -like 'patchplan*' | % Name) -join '|'").split('|')

    def rights(L):
        roots = ','.join(f"'{r}'" for r in (cases['G'], cases['A'], r'C:\Program Files\Patchplan Home Release Trust'))
        n, bad = L.ps(RIGHTS.replace('ROOTS', '@(' + roots + ')')).split('|', 1)
        need(int(n) > 15 and not bad, f'{n} installed files and folders belong to SYSTEM or Administrators, nobody else can write them or read the token: {bad}')

    def signed_files(L):
        """Every file of the package in its place, byte for byte, and the signature checked by the installed Guard."""
        want = L.packaged('windows-amd64', *json.loads(lab['contents']))
        # Only the files of the package: the agent holds runner.lock open whenever the task of this minute runs.
        have = json.loads(L.ps(f"$h=@{{}};$n='{'|'.join(want)}'.Split('|');Get-ChildItem -LiteralPath '{cases['G']}','{cases['A']}' -File -Force | ? {{$n -contains $_.Name}} | % {{if (!$h.ContainsKey($_.Name)) {{$h[$_.Name]=(Get-FileHash -LiteralPath $_.FullName).Hash.ToLower()}}}};$h | ConvertTo-Json"))
        same = {n for n in want if have.get(n) == want[n]}; other = {n for n in want if n in have and have[n] != want[n]}
        need(len(same) >= 10 and not other, f'{len(same)} installed files are byte for byte those of the signed package; different: {sorted(other)}')
        status = L.maint('Status'); need(lab['key_id'] in status and cases['COMPONENTS']['guard'] in status, 'the installed tool names the approved key and the Guard version')

    def start_and_stop(L):
        task = cases['TASK']; seen = L.agent()['last_seen']; time.sleep(1.1); L.cycle(); need(L.agent()['last_seen'] > seen, 'a started task contacts the server')
        L.start(); L.ps(f"Stop-ScheduledTask -TaskName '{task}'"); need(not L.running(), 'the task can be stopped'); L.cycle(); need(L.agent()['last_seen'] > seen, 'and works again after that')
        L.ps(f"Disable-ScheduledTask -TaskName '{task}' | Out-Null"); need(L.ps(f"try {{Start-ScheduledTask -TaskName '{task}';'started'}} catch {{'refused'}}") == 'refused', 'a disabled task cannot be started')
        L.ps(f"Enable-ScheduledTask -TaskName '{task}' | Out-Null"); L.cycle(); need(L.agent(), 'enabled again')

    def policy(L):
        mine = "(Get-FileHash '" + cases['A'] + "\\runner.json').Hash;Test-Path '" + cases['G'] + "\\" + cases['CH'] + ".json'"; pol = L.ps(mine)
        for what, k in (('bulk', {}), ('selected', {'packages': ['KB5000001']}), ('restart', {'action': 'reboot'})): L.denied('Inventory only, ' + what, 'LOCAL_POLICY_DENIED', **k)
        need(L.ps(mine) == pol and pol.endswith('False'), 'local rights unchanged, and still no Guard policy that would allow a change')
        L.install('managed'); pol = L.ps(f"(Get-FileHash '{cases['G']}\\{cases['CH']}.json').Hash")
        L.denied('Managed, bulk', 'BULK_PATCH_NOT_ALLOWED'); L.denied('Managed, restart', 'REBOOT_NOT_ALLOWED', action='reboot'); L.denied('Managed, expired', 'START_WINDOW_EXPIRED', packages=['KB5000001'], deadline=1)
        need(L.ps(f"(Get-FileHash '{cases['G']}\\{cases['CH']}.json').Hash") == pol and L.authorizations() == 0, 'local policy unchanged, Guard authorized nothing'); L.upstream('real')

    def upgrade_and_back(L):
        old = L.ps(f"(Get-FileHash '{cases['G']}\\manifest.json').Hash"); cases['CASES']['tampered-package'](L)  # ends with the accepted upgrade
        need(lab['next_version'] in L.maint('Status'), 'the newer signed package is installed'); rights(L); L.maint('Rollback', '-Confirm ROLLBACK')
        need(L.ps(f"(Get-FileHash '{cases['G']}\\manifest.json').Hash") == old, 'rollback restores the exact previous package'); L.cycle(); need(L.agent(), 'agent reports after the rollback')

    def removal(L):
        L.remove_all(); left = L.leftovers(); print('kept on purpose:', left)
        need(not [x for x in left if x not in ('', 'Patchplan Home Guard.retired', 'Patchplan Home Release Trust')], 'full removal leaves no task, process, agent or active Guard')
        need(not L.agent(), 'the server shows no agent for this host')

    return Runner(), [('install-clean', cases['CASES']['install-clean']), ('signed-files', signed_files), ('rights', rights), ('start-and-stop', start_and_stop), ('policy', policy), ('offline-repair', cases['CASES']['offline-repair']),
                      ('upgrade-and-back', upgrade_and_back), ('online-uninstall', cases['CASES']['online-uninstall']), ('removal', removal)]


@contextlib.contextmanager
def server(work, packages):
    """The product's own server from this commit, with the line ends of the repository."""
    app = work / 'app'; run('git', '-c', 'core.autocrlf=false', '-c', 'safe.directory=*', 'clone', '--quiet', str(ROOT), app, stderr=subprocess.DEVNULL)
    npm = shutil.which('npm'); env = {**os.environ, 'PATCHPLAN_TIMEZONE': 'Europe/Stockholm'}
    run(npm, 'ci', '--ignore-scripts', '--no-audit', '--no-fund', cwd=app, stdout=subprocess.DEVNULL); run('node', 'scripts/build.mjs', cwd=app, env=env, stdout=subprocess.DEVNULL)
    fixed = Path(app.anchor) / 'app/home-packages'  # the one fixed path of the product, on the drive of the server
    if fixed.exists(): sys.exit(f'{fixed} exists; this test needs a disposable machine')
    shutil.copytree(packages, fixed); (work / 'data').mkdir()
    env.update(PATCHPLAN_SECURITY_MODE='home', PATCHPLAN_HOME_ALLOW_HTTP='false', PATCHPLAN_BACKEND_TRANSPORT='tls', PATCHPLAN_ORIGIN=f'https://{HOST}:{ORIGIN_PORT}', PATCHPLAN_HOME_USERNAME='admin', PATCHPLAN_DATA_DIR=str(work / 'data'),
               PATCHPLAN_TLS_CERT_FILE=str(work / 'server.pem'), PATCHPLAN_TLS_KEY_FILE=str(work / 'server.key'), PATCHPLAN_HOME_PASSWORD_FILE=str(work / 'password'), PATCHPLAN_TRIVY_BINARY=shutil.which('whoami'))
    with (work / 'server.log').open('wb') as log:
        p = subprocess.Popen(['node', 'server.mjs'], cwd=app, env=env, stdout=log, stderr=log, stdin=subprocess.DEVNULL)
        try:
            for _ in range(60):
                with contextlib.suppress(OSError): socket.create_connection(('127.0.0.1', REAL_PORT), 2).close(); break
                time.sleep(1)
            if p.poll() is not None: sys.exit('the server does not run: ' + (work / 'server.log').read_text(errors='replace')[-2000:])
            yield
        finally: p.terminate(); p.wait(30); shutil.rmtree(fixed.parent)


@contextlib.contextmanager
def machine(work):
    """What the lab prepares in its snapshot. Everything is taken back."""
    hosts = Path(os.environ['SystemRoot']) / 'System32/drivers/etc/hosts'; before = hosts.read_bytes()
    thumb = powershell(f"(Import-Certificate -FilePath '{work / 'ca.pem'}' -CertStoreLocation Cert:\\LocalMachine\\Root).Thumbprint")
    try:
        hosts.write_bytes(before.rstrip() + f'\r\n127.0.0.1 {HOST}\r\n'.encode())
        # No update and no restart of this machine by Windows itself while the test runs.
        powershell(f"New-Item -Path '{AU}' -Force | Out-Null;New-ItemProperty -Path '{AU}' -Name NoAutoUpdate -Value 1 -PropertyType DWord -Force | Out-Null;New-ItemProperty -Path '{AU}' -Name NoAutoRebootWithLoggedOnUsers -Value 1 -PropertyType DWord -Force | Out-Null")
        yield
    finally:
        hosts.write_bytes(before); powershell(f"Remove-Item 'Cert:\\LocalMachine\\Root\\{thumb}';Remove-Item -Path '{AU}' -Recurse -Force")


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--releases', type=Path, required=True); a = ap.parse_args(); releases = a.releases.resolve()
    if os.name != 'nt' or os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted': sys.exit('Only for a disposable Windows runner of GitHub')
    if powershell("@(Get-ChildItem 'C:\\Program Files' | ? Name -match '^Patchplan').Count+@(Get-ScheduledTask | ? TaskName -like 'Patchplan*').Count") != '0': sys.exit('Patchplan is installed here')
    state = "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.Ticks;(@(Get-CimInstance Win32_QuickFixEngineering | % HotFixID | sort) -join ',')"
    before, failed = powershell(state), None; print(powershell("$o=Get-CimInstance Win32_OperatingSystem;$o.Caption+' '+$o.Version+', Windows PowerShell '+$PSVersionTable.PSVersion"))
    with tempfile.TemporaryDirectory(prefix='pph-', ignore_cleanup_errors=True) as tmp:
        work = Path(tmp).resolve(); runpy.run_path(str(ROOT / 'scripts/agent-container.test.py'), run_name='shared')['certificates'](work); (work / 'password').write_text(secrets.token_urlsafe(24))
        info = json.loads((releases / 'lab-release.json').read_text()); known = json.loads((ROOT / 'release/trust-roots.json').read_text())['roots']
        assert not {info[n]['key'] for n in ('base', 'next', 'foreign')} & {r['publicKey'] for r in known.values()}, 'a disposable key is needed'
        zipped = lambda n: str(releases / n / f"patchplan-home-{info['next_version']}-windows-amd64.zip")
        with zipfile.ZipFile(next((releases / 'base').glob('*-windows-amd64.zip'))) as z: contents = [n for n in z.namelist() if '/' not in n]
        lab = dict(lab='windows-runner', state=str(work / 'state'), server=f'https://{HOST}:{ORIGIN_PORT}', listen=f'127.0.0.1:{ORIGIN_PORT}', real=f'127.0.0.1:{REAL_PORT}', stub_port=3444, ca=str(work / 'ca.pem'), tls_cert=str(work / 'server.pem'), tls_key=str(work / 'server.key'),
                   password_file=str(work / 'password'), packages=str(releases / 'base'), key_id=info['base']['key_id'], next_key=info['next']['key'], next_key_id=info['next']['key_id'], next_version=info['next_version'], foreign_release=str(releases / 'foreign'),
                   next_package=zipped('next'), foreign_package=zipped('foreign'), contents=json.dumps(contents), vm=dict(name='windows-runner'))
        (work / 'lab.json').write_text(json.dumps(lab)); L, steps = guest(runpy.run_path(str(ROOT / 'lab/windows/cases.py'), run_name='cases'), work, lab)
        with machine(work), server(work, releases / 'base'), (work / 'switch.log').open('wb') as log:
            switch = subprocess.Popen([sys.executable, '-I', str(ROOT / 'lab/switchboard.py'), 'serve', '--lab', str(work / 'lab.json')], stdout=log, stderr=log)
            try:
                time.sleep(3)
                if switch.poll() is not None: sys.exit('the test proxy does not run: ' + (work / 'switch.log').read_text())
                for name, step in steps:
                    print('---', name, flush=True); t = time.time(); step(L); print(f'    {time.time() - t:.0f} s', flush=True)
            except BaseException as e:
                failed = f'{type(e).__name__}: {e}'; print('FAILED', failed[:4000])
                print('===== last maintenance command\n' + re.sub(r'home-[a-f0-9]{64}|\b[a-f0-9]{64}\b', '[redacted]', getattr(L, 'last', 'none'))[-3000:])
                for f in (Path(r'C:\Program Files\PatchplanHomeAgent - Windows Update\runner.log'), work / 'state/stub.log', work / 'switch.log', work / 'server.log'):
                    with contextlib.suppress(OSError): print('=====', f.name, '\n' + re.sub(r'home-[a-f0-9]{64}|\b[a-f0-9]{64}\b', '[redacted]', f.read_text(errors='replace'))[-3000:])
            finally: switch.terminate(); switch.wait(10); L.vm('reset')
    if failed: sys.exit(1)
    if powershell(state) != before: sys.exit('An update was installed or the machine was restarted')
    print('ok   no Windows update was installed and the machine was not restarted')
    left = powershell("@(Get-ChildItem 'C:\\Program Files' | ? Name -match '^Patchplan' | % Name)+@(Get-ScheduledTask | ? TaskName -like 'Patchplan*' | % TaskName)+@(Get-ChildItem Cert:\\LocalMachine\\Root | ? Subject -eq 'CN=pph-lab-ci' | % Thumbprint)"
                      f"+@(Select-String -LiteralPath \"$env:SystemRoot\\System32\\drivers\\etc\\hosts\" -SimpleMatch '{HOST}' | % Line)+@(Get-Item '{AU}' -ErrorAction SilentlyContinue | % Name) -join '|'")
    if left: sys.exit('Something remains on the runner: ' + left)
    print('ok   no file, task, certificate, host name or policy of the test remains on the runner'); print('CASE PASSED windows-signed-package')


if __name__ == '__main__': main()
