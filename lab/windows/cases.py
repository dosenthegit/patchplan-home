#!/usr/bin/env python3
"""Asserting Windows acceptance cases, driven over OpenSSH from the Linux lab controller.

  cases.py --lab lab.json --platform windows-server-2025 <test-id>

Uses real Windows updates that are pending in the snapshot (lab/windows/prepare.ps1). See
lab/linux/cases.py for the rules: exit 0 only for a fully checked criterion, 4 for a partial one.
"""
import base64, json, os, re, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'lab'))
from common import ARCH, Lab, main, need, windows_name

COMPONENTS = json.loads((ROOT / 'package.json').read_text())['components']
G = r'C:\Program Files\Patchplan Home Guard'
A = r'C:\Program Files\PatchplanHomeAgent - Windows Update'
TASK = 'Patchplan Home Agent - Windows Update'
CH = 'windows-update'
KEEP = (f"Get-FileHash '{A}\\runner.json','C:\\Program Files\\Patchplan Home Release Trust\\release-keys.json' | % Hash; (Get-ChildItem '{G}\\{CH}' | % Name | sort) -join ','; "
        f"$p=Get-Content -Raw '{G}\\{CH}.json' | ConvertFrom-Json; $p.PSObject.Properties | ? Name -ne manifestSHA256 | sort Name | % {{$_.Name+'='+$_.Value}}")


class Windows(Lab):
    TRAP = "New-Item C:\\Windows\\Temp\\trap | Out-Null;"
    BOOT = 'powershell -NoProfile -Command "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.Ticks"'

    def ps(self, script, ok=True, shell='powershell', **k):
        text = "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';" + script
        return self.sh(f'{shell} -NoProfile -NonInteractive -EncodedCommand ' + base64.b64encode(text.encode('utf-16-le')).decode(), ok=ok, **k)

    MARKER = r'C:\ProgramData\patchplan-lab.txt'
    def guest_identity(self): return self.ps(f'Get-Content {self.MARKER}; (Get-CimInstance Win32_ComputerSystemProduct).UUID', ok=False).stdout
    FACTS = r"$k=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion';@($k.InstallationType,$k.CurrentBuildNumber,$k.UBR,$k.DisplayVersion,$k.EditionID,[Runtime.InteropServices.RuntimeInformation]::OSArchitecture) -join '|'"
    def facts(self):
        kind, build, _, version, _, arch = self.ps(self.FACTS).split('|'); return windows_name(kind, int(build)), version, ARCH.get(arch, arch)
    def reaches(self, host, port): return self.ps(f"if (!(New-Object Net.Sockets.TcpClient).ConnectAsync('{host}',{port}).Wait(8000)) {{exit 1}}", ok=False).returncode == 0

    def put(self, data, path, chmod=True):
        # Binary data over a text shell: base64 on standard input.
        self.ps(f"[IO.File]::WriteAllBytes('{path}',[Convert]::FromBase64String([Console]::In.ReadToEnd()))", stdin=base64.b64encode(data).decode())

    def maint(self, operation, *more, ok=True, **k):
        return self.ps(f"& '{G}\\Maint-Windows.ps1' -Operation {operation} -Channel {CH} " + ' '.join(more), ok=ok, timeout=1500, **k)

    def running(self): return self.ps(f"(Get-ScheduledTask -TaskName '{TASK}').State") == 'Running'
    def start(self): self.ps(f"Start-ScheduledTask -TaskName '{TASK}'")
    def cycle(self):
        self.start()
        for _ in range(600):
            time.sleep(3)
            if not self.running(): return

    def exists(self, path): return self.ps(f"Test-Path -LiteralPath '{path}'") == 'True'
    def hold(self): return self.maint('HoldStatus', ok=False).stdout
    def journal(self): return self.ps(f"if (Test-Path '{A}\\pending-go.json') {{Get-Content -Raw '{A}\\pending-go.json'}}")
    def authorizations(self): return int(self.ps(f"@(Get-ChildItem '{G}\\{CH}\\u-*').Count"))
    def scan(self): return self.inventory(CH, rescan=True)
    def forget(self): (self.state / 'profile').unlink(missing_ok=True)

    def updates(self, installed):
        rows = self.ps(f"$s=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher();$s.Search(\"IsInstalled={int(installed)} and Type='Software' and IsHidden=0\").Updates | % {{$_.KBArticleIDs | % {{'KB'+$_}}}}", timeout=1800)
        return set(rows.split())

    def install(self, profile):
        if self.reuse and (self.state / 'profile').exists() and (self.state / 'profile').read_text() == profile:
            self.host = (self.state / 'host').read_text(); self.marker(); self.upstream('real'); return
        self.forget(); self.upstream('real'); self.vm('reset'); self.wait_up(); self.marker()
        self.enroll(profile, self.new_host(CH, 'Windows')); (self.state / 'profile').write_text(profile)

    def enroll(self, profile, code, retained=None):
        self.tested_server()
        cmd = self.api('GET', '/api/security')['installCommands']['windows']
        sums = (Path(self.c['packages']) / 'INSTALL-SHA256SUMS').read_text()
        need(any(l.split()[0].lower() in cmd.lower() for l in sums.splitlines() if '-windows-install.ps1' in l), 'the command shown by the server carries the launcher hash of the approved release sheet')
        choice = {'inventory': '1', 'managed': '2', 'full': '3'}[profile]
        ans = [(r'Select \[1\]: ', choice), (r'Type the key ID[^:]*: ', self.c['key_id']), (r'One-time enrollment code: ', code)] + ([(r'Type RECOVER or CLEAN[^:]*: ', retained)] if retained else []) + ([(r'Type (?:Managed|Full): ', profile.capitalize())] if profile != 'inventory' else [])
        rc, out = self.tty(cmd, ans, timeout=1200); need(rc == 0 and 'PPH_VERIFY' in out, f'launcher verified the release and installed profile {profile}')
        want = self.packaged('windows-amd64', 'manifest.json', 'patchplan-windows-inventory.exe', 'patchplan-guard.exe')
        have = self.ps(f"Get-FileHash '{G}\\manifest.json','{A}\\patchplan-windows-inventory.exe','{G}\\patchplan-guard.exe' | % {{$_.Hash.ToLower()}}").split()
        need(have == list(want.values()), 'installed manifest, engine and Guard are byte for byte those of the package under test')

    def begin(self, kb):
        """Start a real update job and return when the transaction is running."""
        self.plan(CH, [kb]); self.start()
        for _ in range(400):
            if '"executing"' in self.journal(): need(True, f'{kb} is being installed'); return
            time.sleep(1)
        raise SystemExit('The installation never started: ' + self.journal()[:300])

    def pick(self): return next(u['id'] for u in self.scan()['updates'] if u['id'].startswith('KB'))

    def offer(self, **k):
        job = dict({'id': '@UUID@', 'reservation': '@RES@', 'action': CH, 'packages': [], 'excluded': [], 'deadline': '@DEADLINE@'}, **k)
        self.upstream('stub', poll={'json': {'inventoryDue': False, 'job': job}}, claim={'json': {'accepted': True}}, report={'json': {'ok': True}})

    def denied(self, what, code, **k):
        self.offer(**k); self.meet(); r = [x['body'] for x in self.stub_log() if x['kind'] == 'report']
        need(r and r[-1]['state'] == 'action' and r[-1].get('code') == code, f'{what}: refused locally with {code} ({r and r[-1].get("code")})')


def install_clean(L):
    L.install('inventory'); L.cycle(); a = L.agent(); need(a and a['agent_version'] == COMPONENTS['windows'] and a['channel'] == CH, 'agent reports to the server')
    s = json.loads(L.ps(f"$t=Get-ScheduledTask -TaskName '{TASK}';@{{limit=$t.Settings.ExecutionTimeLimit;many=[string]$t.Settings.MultipleInstances;user=$t.Principal.UserId}} | ConvertTo-Json"))
    need(s['limit'] == 'PT0S' and s['many'] == 'IgnoreNew' and s['user'] == 'SYSTEM', f'task without time limit, one instance, SYSTEM: {s}')
    need(COMPONENTS['guard'] in L.ps(f"& '{G}\\patchplan-guard.exe' version"), 'Guard version installed'); need(L.c['key_id'] in L.maint('Status'), 'approved release key in the local trust store')


def inventory(L):
    L.install('inventory'); shown = {u['id'] for u in L.scan()['updates']}; local = L.updates(False); need(shown == local and local, f'server shows exactly the {len(local)} updates Windows Update lists')
    s = L.scan(); osv, arch = L.ps("$o=Get-CimInstance Win32_OperatingSystem;$o.Version+'|'+$o.OSArchitecture").split('|'); need((s['system']['version'], s['system']['arch']) == (osv, arch), f'server shows the system that the machine reports: {osv} {arch}')
    # Windows vulnerabilities are not assessed: the server must show exactly the system and programs.
    since = max(x['received'] for x in L.api('GET', '/api/schedule/inventory?host=' + L.host)['snapshots']); report = L.vulnerabilities(since)
    _, build, ubr, _, edition, _ = L.ps(L.FACTS).split('|'); need(report and report['status'] == 'completed' and report['os'] == f'{edition} {build}.{ubr}', f"assessed system is {edition} {build}.{ubr}: {report and report.get('os')}")
    apps = L.ps(r"'','\WOW6432Node' | % {Get-ItemProperty \"HKLM:\SOFTWARE$_\Microsoft\Windows\CurrentVersion\Uninstall\*\" -ErrorAction SilentlyContinue} | ? {$_.PSObject.Properties['DisplayName'] -and $_.DisplayName} | % {$v=if ($_.PSObject.Properties['DisplayVersion']) {$_.DisplayVersion} else {''};\"$($_.DisplayName)|$v\"}")
    pairs = lambda rows: {(a.strip().lower(), b.strip().lower()) for a, b in rows}; local = pairs(x.rsplit('|', 1) for x in apps.splitlines() if '|' in x)
    need(pairs((a['name'], a['installed']) for a in report['applications']) == local, f'exactly the {len(local)} installed programs are shown')


def local_policy(L):
    L.install('inventory')
    for what, k in (('bulk', {}), ('selected', {'packages': ['KB5000001']}), ('restart', {'action': 'reboot'})): L.denied('Inventory only, ' + what, 'LOCAL_POLICY_DENIED', **k)
    L.upstream('real'); L.maint('Uninstall', '-Confirm REMOVE'); L.enroll('managed', L.api('POST', '/api/schedule/runner', dict(host=L.host, channel=CH))['token'], 'CLEAN'); b = L.boot(); pol = L.ps(f"(Get-FileHash '{G}\\{CH}.json').Hash")
    L.denied('Managed, bulk', 'BULK_PATCH_NOT_ALLOWED'); L.denied('Managed, restart', 'REBOOT_NOT_ALLOWED', action='reboot'); L.denied('Managed, expired', 'START_WINDOW_EXPIRED', packages=['KB5000001'], deadline=1)
    need(L.ps(f"(Get-FileHash '{G}\\{CH}.json').Hash") == pol, 'Guard policy unchanged'); time.sleep(150); need(L.boot() == b, 'no restart happened')
    L.gap('maintenance window (Guard code 12) and local change to Full on Windows'); L.forget()


def windows_update_install(L):
    L.install('managed'); kb = L.pick(); before = L.updates(True); L.plan(CH, [kb]); j = L.wait_result('installed', 'verified', 'action', 'failed', 'unknown', tries=600)
    if j['state'] != 'verified':
        need(j['state'] == 'installed', 'server records installed'); b = L.boot(); L.sh('shutdown /r /t 0', ok=False); L.wait_up(b); L.wait_result('verified', tries=200)
    after = L.updates(True); need(kb in after and after - before <= {kb}, f'exactly {kb} was installed: {after - before}')


def reboot(L):
    L.install('full'); L.scan(); count = "@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-Kernel-General';Id=12}).Count"
    n = int(L.ps(count)); b = L.boot(); L.plan('reboot'); L.start(); new = L.wait_up(b)
    booted = time.time() * 1000 - float(L.ps("$o=Get-CimInstance Win32_OperatingSystem;[long]($o.LocalDateTime-$o.LastBootUpTime).TotalMilliseconds"))
    j = L.wait_result('verified', 'unknown', 'failed', 'action', tries=200); need(j['state'] == 'verified' and j['finished'] > booted, 'server verified the restart after the new boot')
    for _ in range(20):
        s = L.inventory(CH)
        if s['received'] > booted: break
    need(s['received'] > booted and s['updateState'] == 'ok' and not s.get('truncated') and {u['id'] for u in s['updates']} == L.updates(False), 'complete inventory received after the restart')
    time.sleep(180); L.cycle(); L.wait_up(); need(L.boot() == new and int(L.ps(count)) == n + 1 and L.authorizations() == 1, 'the machine booted exactly once, with one Guard authorization')
    need(L.journal() == '' and 'No local mutation hold' in L.hold(), 'journal closed, no hold')


def concurrent_task_start(L):
    """The scheduler refuses a second instance; a runner started beside it must stop at its own lock."""
    L.install('managed'); kb = L.pick(); busy = f"@(Select-String -LiteralPath '{A}\\runner.log' -Pattern 'lock-busy').Count"; n = int(L.ps(busy)); L.begin(kb); job = json.loads(L.journal())['offer']['id']
    for _ in range(20): L.start()
    beside = f"1..4 | % {{Start-Process powershell -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','\"{A}\\Runner.ps1\"','-Config','\"{A}\\runner.json\"'}} | % {{$_.WaitForExit();$_.ExitCode}}"
    need(L.ps(beside).split() == ['0'] * 4 and int(L.ps(busy)) == n + 4, 'four runners started beside the task stopped at the lock')
    journal = L.journal(); need(journal and json.loads(journal)['offer']['id'] == job and json.loads(journal)['phase'] == 'executing', 'the first installation is still the only one')
    # The engine and, for a moment, its inventory helper use this program; more would be a second engine.
    need(int(L.ps("@(Get-CimInstance Win32_Process -Filter \"Name='patchplan-windows-inventory.exe'\" | ? CommandLine -match '--run-job').Count")) == 1, 'exactly one job engine is running')
    j = L.wait_result('installed', 'verified', 'action', 'failed', 'unknown', tries=600); need(j['state'] in ('installed', 'verified'), 'the installation finished: ' + j['state'])
    L.cycle(); need(L.authorizations() == 1 and L.journal() == '' and 'No local mutation hold' in L.hold(), 'one Guard authorization, one result, journal closed')
    runs = L.api('GET', '/api/schedule?host=' + L.host)['runs']; need(len(runs) == 1, 'the server knows one run')


def _refused(L, op, confirm):
    L.install('managed'); L.begin(L.pick()); L.put(Path(L.c['next_package']).read_bytes(), r'C:\Windows\Temp\next.zip')
    r = L.maint(op, *confirm, ok=False); need(r.returncode != 0, f'{op} refused during the installation: ' + (r.stdout + r.stderr).strip()[-200:]); need('"executing"' in L.journal() or L.result()['state'] in ('installed', 'verified'), 'installation continues')
    L.wait_result('installed', 'verified', tries=600)


def upgrade_during_mutation(L): _refused(L, 'Upgrade', ['-Zip', r'C:\Windows\Temp\next.zip', '-Confirm UPGRADE'])


def offline_uninstall(L):
    _refused(L, 'Uninstall', ['-Confirm REMOVE']); L.upstream('down'); L.maint('Uninstall', '-Confirm REMOVE')
    need(not L.exists(A + r'\runner.json') and L.exists(f'{G}\\{CH}') and L.exists(r'C:\Program Files\Patchplan Home Release Trust\release-keys.json'), 'idle agent removed offline; Guard history and trust store kept'); L.upstream('real'); L.forget()


def _unknown(L, act):
    L.install('managed'); kb = L.pick(); L.begin(kb); act(); j = L.wait_result('unknown', 'installed', 'verified', tries=600); recorded = 'OUTCOME_UNKNOWN' not in L.hold()
    need(j['state'] in ('installed', 'verified') if recorded else j['state'] == 'unknown', 'recorded result reported' if recorded else 'OUTCOME_UNKNOWN with a local hold')
    if recorded: need(kb in L.updates(True), f'the reported result is true: {kb} is installed')
    need(L.authorizations() == 1, 'no second authorization, nothing was run again'); return j


def interrupted_job(L): _unknown(L, lambda: L.ps("Get-Process patchplan-windows-inventory | Stop-Process -Force"))
def agent_crash(L): _unknown(L, lambda: L.sh('taskkill /F /IM patchplan-windows-inventory.exe', ok=False))


def power_loss(L):
    def cut(): b = L.boot(); L.vm('poweroff'); time.sleep(3); L.vm('start'); L.wait_up(b)
    j = _unknown(L, cut); need(j['state'] == 'unknown', 'unknown after hard power-off')
    wu = "$i=New-Object -ComObject Microsoft.Update.Installer;'busy='+$i.IsBusy+' restart='+$i.RebootRequiredBeforeInstallation+' servicing='+(Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending')"
    left = L.updates(True); print('update state after the power loss:', L.ps(wu), sorted(left))
    for _ in range(3): L.cycle()
    need('OUTCOME_UNKNOWN' in L.hold() and L.updates(True) == left and L.authorizations() == 1, 'the agent installed and repaired nothing in three more cycles; the hold stays')
    need(L.maint('ReleaseHold', '-HoldCode JOURNAL_QUARANTINED', '-PackageStateRepaired', "-Confirm 'RELEASE JOURNAL_QUARANTINED'", ok=False).returncode != 0 and 'OUTCOME_UNKNOWN' in L.hold(), 'another hold code does not lift it')
    L.maint('ReleaseHold', '-HoldCode OUTCOME_UNKNOWN', '-PackageStateRepaired', "-Confirm 'RELEASE OUTCOME_UNKNOWN'"); need('No local mutation hold' in L.hold(), 'hold released only by the local administrator')


def claim_abandoned(L):
    L.install('managed'); L.offer(packages=['KB5000001']); plan = json.loads((L.root / 'stub.json').read_text()); L.upstream('stub', **dict(plan, claim={'hangup': True})); L.meet(); need('"claiming"' in L.journal(), 'journal is in phase claiming')
    L.upstream('stub', poll={'json': {'inventoryDue': False, 'job': None}}, report={'json': {'ok': True}}); L.meet(); r = [x['body'] for x in L.stub_log() if x['kind'] == 'report']; need(r and r[-1]['code'] == 'CLAIM_ABANDONED', 'reported CLAIM_ABANDONED'); need(L.journal() == '', 'journal closed'); L.upstream('real')


def offline_repair(L):
    L.install('managed'); L.upstream('down'); L.ps(f"Disable-ScheduledTask -TaskName '{TASK}' | Out-Null"); L.maint('Repair'); need(L.ps(f"(Get-ScheduledTask -TaskName '{TASK}').State") != 'Disabled', 'repair reactivated the task with the server unreachable'); L.upstream('real'); L.cycle(); need(L.agent(), 'agent reports again')


def online_uninstall(L):
    L.install('managed'); L.cycle(); L.maint('Uninstall', '-Confirm REMOVE'); d = L.api('GET', '/api/schedule/agents'); need(any(u['host'] == L.host for u in d['uninstalled']) and not L.agent(), 'explicit Uninstalled status, channel gone')
    need(any(h['id'] == L.host for h in L.api('GET', '/api/workspace')['data']['hosts']), 'host and history remain'); L.forget(); L.enroll('managed', L.api('POST', '/api/schedule/runner', dict(host=L.host, channel=CH))['token'], 'RECOVER'); L.cycle(); need(L.agent(), 'fresh enrollment works')


def _upgrade(L, ok=False):
    if L.c['next_key_id'] not in L.maint('Status'): L.maint('TrustAddLocal', '-Key', L.c['next_key'], '-Confirm', L.c['next_key_id'])
    L.put(Path(L.c['next_package']).read_bytes(), r'C:\Windows\Temp\next.zip'); return L.maint('Upgrade', '-Zip', r'C:\Windows\Temp\next.zip', '-Confirm UPGRADE', ok=ok)


def signed_upgrade(L):
    L.install('managed'); L.cycle(); L.maint('TrustAddLocal', '-Key', L.c['next_key'], '-Confirm', L.c['next_key_id']); k = L.ps(KEEP); r = _upgrade(L); need(r.returncode == 0, 'newer signed release installed: ' + (r.stdout + r.stderr)[-300:])
    need(L.c['next_version'] in L.maint('Status'), 'new package version reported'); need(L.ps(KEEP) == k, 'token, permissions, trust and replay markers retained'); need(_upgrade(L).returncode != 0, 'same version refused'); L.cycle(); need(L.scan(), 'the upgraded agent works'); L.forget()


def rollback(L):
    L.install('managed'); L.cycle(); old = L.ps(f"(Get-FileHash '{G}\\manifest.json').Hash"); need(_upgrade(L).returncode == 0, 'upgraded first'); k = L.ps(KEEP); L.maint('Rollback', '-Confirm ROLLBACK')
    need(L.ps(f"(Get-FileHash '{G}\\manifest.json').Hash") == old and L.ps(KEEP) == k, 'exact previous release, permissions and token'); need(L.maint('Rollback', '-Confirm ROLLBACK', ok=False).returncode != 0, 'second rollback refused'); L.forget()


def upgrade_interrupted(L):
    L.install('managed'); L.cycle(); L.maint('TrustAddLocal', '-Key', L.c['next_key'], '-Confirm', L.c['next_key_id']); L.put(Path(L.c['next_package']).read_bytes(), r'C:\Windows\Temp\next.zip'); k = L.ps(KEEP); hits = 0
    for delay in (0, 1, 3):
        r = L.ps(f"$p=Start-Process powershell -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-Command','& ''{G}\\Maint-Windows.ps1'' -Operation Upgrade -Zip C:\\Windows\\Temp\\next.zip -Confirm UPGRADE'; while (!$p.HasExited) {{if (Test-Path '{G}\\upgrade-transaction.json') {{Start-Sleep {delay};'CUT';break}}}}", ok=False)
        hits += 'CUT' in r.stdout; b = L.boot(); L.vm('poweroff'); time.sleep(2); L.vm('start'); L.wait_up(b)
        if L.exists(G + r'\upgrade-transaction.json'): L.maint('RecoverUpgrade', '-Confirm RECOVER')
        L.maint('Repair'); need(L.ps(KEEP) == k and not L.exists(G + r'\upgrade-transaction.json'), 'complete installation, rights and token unchanged'); L.cycle(); need(L.agent(), 'agent reports')
        if L.c['next_version'] in L.maint('Status'): L.maint('Rollback', '-Confirm ROLLBACK')
    if hits < 2: L.gap('fewer than two power cuts hit the open transaction')
    L.forget()


def revoked_token(L):
    L.install('managed'); L.cycle(); seen = L.agent()['last_seen']; L.api('POST', '/api/schedule/runner', dict(host=L.host, channel=CH, revoke=True)); L.cycle()
    need(not L.agent() or L.agent()['last_seen'] == seen, 'no contact is accepted with the revoked token'); L.maint('Status'); L.maint('Repair'); L.forget()


def tampered_package(L):
    L.install('managed'); L.maint('TrustAddLocal', '-Key', L.c['next_key'], '-Confirm', L.c['next_key_id']); L.ps(f"Disable-ScheduledTask -TaskName '{TASK}' | Out-Null")
    state = f"Get-ChildItem '{G}','{A}','C:\\Program Files\\Patchplan Home Release Trust' -Recurse -File -Force | ? Name -notmatch '\\.lock$|^runner\\.log' | sort FullName | % {{$_.FullName+' '+(Get-FileHash -LiteralPath $_.FullName).Hash+' '+(Get-Acl -LiteralPath $_.FullName).Sddl}}"; before = L.ps(state)
    def refused(label, *how):
        r = L.maint('Upgrade', *how, '-Confirm UPGRADE', ok=False); need(r.returncode != 0, label + ' rejected: ' + (r.stdout + r.stderr).strip()[-160:])
        need(L.ps(state) == before and not L.exists(r'C:\Windows\Temp\trap'), label + ': nothing executed, no file changed or added')
    for label, data in L.bad_packages('Upgrade-Windows.ps1'): L.put(data, r'C:\Windows\Temp\bad.zip'); refused(label, '-Zip', r'C:\Windows\Temp\bad.zip')
    for label, files in L.bad_downloads(CH, 'Upgrade-Windows.ps1'): L.upstream('stub', files=files); refused(label, '-Download')
    L.upstream('real'); L.maint('Repair'); L.cycle(); need(L.agent(), 'the installed agent still works'); need(_upgrade(L).returncode == 0, 'the unchanged package is accepted'); L.forget()


def compromised_server(L):
    L.install('managed'); files = f"Get-FileHash '{G}\\{CH}.json','{A}\\runner.json','C:\\Program Files\\Patchplan Home Release Trust\\release-keys.json' | % Hash"; pol = L.ps(files); have = L.updates(True)
    for label, k in (('option injection', dict(packages=['--force'])), ('command text', dict(packages=['KB1;calc'])), ('unknown action', dict(action='shell')), ('expired deadline', dict(packages=['KB5000001'], deadline=1)), ('bulk without right', {})):
        L.offer(**k); L.meet(); need(not [x for x in L.stub_log() if x['kind'] == 'report' and x['body']['state'] not in ('action', 'failed')], label + ': nothing executed')
    rel = Path(L.c['foreign_release']); L.upstream('stub', files={'/install/release-index.json': str(rel / 'RELEASE-INDEX.json'), '/install/release-index.sig': str(rel / 'RELEASE-INDEX.sig')})
    need(L.maint('Upgrade', '-Download', '-Confirm UPGRADE', ok=False).returncode != 0, "release signed with the server's own key refused"); need(L.ps(files) == pol and L.updates(True) == have, 'policy, trust store and installed updates unchanged'); L.upstream('real')


def _shell(L, shell):
    """The repository's PowerShell regression tests, run by this shell on this Windows version."""
    import io, subprocess, zipfile
    L.vm('reset'); L.wait_up(); L.marker(); names = subprocess.check_output(['git', '-C', str(ROOT), 'ls-files', 'scripts', 'packaging', 'agents/windows', 'guard/release-contents.json', 'package.json'], text=True).splitlines(); raw = io.BytesIO()
    with zipfile.ZipFile(raw, 'w', zipfile.ZIP_DEFLATED) as z:
        for n in names: z.write(ROOT / n, n)
        with zipfile.ZipFile(next(Path(L.c['packages']).glob('*-windows-amd64.zip'))) as package: z.writestr('engine.exe', package.read('patchplan-windows-inventory.exe'))
    L.put(raw.getvalue(), r'C:\Windows\Temp\repo.zip'); L.ps(r"Expand-Archive C:\Windows\Temp\repo.zip C:\pph-lab-repo -Force"); print(L.ps('$PSVersionTable | Out-String', shell=shell))
    tests = [n.split('/')[1] for n in names if re.fullmatch(r'scripts/.*\.test\.ps1', n)]; need(len(tests) >= 15, f'{len(tests)} test files')
    for t in tests:
        more = r' -Executable C:\pph-lab-repo\engine.exe' if t == 'windows-go-bridge.test.ps1' else ''
        r = L.sh(f'{shell} -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\\pph-lab-repo\\scripts\\{t}{more}', ok=False, timeout=900); need(r.returncode == 0, f'{t}: ' + (r.stdout + r.stderr).strip()[-160:])


CASES = {f.__name__.replace('_', '-'): f for f in (install_clean, inventory, local_policy, windows_update_install, reboot, concurrent_task_start, upgrade_during_mutation, offline_uninstall, interrupted_job, agent_crash,
         power_loss, claim_abandoned, offline_repair, online_uninstall, signed_upgrade, rollback, upgrade_interrupted, revoked_token, tampered_package, compromised_server)}
CASES['powershell-5.1'] = lambda L: _shell(L, 'powershell')
CASES['powershell-7'] = lambda L: _shell(L, 'pwsh')

if __name__ == '__main__':
    main(CASES, Windows)
