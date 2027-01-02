"""K-04 (static): no automatic limit, stop or kill can end a Windows package mutation.

This is static analysis of the PowerShell and Go sources (the build environment has no Windows).
The behaviour is exercised by scripts/windows-task-policy.test.ps1 in the CI Windows job and by
the native acceptance plan; neither counts as run here.
"""
import re
import runpy
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ps = {p.relative_to(ROOT).as_posix(): p.read_text() for p in sorted((ROOT / 'agents/windows').glob('*.ps1')) + sorted((ROOT / 'packaging').glob('*.ps1'))}
deploy = ps['packaging/Windows-Deployment.ps1']


def body(source, name):
    m = re.search(r'function ' + re.escape(name) + r'\b.*?\n}\n', source, re.S)
    assert m, name
    return m.group(0)


def main():
    settings = body(deploy, 'New-HomeTaskSettings')
    assert '-ExecutionTimeLimit ([TimeSpan]::Zero)' in settings and '-MultipleInstances IgnoreNew' in settings and '-DontStopIfGoingOnBatteries' in settings
    for name, source in ps.items():
        for m in re.finditer(r'ExecutionTimeLimit[^\n]*', source):
            assert '[TimeSpan]::Zero' in m.group(0) or "'PT0S'" in m.group(0), (name, m.group(0))      # no finite task limit anywhere
        if name != 'packaging/Windows-Deployment.ps1':
            assert 'New-ScheduledTaskSettingsSet' not in source, name                                  # settings only from one place
        if 'Register-ScheduledTask' in source:
            assert 'New-HomeTaskSettings' in source or 'New-HomeDisabledTask' in source, name
        for forbidden in ('Stop-ScheduledTask', 'taskkill', 'Stop-Process', 'TerminateProcess'):
            assert forbidden not in source, (name, forbidden)                                         # nothing stops a running task
    # Existing tasks are normalized on every path that touches them.
    assert 'Set-HomeTaskSettings $task' in ps['packaging/Setup.ps1']
    assert 'Set-HomeTaskSettings $task' in body(ps['packaging/Maint-Windows.ps1'], 'Invoke-Repair')
    assert "Set-HomeTaskSettings ('Patchplan Home Agent - '+$c.name)" in ps['packaging/Upgrade-Windows.ps1']
    normalize = body(deploy, 'Set-HomeTaskSettings')
    lookup = body(deploy, 'Get-HomeTask')
    assert "Get-ScheduledTask -ErrorAction Stop" in lookup
    assert "TaskPath -eq '\\'" in lookup and "TaskName -eq $Name" in lookup
    assert "$Required" in lookup and "PPH_TASK_LOOKUP" in lookup
    for name, source in ps.items():
        assert "TaskPath ''" not in source, name
        assert not re.search(r"Get-ScheduledTask -TaskName", source), name
    upgrade = ps['packaging/Upgrade-Windows.ps1']
    assert upgrade.index("Set-HomeTaskSettings ('Patchplan Home Agent - '+$c.name)") < upgrade.index("$marker=Join-Path $base 'upgrade-transaction.json'")
    assert "$settings.Enabled=$current.Settings.Enabled" in normalize and "State -eq 'Running'" in normalize   # never enables, never touches a running task
    uninstall = ps['packaging/Uninstall-Runner.ps1']
    assert uninstall.index('Assert-HomeRetirementReady $installedGuard') < uninstall.index('Disable-IdleTask $taskName') < uninstall.index('Unregister-ScheduledTask -InputObject $task')
    retire = body(uninstall, 'Complete-HomeRetirement')
    assert "Test-HomeChannelPresent 'Windows Update'" in retire and "Test-HomeChannelPresent 'WinGet System'" in retire
    assert retire.index('Assert-HomeRetirementReady $GuardPath') < retire.index('[IO.Directory]::Move')
    assert uninstall.index('Send-HomeUninstallReceipt $settings $Channel') < uninstall.index('Complete-HomeRetirement $installedGuard')
    # Upgrade, repair, rollback and uninstall refuse while a mutation may run; nothing waits with a kill.
    # One rule: the Go engine answers, with the locks held (scripts/windows-maintenance-entry.test.ps1).
    assert '--maintenance-check' in body(deploy, 'Get-HomeMaintenanceState') and 'Assert-HomeIdle $Directory -LockHeld' in body(deploy, 'Lock-HomeChannel')
    maint = ps['packaging/Maint-Windows.ps1']
    for source in (ps['packaging/Uninstall-Runner.ps1'], ps['packaging/Upgrade-Windows.ps1'], ps['packaging/Setup.ps1'], ps['packaging/Configure-Guard.ps1'], body(maint, 'Invoke-Repair'), body(maint, 'Invoke-Rollback')):
        assert 'Lock-HomeChannel $' in source
    assert '--maintenance-check' in body(deploy, 'Assert-HomeRecoveryIdle') and 'Assert-HomeRecoveryIdle $doc' in body(deploy, 'Restore-HomeUpgrade')
    # The agent: WinGet upgrades and the executor wait without a timeout; only read-only helpers have one.
    runner = ps['agents/windows/Runner.ps1']
    # Restart: one engine, one Guard admission per job, no second journal in PowerShell.
    # Installing and restarting share that one admission: nothing that changes the computer comes before it or is called elsewhere.
    operation = body(runner, 'Invoke-GoOperation')
    denied = operation.index("if ($denial) { return ")
    assert operation.index("{ $_ -cin 'execute','reboot' }") < operation.index('Lock-Executor') < operation.index('Get-MaintenanceDenial $request') < denied
    for change in ('Request-WindowsRestart', 'Invoke-WindowsUpdates', 'Update-SystemWinGetPackages'):
        assert runner.count(change) == 2 and operation.count(change) == 1 and denied < operation.index(change), change
    assert runner.count("Get-MaintenanceDenial $request") == 1 and 'Get-GuardDenial $Offer' in body(runner, 'Get-MaintenanceDenial') and runner.count("' admit'") == 1 and runner.count("'status'") == 1
    for gone in ('Save-Journal', 'Publish-Result', "'pending.json'", 'Test-NewBoot'):
        assert gone not in runner, gone
    assert runner.count('shutdown.exe') == 2 and 'shutdown.exe' in body(runner, 'Request-WindowsRestart') and runner.count('Request-WindowsRestart') == 2
    go = (ROOT / 'agents/windows/go/runner_windows.go').read_text()
    assert re.search(r'if operation != "execute" \{\s*var cancel context.CancelFunc\s*ctx, cancel = context.WithTimeout', go)
    # The test of the signed package runs a refused command again while the task runs. It must know every wording of
    # that refusal, also where PowerShell breaks the line in the middle of a word, and no other refusal.
    package = runpy.run_path(str(ROOT / 'scripts/windows-package.test.py'), run_name='shared')
    said = {m for source in ps.values() for m in re.findall(r"throw \(?'([^']*(?:idle|active|is running|BUSY)[^']*)'", source)}
    other = {m for m in said if m.startswith(('PPH_DEPLOY_BUSY', 'Menu requires an interactive'))}
    assert len(said - other) >= 11 and len(other) == 3, said
    for m in said - other:
        for i in range(len(m) + 1):
            assert package['busy'](f'<Objs Version="1.1.0.1"><S S="Error">{m[:i]} _x000D__x000A_</S><S S="Error">   {m[i:]}_x000D__x000A_</S></Objs>'), (m, i)
    for m in other | {'Channel policy differs', 'files differ from the signed release. Nothing was executed.', 'The release index signature is invalid.'}:
        assert not package['busy'](m), m
    print('PASS (static): Windows tasks have no execution limit and IgnoreNew; old tasks are normalized on upgrade, '
          'resume and repair; nothing stops or kills a running task; the execute step has no timeout; one job engine and one Guard admission per job')


if __name__ == '__main__':
    main()
