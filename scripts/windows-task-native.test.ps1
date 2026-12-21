#Requires -Version 5.1
#Requires -RunAsAdministrator
# Native scheduler regression: never start the isolated, disabled fixture.
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'packaging\Windows-Deployment.ps1')
$name='Patchplan CI Task '+[guid]::NewGuid().ToString('N')
try {
    $settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 12) -MultipleInstances IgnoreNew
    $settings.Enabled=$false
    $action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument '/c exit 0'
    $principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $trigger=New-ScheduledTaskTrigger -Once -At (Get-Date).AddDays(1)
    Register-ScheduledTask -TaskName $name -TaskPath '\' -Action $action -Settings $settings -Principal $principal -Trigger $trigger | Out-Null
    $before=Get-HomeTask $name -Required
    if ($before.TaskPath -ne '\' -or $before.Settings.Enabled -or $before.Settings.ExecutionTimeLimit -ne 'PT12H') {throw 'Native fixture was not disabled with legacy settings.'}
    Set-HomeTaskSettings $name
    $after=Get-HomeTask $name -Required
    if ($after.Settings.Enabled -or $after.State -ne 'Disabled' -or !(Test-HomeTaskSettings $after)) {throw 'Native normalization failed or enabled the task.'}
    if ($after.Actions[0].Execute -ne $before.Actions[0].Execute -or $after.Actions[0].Arguments -ne $before.Actions[0].Arguments -or $after.Principal.UserId -ne $before.Principal.UserId -or $after.Triggers[0].StartBoundary -ne $before.Triggers[0].StartBoundary) {throw 'Task identity, action, principal or trigger changed.'}
    if (Get-HomeTask ($name+' missing')) {throw 'Unexpected missing task match.'}
    $denied=$false
    try {Get-HomeTask ($name+' missing') -Required} catch {$denied=$_.Exception.Message -like 'PPH_TASK_LOOKUP*'}
    if (!$denied) {throw 'Required missing task was not rejected.'}
    Write-Host 'PASS: native root task lookup, disabled normalization, preserved identity, missing task.'
} finally {
    $fixture=Get-HomeTask $name
    if ($fixture) {Unregister-ScheduledTask -InputObject $fixture -Confirm:$false}
}
