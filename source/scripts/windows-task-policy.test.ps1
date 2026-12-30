#Requires -Version 5.1
# K-04: Windows Home tasks never get an execution time limit, and existing tasks from releases
# before 3.3.0 are normalized without being enabled, started or touched while running.
# Pure PowerShell with stubbed ScheduledTasks cmdlets; no system changes. Runs in the CI Windows
# job (PowerShell 5.1 and 7); not runnable in the 3.3.0 build environment (BLOCKED there).
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
. "$root\packaging\Windows-Deployment.ps1"
function Assert-True([bool]$Condition,[string]$Message) {if (!$Condition) {throw $Message}}
$script:created=@();$script:updates=@();$script:task=$null;$script:applied=$true
function New-ScheduledTaskSettingsSet {
    param([string]$MultipleInstances,[switch]$StartWhenAvailable,[TimeSpan]$ExecutionTimeLimit,[switch]$AllowStartIfOnBatteries,[switch]$DontStopIfGoingOnBatteries,[switch]$DontStopOnIdleEnd)
    $limit=if ($ExecutionTimeLimit -eq [TimeSpan]::Zero) {'PT0S'} else {[Xml.XmlConvert]::ToString($ExecutionTimeLimit)}
    $s=[pscustomobject]@{ExecutionTimeLimit=$limit;MultipleInstances=$MultipleInstances;StopIfGoingOnBatteries=!$DontStopIfGoingOnBatteries;Enabled=$true}
    $script:created+=$s
    return $s
}
$script:providerFails=$false
$script:decoy=$null
function Get-ScheduledTask {
    param($TaskName,$TaskPath,$ErrorAction)
    if ($TaskName -or $PSBoundParameters.ContainsKey('TaskPath') -or $ErrorAction -ne 'Stop') {throw 'Expected exact local filtering of an unfiltered terminating query'}
    if ($script:providerFails) {throw 'Synthetic scheduler provider failure'}
    if ($script:decoy) { Write-Output $script:decoy }
    if ($script:task) { Write-Output $script:task }
}
function Set-ScheduledTask {
    param($TaskName,$TaskPath,$Settings)
    if ($TaskPath -ne '\' -or $TaskName -ne $script:task.TaskName) {throw 'Expected exact root task mutation'}
    $script:updates+=$Settings
    if ($script:applied) {$script:task=[pscustomobject]@{TaskName=$script:task.TaskName;TaskPath=$script:task.TaskPath;State=$script:task.State;Settings=$Settings}}
}
function Old-Task([string]$State,[bool]$Enabled) {
    [pscustomobject]@{TaskName='Patchplan Home Agent - Windows Update';TaskPath='\';State=$State;Settings=[pscustomobject]@{ExecutionTimeLimit='PT12H';MultipleInstances='IgnoreNew';StopIfGoingOnBatteries=$false;Enabled=$Enabled}}
}

# New installation: no limit, one instance at a time, not stopped on battery.
$s=New-HomeTaskSettings
Assert-True ($s.ExecutionTimeLimit -eq 'PT0S') 'New tasks must have no execution time limit'
Assert-True ($s.MultipleInstances -eq 'IgnoreNew') 'New tasks must ignore a second start while running'
Assert-True (!$s.StopIfGoingOnBatteries) 'New tasks must not stop on battery'

# Upgrade from a pre-3.3.0 task: the limit is removed and the enabled state is preserved.
foreach ($enabled in $true,$false) {
    $script:updates=@();$script:task=Old-Task 'Ready' $enabled
    Set-HomeTaskSettings 'Patchplan Home Agent - Windows Update'
    Assert-True ($script:updates.Count -eq 1 -and $script:updates[0].ExecutionTimeLimit -eq 'PT0S') 'Old task limit must be removed'
    Assert-True ($script:updates[0].Enabled -eq $enabled) 'Normalizing must not change whether the task is enabled'
}
# Already compliant: nothing is written.
$script:updates=@();$script:task=[pscustomobject]@{TaskName='Patchplan Home Agent - Windows Update';TaskPath='\';State='Ready';Settings=(New-HomeTaskSettings)}
Set-HomeTaskSettings 'Patchplan Home Agent - Windows Update'
Assert-True ($script:updates.Count -eq 0) 'A compliant task must not be rewritten'
# A running task (possible package mutation) is never modified.
$script:updates=@();$script:task=Old-Task 'Running' $true;$denied=$false
try {Set-HomeTaskSettings 'Patchplan Home Agent - Windows Update'} catch {$denied=$_.Exception.Message -like 'PPH_TASK_BUSY*'}
Assert-True ($denied -and $script:updates.Count -eq 0) 'A running task must not be touched'
# If Task Scheduler does not apply the change, the operation fails instead of continuing silently.
$script:applied=$false;$script:task=Old-Task 'Ready' $false;$denied=$false
try {Set-HomeTaskSettings 'Patchplan Home Agent - Windows Update'} catch {$denied=$_.Exception.Message -like 'PPH_TASK_SETTINGS*'}
Assert-True $denied 'An unapplied normalization must fail'
Assert-True (!(Test-HomeTaskSettings (Old-Task 'Ready' $true))) 'A 12-hour task is not compliant'
$script:task=$null
$script:decoy=[pscustomobject]@{TaskPath='\Other\';TaskName='Patchplan Home Agent - Windows Update'}
Assert-True ($null -eq (Get-HomeTask 'Patchplan Home Agent - Windows Update')) 'Do not match a task in another folder'
$denied=$false
try {Get-HomeTask 'Patchplan Home Agent - Windows Update' -Required} catch {$denied=$_.Exception.Message -like 'PPH_TASK_LOOKUP*'}
Assert-True $denied 'Required missing task must fail'
$script:providerFails=$true;$denied=$false
try {Get-HomeTask 'Patchplan Home Agent - Windows Update'} catch {$denied=$_.Exception.Message -like 'Synthetic scheduler*'}
Assert-True $denied 'Provider failure must not look like missing task'
Write-Host 'PASS: Windows task policy (no execution limit, IgnoreNew, safe normalization of existing tasks)'
