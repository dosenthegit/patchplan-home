#Requires -Version 5.1
#Requires -RunAsAdministrator
# Deliberately modifies ONLY a disposable Windows VM. Never use on a live agent.
# Tests actual task registration, ACLs, the compiled Guard and removal. The
# server API is simulated and scheduled maintenance never executes.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Package,[Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$SHA256,[switch]$DisposableVm)
$ErrorActionPreference='Stop'
if (!$DisposableVm) {throw 'Run only on a disposable Windows VM with -DisposableVm.'}
$guard=Join-Path $env:ProgramFiles 'Patchplan Home Guard'
$runtime=Join-Path $env:ProgramFiles 'PatchplanHomeAgent - Windows Update'
$taskName='Patchplan Home Agent - Windows Update'
if ((Test-Path $guard) -or (Test-Path ($guard+'.retired')) -or (Test-Path $runtime) -or (Test-Path "$env:ProgramFiles\PatchplanHomeAgent - WinGet System") -or (Get-ScheduledTask -TaskName 'Patchplan Home Agent -*' -ErrorAction SilentlyContinue)) {throw 'Use a fresh disposable VM without Home deployments.'}
if ((Get-FileHash -LiteralPath $Package).Hash -ne $SHA256) {throw 'Wrong test ZIP hash.'}
$stage=Join-Path $env:ProgramFiles ('PatchplanHomeAcceptance-'+[guid]::NewGuid().ToString('N'))
. (Join-Path $PSScriptRoot 'windows-acceptance-token.ps1')
$secret=$null
New-Item -ItemType Directory -Path $stage | Out-Null
try {
 & icacls.exe $stage /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
 if ($LASTEXITCODE) {throw 'Cannot protect test stage.'}
 & icacls.exe $stage /setowner '*S-1-5-32-544'
 if ($LASTEXITCODE) {throw 'Cannot protect test stage.'}
 Expand-Archive -LiteralPath $Package -DestinationPath $stage
 $manifest=Get-Content -LiteralPath "$stage\manifest.json" -Raw | ConvertFrom-Json
 if ($manifest.profile -cne 'home' -or $manifest.target -cne 'windows-amd64') {throw 'Not a Windows Home ZIP.'}
 $server='https://127.0.0.1:49199'
 $secret=New-HomeAcceptanceEnrollmentSecret
 $script:responses=[Collections.Generic.Queue[string]]::new()
 $script:enrollCount=0
 $script:failEnrollment=$false
 # Mock just the enrollment HTTP endpoint and activation. Real task registration,
 # Guard execution, ACLs, local configuration, lock files and uninstall remain real.
 function Invoke-RestMethod {
  param($Uri,$Method,$ContentType,$Body,$Headers,$TimeoutSec,$MaximumRedirection,$UseBasicParsing,$DisableKeepAlive,$SslProtocol,$ErrorAction)
  if ($Uri -ne "$server/api/runner/enroll" -or $Method -ne 'Post') {throw 'Unexpected request; no external network allowed in this test.'}
  $script:enrollCount++
  if ($script:failEnrollment) {throw 'Simulated enrollment rejection'}
  return [pscustomobject]@{channel='windows-update';token=('b'*64)}
 }
 function Read-Host {param($Prompt,[switch]$AsSecureString) if (!$script:responses.Count) {throw "Unexpected prompt: $Prompt"};return $script:responses.Dequeue()}
 function Enable-ScheduledTask {param($TaskName,$TaskPath) if ($TaskName -ne $taskName) {throw 'Unexpected task enable'};Write-Host 'Activation simulated; task remains disabled.'}
 function Start-ScheduledTask {param($TaskName,$TaskPath) if ($TaskName -ne $taskName) {throw 'Unexpected task start'};Write-Host 'Task start simulated.'}
 function Assert-Removed {if ((Test-Path $runtime) -or (Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue)) {throw 'Incomplete removal'}}
 function Assert-Guard([string]$mode,[int]$expected) {& "$guard\patchplan-guard.exe" windows-update $mode;if ($LASTEXITCODE -ne $expected) {throw "Guard $mode expected $expected, received $LASTEXITCODE"}}
 $script:failEnrollment=$true
 $script:responses.Enqueue('Full')
 $failed=$false;try {& "$stage\Setup.ps1" -Server $server -Access Full -EnrollmentSecret $secret} catch {$failed=$true}
 if (!$failed -or $script:enrollCount -ne 1) {throw 'Enrollment rejection was not exercised'}
 Assert-Removed
 if (Test-Path -LiteralPath $guard) {throw 'Failed first enrollment left a new Guard'}
 $script:failEnrollment=$false
 $script:responses.Enqueue('Full')
 & "$stage\Setup.ps1" -Server $server -Access Full -EnrollmentSecret $secret
 Assert-Guard integrity 0;Assert-Guard patch 0;Assert-Guard bulk 0;Assert-Guard restart 0
 $old=Get-Content -LiteralPath "$guard\windows-update.json" -Raw | ConvertFrom-Json
 # Missing scheduler entry after enrollment must recover without spending another code.
 Unregister-ScheduledTask -TaskName $taskName -TaskPath '\' -Confirm:$false
 & "$stage\Setup.ps1" -Server $server -Resume
 if ($script:enrollCount -ne 2) {throw 'Repair spent another code'}
 # A pending job prevents removal. It is an artificial test journal, never executed.
 Set-Content -LiteralPath "$runtime\pending-go.json" -Value '{}' -Encoding ASCII
 $failed=$false;try {& "$guard\Uninstall-Runner.ps1" -Channel windows-update -Confirm:$false} catch {$failed=$true}
 if (!$failed -or !(Test-Path "$runtime\runner.json")) {throw 'Pending journal did not block removal'}
 Remove-Item -LiteralPath "$runtime\pending-go.json"
 & "$guard\Uninstall-Runner.ps1" -Channel windows-update -Confirm:$false
 Assert-Removed
 $script:responses.Enqueue('CLEAN');$script:responses.Enqueue('Managed')
 & "$stage\Setup.ps1" -Server $server -Access Managed -EnrollmentSecret $secret
 Assert-Guard patch 0;Assert-Guard bulk 15;Assert-Guard restart 16
 $new=Get-Content -LiteralPath "$guard\windows-update.json" -Raw | ConvertFrom-Json
 if ($new.device -ne $old.device) {throw 'CLEAN discarded Guard identity'}
 & "$guard\Uninstall-Runner.ps1" -Channel windows-update -FullRemoval -Confirm:$false
 Assert-Removed
 if (!(Test-Path ($guard+'.retired'))) {throw 'Retained history missing'}
 $script:responses.Enqueue('RECOVER');$script:responses.Enqueue('Managed')
 & "$stage\Setup.ps1" -Server $server -Access Full -EnrollmentSecret $secret
 Assert-Guard patch 0;Assert-Guard bulk 15;Assert-Guard restart 16
 & "$guard\Uninstall-Runner.ps1" -Channel windows-update -FullRemoval -Confirm:$false
 Assert-Removed
 Write-Output 'PASS: actual Windows task creation, Guard, rejection cleanup, Repair, pending job, offline removal, CLEAN, FULL retirement, RECOVER.'
} finally {
 if ($null -ne $secret) { $secret.Dispose() }
 Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
}
