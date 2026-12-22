#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([Parameter(Mandatory)][uri]$Server,[ValidateSet('windows-update','winget')][string]$Channel='windows-update',[ValidateSet('Inventory','Managed','Full')][string]$Access='Inventory',[switch]$AcceptWinGetAgreements,[SecureString]$EnrollmentSecret,[switch]$Resume,[switch]$Upgrade,[ValidateSet('SystemDefault','Tls13','Tls12')][string]$TlsPolicy='SystemDefault',[string]$TrustKey='')
$ErrorActionPreference='Stop'
if ($Server.Scheme -ne 'https' -or $Server.AbsolutePath -ne '/' -or $Server.UserInfo -or $Server.Query -or $Server.Fragment -or ![Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {throw 'Exact HTTPS origin and elevated x64 PowerShell required'}
if ($env:ProgramFiles -ne 'C:\Program Files') {throw 'This Home Windows build requires C:\Program Files.'}
$guard='C:\Program Files\Patchplan Home Guard'
$trust='C:\Program Files\PatchplanHomeTrust'
# 3.3.0 (P0-A): the whole package must carry a valid signature from a locally trusted release
# key, or on a host without a trust store from the key the verified launcher supplies, before
# any other package code runs. The launcher or the maintenance tool verified it first with code
# outside this package; this is the second, independent check.
. "$PSScriptRoot\ReleaseVerify.ps1"
$installedVersion=''
if (Test-Path -LiteralPath "$guard\approval.json") {$installedVersion=[string](Get-Content -LiteralPath "$guard\approval.json" -Raw | ConvertFrom-Json).Version}
# After an interrupted upgrade the approval may belong to either release. The signature and all
# files are verified now; the version order is checked again after the recorded backup is restored.
$interrupted=Test-Path -LiteralPath "$guard\upgrade-transaction.json"
if ($interrupted -and !$Upgrade -and !$Resume) {throw 'An interrupted upgrade needs local recovery first: choose Upgrade or Repair.'}
$verifyMode=if ($Upgrade -and !$interrupted) {'upgrade'} elseif ($Resume -or $installedVersion -or (Test-Path -LiteralPath ($guard+'.retired'))) {'inspect'} else {'install'}
$null=Assert-PatchplanPackage $PSScriptRoot $verifyMode $(if ($verifyMode -eq 'upgrade') {$installedVersion} else {''}) $TrustKey
$pin=(Get-FileHash "$PSScriptRoot\manifest.json").Hash
$payload=Get-Content -LiteralPath "$PSScriptRoot\manifest.json" -Raw | ConvertFrom-Json
$approval=Get-Content -LiteralPath "$PSScriptRoot\approval.json" -Raw | ConvertFrom-Json
if ($payload.profile -cne 'home' -or $payload.target -cne 'windows-amd64' -or $approval.Version -cne $payload.version -or $approval.ManifestSHA256 -ne $pin) {throw 'Wrong Home package'}
foreach ($file in $payload.files.PSObject.Properties) {
 if ($file.Name -cnotmatch '^[a-zA-Z0-9._-]+$' -or (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $file.Name)).Hash -ne $file.Value) {throw 'Home package hash mismatch'}
}
. "$PSScriptRoot\Windows-Deployment.ps1"
$deployment=Enter-HomeDeployment
try {
if ($Upgrade -and $Resume) {throw 'Select one local operation.'}
if ($TrustKey) {Initialize-PatchplanTrust $TrustKey}
if ($interrupted) {
 $roots=@((Join-Path $env:ProgramFiles 'PatchplanHomeAgent - Windows Update'),(Join-Path $env:ProgramFiles 'PatchplanHomeAgent - WinGet System'))
 foreach ($n in 'Windows Update','WinGet System') {$t=Get-HomeTask "Patchplan Home Agent - $n";if ($t -and $t.State -eq 'Running') {throw 'PPH_TASK_BUSY: Wait until both channels are idle, then run the same command again.'}}
 Assert-HomeProtected $guard
 $open=@()
 try {
  # The locks first; the recovery itself asks the engine of this verified package.
  foreach ($r in $roots) {foreach ($leaf in 'runner.lock','go-job.lock') {
   if (!(Test-Path -LiteralPath (Join-Path $r $leaf))) {continue}
   try {$open+=[IO.File]::Open((Join-Path $r $leaf),'Open','ReadWrite','None')} catch [IO.IOException] {throw 'PPH_TASK_BUSY: Wait until both channels are idle, then run the same command again.'}
  }}
  $null=Restore-HomeUpgrade $guard $roots $null "$PSScriptRoot\patchplan-windows-inventory.exe"
 } finally {Close-HomeLocks $open}
 if ($Upgrade) {
  $installedVersion=[string](Get-Content -LiteralPath "$guard\approval.json" -Raw | ConvertFrom-Json).Version
  $null=Assert-PatchplanPackage $PSScriptRoot 'upgrade' $installedVersion $TrustKey
 }
}
if ($Upgrade) {& "$PSScriptRoot\Upgrade-Windows.ps1" -Server $Server;return}
if (Test-Path $trust) {throw 'Existing incompatible deployment. Stop.'}
$name=if ($Channel -eq 'winget') {'WinGet System'} else {'Windows Update'}
$runtime=Join-Path $env:ProgramFiles ('PatchplanHomeAgent - '+$name)
$retired=$guard+'.retired'
$recover=$false
$clean=$false
$otherName=if ($Channel -eq 'winget') {'Windows Update'} else {'WinGet System'}
$otherDir=Join-Path $env:ProgramFiles ('PatchplanHomeAgent - '+$otherName)
if (Test-Path -LiteralPath $retired) {
 if ((Test-Path $guard) -or (Test-Path $runtime) -or (Test-Path $otherDir) -or ((Get-Item -LiteralPath $retired -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {throw 'Conflicting retained installation.'}
 [IO.Directory]::Move($retired,$guard)
}
if ((Test-Path $otherDir) -and !(Test-Path $guard)) {throw 'Missing shared Guard for installed channel.'}
if (!$Resume -and !(Test-Path $runtime) -and (Test-Path $guard)) {
 if ((Get-Item -LiteralPath $guard -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Unsafe Guard path.'}
 $oldPin=(Get-FileHash -LiteralPath "$guard\manifest.json").Hash
 if ((Test-Path $otherDir) -and $oldPin -ne $pin) {
  if ((Read-Host "Another channel uses the previous Guard. Type UPGRADE to upgrade all installed channels to $($payload.version) before installation") -cne 'UPGRADE') {throw 'Cancelled before enrollment.'}
 }
 if (!(Test-Path $otherDir) -or (Test-Path "$guard\$Channel.json")) {
  Write-Host 'Retained Home Guard found. Recover keeps previous local permissions. Clean reinstall uses the new local selection and keeps replay protection.'
  $operation=Read-Host 'Type RECOVER or CLEAN to continue with this build, or press Enter to cancel'
  if ($operation -cnotin 'RECOVER','CLEAN') {throw 'Cancelled before enrollment.'}
  $recover=$operation -ceq 'RECOVER'
  $clean=$operation -ceq 'CLEAN'
 }
 & "$PSScriptRoot\Upgrade-Windows.ps1" -Server $Server -Reconcile
 if ($clean -and (Test-Path "$guard\$Channel.json") -and (Get-Content "$guard\$Channel.json" -Raw | ConvertFrom-Json).profile -cne 'managed') {throw 'Restricted policy must be managed independently.'}
 if ($recover) {
  $Access='Inventory'
  if (Test-Path "$guard\$Channel.json") {
   $prior=Get-Content -LiteralPath "$guard\$Channel.json" -Raw | ConvertFrom-Json
   if ($prior.profile -cne 'managed' -or ($prior.allowReboot -and !$prior.allowPatch)) {throw 'Retained policy needs independent local review.'}
   $Access=if (!$prior.allowPatch) {'Inventory'} elseif ($prior.allowPatchAll) {'Full'} else {'Managed'}
  }
 }
}
if ((Test-Path $guard) -and (!(Test-Path "$guard\home.id") -or (Get-Content "$guard\home.id") -ne $pin)) {throw 'Different release pin. Choose Upgrade on the registered channel.'}
if ($Resume) {
 if (!(Test-Path -LiteralPath $guard)) {throw "Missing shared Guard; independent local review required."}
 if (!(Test-Path -LiteralPath "$runtime\runner.json") -and (Test-Path -LiteralPath "$runtime\runner.json.new")) {
  Assert-HomeProtected $runtime
  Assert-HomeProtected "$runtime\runner.json.new"
  $candidate=Get-Content -LiteralPath "$runtime\runner.json.new" -Raw | ConvertFrom-Json
  Assert-HomeSettings $candidate $Server $Channel
  [IO.File]::Move("$runtime\runner.json.new","$runtime\runner.json")
 }
 if (!(Test-Path -LiteralPath "$runtime\runner.json")) {throw 'No registered Home channel to repair'}
 Assert-HomeProtected $runtime
 Assert-HomeProtected "$runtime\runner.json"
 $existing=Get-Content -LiteralPath "$runtime\runner.json" -Raw | ConvertFrom-Json
 Assert-HomeSettings $existing $Server $Channel
 foreach ($file in 'Runner.ps1','Transport.ps1','Inventory.ps1','patchplan-windows-inventory.exe') {
  Assert-HomeProtected (Join-Path $runtime $file)
  if ((Get-FileHash -LiteralPath (Join-Path $runtime $file)).Hash -ne $payload.files.$file) {throw 'Installed runtime differs. Use a matching package or Upgrade.'}
 }
 $Access=if ($existing.profile -eq 'inventory') {'Inventory'} else {'Managed'}
} elseif (Test-Path -LiteralPath $runtime) {throw 'Existing channel. Use the local repair or upgrade option.'}
$opts=@{Channel=$Channel;Server=$Server;Profile='Inventory';DeferStart=$true;TlsPolicy=$TlsPolicy}
if ($Channel -eq 'winget') {
 if (!$Resume -and !$AcceptWinGetAgreements) {throw 'Review the WinGet agreements before accepting'}
 $opts.WinGetSystem=$true
 $opts.AcceptWinGetAgreements=$true
}
if ($EnrollmentSecret) {$opts.EnrollmentSecret=$EnrollmentSecret}
if (!$Resume -and $Access -ne 'Inventory') {
 if ((Read-Host "Managed allows patches at any time. Full adds bulk and Windows Update restarts. Type $Access") -ne $Access) {throw 'Cancelled'}
 $opts.Profile='Managed'
 if ($Access -eq 'Full') {$opts.AllowPatchAll=$true;$opts.AllowReboot=($Channel -eq 'windows-update')}
 if ($recover) {$opts.AllowPatchAll=$prior.allowPatchAll;$opts.AllowReboot=$prior.allowReboot}
}
$createdGuard=$false
if (!(Test-Path $guard)) {
 $freshGuard=$guard+'.new-'+[guid]::NewGuid().ToString('N')
 New-Item -ItemType Directory $freshGuard | Out-Null
 try {
 & icacls $freshGuard /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
 if ($LASTEXITCODE) {throw 'Cannot protect Guard'}
 foreach ($n in 'patchplan-guard.exe','manifest.json','approval.json','Configure-Guard.ps1','Uninstall-Runner.ps1','Windows-Deployment.ps1','Maint-Windows.ps1','ReleaseVerify.ps1') {Copy-Item -LiteralPath "$PSScriptRoot\$n" -Destination $freshGuard}
 [IO.File]::WriteAllText("$freshGuard\home.id",$pin.ToLowerInvariant(),[Text.Encoding]::ASCII)
 & icacls $freshGuard /setowner '*S-1-5-32-544' /T
 if ($LASTEXITCODE) {throw 'Cannot secure ownership'}
 Assert-HomeProtected $freshGuard
 [IO.Directory]::Move($freshGuard,$guard)
 $createdGuard=$true
 } finally {if (Test-Path -LiteralPath $freshGuard) {Remove-Item -LiteralPath $freshGuard -Recurse -Force}}
}
Assert-HomeProtected $guard
Assert-HomeProtected "$guard\home.id"
foreach ($nameToVerify in 'patchplan-guard.exe','Configure-Guard.ps1','manifest.json','approval.json','Uninstall-Runner.ps1','Windows-Deployment.ps1','Maint-Windows.ps1','ReleaseVerify.ps1') {
 $installedPath=Join-Path $guard $nameToVerify
 Assert-HomeProtected $installedPath
 if ((Get-FileHash -LiteralPath $installedPath).Hash -ne (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $nameToVerify)).Hash) {throw 'Installed Guard files differ from package'}
}
$task="Patchplan Home Agent - $name"
$priorPolicy=$null
$policyPath="$guard\$Channel.json"
if (!$Resume) {
 if ($clean -and (Test-Path -LiteralPath $policyPath)) {
  Assert-HomeProtected $policyPath
  $priorPolicy=Get-Content -LiteralPath $policyPath -Raw | ConvertFrom-Json
  $newPolicy=Get-HomeCleanPolicy (Get-Content -LiteralPath $policyPath -Raw | ConvertFrom-Json) $Access $Channel
  Write-HomePolicy $policyPath $newPolicy
 }
 try {& "$PSScriptRoot\Install-Runner.ps1" @opts}
 catch {
  # If registration has not been persisted, restore the previous local policy.
  if (!(Test-Path -LiteralPath "$runtime\runner.json") -and !(Test-Path -LiteralPath "$runtime\runner.json.new")) {
   if ($priorPolicy) {Write-HomePolicy $policyPath $priorPolicy}
   # Only this invocation's new, unused Guard can be removed. Never erase retained state.
   if ($createdGuard -and !(Test-Path -LiteralPath $runtime) -and !(Test-Path -LiteralPath $otherDir)) {Remove-Item -LiteralPath $guard -Recurse -Force}
  }
  throw
 }
} else {
 # A missing task after a successful enrollment can be recreated without a new code.
 $current=Get-HomeTask $task
 $wasEnabled=$current -and $current.Settings.Enabled
 if (!$current) {New-HomeDisabledTask $task $runtime $Channel}
 else {
  Assert-HomeTask $current $runtime $Channel
  if ($current.State -eq 'Running') {throw 'PPH_TASK_BUSY: Wait until the current run is idle.'}
  Disable-ScheduledTask -InputObject $current | Out-Null
  if ((Get-HomeTask $task -Required).State -eq 'Running') {throw 'PPH_TASK_BUSY: Wait until the current run is idle, then Repair again.'}
 }
 # The task is paused, so nothing starts after the locks are closed again.
 try {$held=Lock-HomeChannel $runtime}
 catch {if ($wasEnabled) {Enable-ScheduledTask -TaskName $task -TaskPath '\' | Out-Null};throw}
 try {if ($current) {Set-HomeTaskSettings $task}} finally {Close-HomeLocks $held.locks}  # K-04
}
Assert-HomeProtected $runtime
Assert-HomeProtected "$runtime\runner.json"
$actual=Get-Content -LiteralPath "$runtime\runner.json" -Raw | ConvertFrom-Json
Assert-HomeSettings $actual $Server $Channel
$current=Get-HomeTask $task -Required
Assert-HomeTask $current $runtime $Channel
if ($Resume -and $PSBoundParameters.ContainsKey('TlsPolicy')) {
 $actual | Add-Member -NotePropertyName tlsPolicy -NotePropertyValue $TlsPolicy -Force
 $actual | Add-Member -NotePropertyName tlsTransport -NotePropertyValue 'dotnet' -Force
 Write-HomePolicy "$runtime\runner.json" $actual
 Write-Host "Local TLS policy set to $TlsPolicy for this channel."
}
if ($Access -ne 'Inventory') {
 if (Test-Path -LiteralPath "$guard\$Channel.json") {
  # Existing Guard state is never recreated on repair.
  Assert-HomeProtected $policyPath
  $localPolicy=Get-Content -LiteralPath $policyPath -Raw | ConvertFrom-Json
  Assert-HomeGuardPolicy $actual $localPolicy $Channel $pin
  & "$guard\patchplan-guard.exe" $Channel integrity
  if ($LASTEXITCODE) {throw 'Existing Guard integrity failed'}
  & "$guard\patchplan-guard.exe" $Channel $actual.profile
  if ($LASTEXITCODE) {throw 'Existing Guard profile differs; local review required'}
 } else {
  if ($actual.profile -ceq 'restricted') {throw 'Missing Restricted policy; independent local review required.'}
  & "$guard\Configure-Guard.ps1" -Channel $Channel -Manifest "$guard\manifest.json" -StartUTC 0 -EndUTC 1440
 }
}
Enable-ScheduledTask -TaskName $task -TaskPath '\' | Out-Null
Start-ScheduledTask -TaskName $task -TaskPath '\'

} finally {Exit-HomeDeployment $deployment}
