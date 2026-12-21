#Requires -Version 5.1
# Local deployment authority only. Do not fetch or invoke from a Patchplan job.
[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High')]
param(
 [Parameter(Mandatory)][ValidateSet('windows-update','winget')][string]$Channel,
 [switch]$WinGetSystem,[switch]$FullRemoval
)
$ErrorActionPreference='Stop'
$installedGuard=Join-Path $env:ProgramFiles 'Patchplan Home Guard'
if ($PSScriptRoot -eq $installedGuard) {
 $mf=Join-Path $installedGuard 'manifest.json'
 foreach ($p in @($installedGuard,$mf,(Join-Path $installedGuard 'home.id'),$PSCommandPath,(Join-Path $installedGuard 'Windows-Deployment.ps1'))) {
  if ((Get-Item -LiteralPath $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Unsafe installed uninstaller path.'}
  $acl=Get-Acl -LiteralPath $p
  if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin 'S-1-5-18','S-1-5-32-544') {throw 'Unsafe uninstaller owner.'}
  foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin 'S-1-5-18','S-1-5-32-544') {throw 'Unsafe uninstaller ACL.'}}
 }
 $m=Get-Content -LiteralPath $mf -Raw | ConvertFrom-Json
 if ($m.profile -cne 'home' -or $m.target -cne 'windows-amd64' -or (Get-FileHash -LiteralPath $mf).Hash -ne (Get-Content -LiteralPath "$installedGuard\home.id") -or (Get-FileHash -LiteralPath $PSCommandPath).Hash -ne $m.files.'Uninstall-Runner.ps1' -or (Get-FileHash -LiteralPath "$installedGuard\Windows-Deployment.ps1").Hash -ne $m.files.'Windows-Deployment.ps1') {throw 'Local uninstaller release pin differs.'}
}
. "$PSScriptRoot\Windows-Deployment.ps1"
$deployment=Enter-HomeDeployment
try {
Set-StrictMode -Version 2
if ($WinGetSystem -and $Channel -ne 'winget') {throw 'WinGetSystem is for the winget channel.'}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$machine=$true
$base='C:\Program Files\PatchplanHomeTrust'
if ($machine) {
 if (-not [Environment]::Is64BitProcess -or -not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'Run elevated 64-bit PowerShell.'}
 $name=if ($Channel -eq 'windows-update') {'Windows Update'} else {'WinGet System'}
 $dir=Join-Path $env:ProgramFiles ('PatchplanHomeAgent - '+$name)
 $taskName='Patchplan Home Agent - '+$name
} else {
 if ($identity.IsSystem) {throw 'Run as the original WinGet user.'}
 $dir=Join-Path $env:LOCALAPPDATA 'PatchplanHomeAgent'
 $taskName='Patchplan Home Agent - WinGet - '+$identity.User.Value
}
function Send-HomeUninstallReceipt($Settings,[string]$Channel) {
 try {
  if (!$Settings -or $Settings.token -isnot [string] -or $Settings.token -cnotmatch '^[a-f0-9]{64}\z') {return $false}
  $origin=[uri]$Settings.url
  if (!$origin.IsAbsoluteUri -or $origin.Scheme -cne 'https' -or $origin.UserInfo -or $origin.Query -or $origin.Fragment -or $origin.AbsolutePath -ne '/') {return $false}
  $reply=Invoke-RestMethod -Uri ($origin.GetLeftPart([UriPartial]::Authority)+'/api/runner/uninstall') -Method Post `
    -Headers @{Authorization=('Bearer '+$Settings.token)} -ContentType 'application/json' `
    -Body (ConvertTo-Json -Compress -InputObject @{channel=$Channel}) -TimeoutSec 5 -MaximumRedirection 0 -UseBasicParsing -ErrorAction Stop
  return ($reply.ok -is [bool] -and $reply.ok)
 } catch {return $false}
}
function Assert-PlainPath([string]$Path) {
 $current=$Path
 while ($current) {
  if ((Test-Path -LiteralPath $current) -and ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {throw ('Reparse point: '+$current)}
  $current=Split-Path -Parent $current
 }
}
function Assert-NoReparseTree([string]$Path) {
 Assert-PlainPath $Path
 foreach ($item in Get-ChildItem -LiteralPath $Path -Force) {
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {throw ('Reparse point: '+$item.FullName)}
  if ($item.PSIsContainer) {Assert-NoReparseTree $item.FullName}
 }
}
# K36: the shared Guard may only be retired after BOTH dedicated channels are absent.
# Refuse a known archive conflict before removing the last channel; recheck under the
# same deployment mutex after channel removal. No uninstall script or manifest is deleted
# separately: the verified directory is moved intact, including replay history and pins.
function Test-HomeChannelPresent([string]$Name) {
 return ((Test-Path -LiteralPath (Join-Path $env:ProgramFiles ('PatchplanHomeAgent - '+$Name))) -or [bool](Get-HomeTask ('Patchplan Home Agent - '+$Name)))
}
function Assert-HomeRetirementReady([string]$GuardPath) {
 if (Test-Path -LiteralPath $GuardPath) {
  Assert-NoReparseTree $GuardPath
  Assert-HomeProtected $GuardPath
  if (Test-Path -LiteralPath ($GuardPath+'.retired')) {throw 'Existing protected archive requires review; no Guard archive was overwritten.'}
 }
}
function Complete-HomeRetirement([string]$GuardPath) {
 if ((Test-HomeChannelPresent 'Windows Update') -or (Test-HomeChannelPresent 'WinGet System')) {
  Write-Host 'Another channel is present. Shared Guard retained.'
  return
 }
 if (Test-Path -LiteralPath $GuardPath) {
  Assert-HomeRetirementReady $GuardPath
  [IO.Directory]::Move($GuardPath,($GuardPath+'.retired'))
  Write-Host 'Active release pins retired. Protected history retained for the next local installation.'
 }
}
function Disable-IdleTask([string]$Name) {
 $task=Get-HomeTask $Name
 if ($task) {
  if ($task.State -eq 'Running') {throw ('A task is running: '+$Name+'; retry when it is idle.')}
  if ($task.Settings.Enabled) {$script:disabledHomeTasks+= $Name;Disable-ScheduledTask -InputObject $task | Out-Null}
  if ((Get-HomeTask $Name -Required).State -eq 'Running') {throw 'Task became active; retry when idle.'}
 }
}
if (-not $PSCmdlet.ShouldProcess($dir,'Remove local Patchplan agent and enrollment credentials')) {return}
Assert-PlainPath $dir
if (Test-Path -LiteralPath $dir) {Assert-NoReparseTree $dir;if ($machine) {Assert-HomeProtected $dir}}
if ($machine -and $FullRemoval) {
 $other=if ($Channel -eq 'windows-update') {'WinGet System'} else {'Windows Update'}
 if (!(Test-HomeChannelPresent $other)) {Assert-HomeRetirementReady $installedGuard}
}
$script:disabledHomeTasks=@()
$committedRemoval=$false
$controller=$null
$runner=$null
$goJob=$null
$lastMachine=$false
$settings=$null
try {
 if ($machine -and (Test-Path -LiteralPath $base)) {
  Assert-PlainPath (Join-Path $base 'controller.lock')
  $controller=[IO.File]::Open((Join-Path $base 'controller.lock'),'OpenOrCreate','ReadWrite','None')
  $other=if ($Channel -eq 'windows-update') {'WinGet System'} else {'Windows Update'}
  $lastMachine=-not (Test-HomeChannelPresent $other)
  if ($lastMachine) {Disable-IdleTask 'Patchplan Home Local Release Check'}
 }
 if (Test-Path -LiteralPath $dir) {
  # 3.3.0 (H-05): removal works offline. Only an installation that may still be running stops
  # it; nothing is killed. Idle journals and the hold are kept as evidence (see below).
  $executorLock=Join-Path $dir 'executor.lock'
  if (Test-Path -LiteralPath $executorLock) {
   try {[IO.File]::Open($executorLock,'Open','Read','None').Dispose()} catch [IO.IOException] {throw 'An installation step may still be running. Wait until it finishes; never kill it.'}
  }
  try {$msi=[Threading.Mutex]::OpenExisting('Global\_MSIExecute');$msi.Dispose();throw 'A Windows Installer transaction is running. Retry when it has finished.'} catch [Threading.WaitHandleCannotBeOpenedException] {}
 }
 Disable-IdleTask $taskName
 if (Test-Path -LiteralPath $dir) {
  foreach ($leaf in 'runner.lock','go-job.lock') {
   $lockPath=Join-Path $dir $leaf
   if (!(Test-Path -LiteralPath $lockPath)) {
    [IO.File]::Open($lockPath,'CreateNew','Write','None').Dispose()
    $acl=Get-Acl -LiteralPath $lockPath;$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));Set-Acl -LiteralPath $lockPath -AclObject $acl
   }
   Assert-HomeProtected $lockPath
  }
  $runner=[IO.File]::Open((Join-Path $dir 'runner.lock'),'Open','ReadWrite','None')
  $goJob=[IO.File]::Open((Join-Path $dir 'go-job.lock'),'Open','ReadWrite','None')
  # Keep job evidence (journals, hold, rejected or quarantined results) in the retained Guard
  # directory before the agent directory is removed. The server keeps the job open until an
  # administrator reviews it there with fresh inventory.
  $evidence=@(Get-ChildItem -LiteralPath $dir -Force -File | Where-Object { $_.Name -cmatch '^(pending|pending-go|hold|diagnostic|last-result|last-result-go|last-result-ps)\.json$|^(rejected|quarantine)-[A-Za-z0-9-]+\.json$' })
  if ($evidence.Count -and $machine) {
   $guardDir=Join-Path $env:ProgramFiles 'Patchplan Home Guard'
   if (!(Test-Path -LiteralPath $guardDir)) {throw 'Job evidence exists but no protected Guard directory is available to keep it.'}
   Assert-HomeProtected $guardDir
   $keep=Join-Path $guardDir ('retained-'+($Channel -replace '[^a-z-]','')+'-'+[DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ'))
   Assert-PlainPath $keep
   New-Item -ItemType Directory -Path $keep -ErrorAction Stop | Out-Null
   foreach ($item in $evidence) {Move-Item -LiteralPath $item.FullName -Destination (Join-Path $keep $item.Name)}
   Write-Output ('Job evidence retained in '+$keep)
  }
  $config=Join-Path $dir 'runner.json'
  if (Test-Path -LiteralPath $config) {
   if ($machine) {Assert-HomeProtected $config}
   $settings=$null
   try {$settings=Get-Content -LiteralPath $config -Raw | ConvertFrom-Json -ErrorAction Stop} catch {Write-Warning 'Local credentials are unreadable. Removing only the selected dedicated channel.'}
   if ($settings -and $settings.PSObject.Properties['channel'] -and $settings.channel -cne $Channel) {throw 'Installed channel does not match the requested removal.'}
  }
  # Commit removal only after all checks and local runner locks succeed.
  $task=Get-HomeTask $taskName
  if ($task) {Unregister-ScheduledTask -InputObject $task -Confirm:$false}
  $committedRemoval=$true
  $goJob.Dispose();$goJob=$null
  $runner.Dispose();$runner=$null
  Remove-Item -LiteralPath $dir -Recurse -Force
 } else {
  $task=Get-HomeTask $taskName
  if ($task) {Unregister-ScheduledTask -InputObject $task -Confirm:$false}
  $committedRemoval=$true
 }
 if ($lastMachine) {
  $task=Get-HomeTask 'Patchplan Home Local Release Check'
  if ($task) {Unregister-ScheduledTask -InputObject $task -Confirm:$false}
  foreach ($name in 'native.json','last-check.json') {
   $path=Join-Path $base $name;Assert-PlainPath $path
   if (Test-Path -LiteralPath $path) {Remove-Item -LiteralPath $path -Force}
  }
 }
} finally {
 if ($goJob) {$goJob.Dispose()}
 if ($runner) {$runner.Dispose()}
 if ($controller) {$controller.Dispose()}
 if (!$committedRemoval) {
  foreach ($pausedName in $script:disabledHomeTasks) {Enable-ScheduledTask -TaskName $pausedName -TaskPath '\' | Out-Null}
 }
}
if ((Test-Path -LiteralPath $dir) -or (Get-HomeTask $taskName)) {throw 'Agent components remain.'}
Write-Output 'Local channel removed. Shared Guard and protected replay history retained.'
if (Send-HomeUninstallReceipt $settings $Channel) {
 Write-Output 'PPH_UNINSTALLED: server acknowledged local removal; old agent credential revoked.'
} else {
 Write-Warning 'PPH_UNINSTALL_UNCONFIRMED: local removal succeeded; server acknowledgement unavailable. Review the agent in Patchplan.'
}
$settings=$null
Write-Output 'Repeat for other installed channels.'

if ($machine -and $FullRemoval) {
 try {Complete-HomeRetirement $installedGuard}
 catch {throw ('Local channel removed, but Guard retirement did not complete. Local review required: '+$_.Exception.Message)}
}

} finally {Exit-HomeDeployment $deployment}
