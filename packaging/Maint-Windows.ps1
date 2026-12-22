#Requires -Version 5.1
#Requires -RunAsAdministrator
# Patchplan Home local maintenance (Windows), installed in C:\Program Files\Patchplan Home Guard.
# Local code only. Repair, Uninstall, HoldStatus, ReleaseHold and Status work offline: no server,
# no valid agent token, never a download of code. Upgrade downloads data only (signed index and
# package) and runs the package only after the installed Guard verified it against the local
# release trust store. The server can distribute releases but cannot establish trust.
#
#   & 'C:\Program Files\Patchplan Home Guard\Maint-Windows.ps1' -Operation Status
#   ... -Operation Repair      -Channel windows-update|winget
#   ... -Operation Uninstall   -Channel ... [-Full] [-Confirm REMOVE|FULL]
#   ... -Operation Verify      -Zip <file>
#   ... -Operation Upgrade     (-Zip <file> | -Download) -Channel ... [-Confirm UPGRADE]
#   ... -Operation HoldStatus  -Channel ...
#   ... -Operation ReleaseHold -Channel ... -HoldCode CODE [-PackageStateRepaired] [-Confirm "RELEASE CODE"]
#   ... -Operation TrustRotate -Statement <rotation.json> -Signature <rotation.sig> [-Confirm "ROTATE <n>"]
#   ... -Operation TrustAddLocal -Key <base64 public key> [-Confirm <key id>]
#   ... -Operation RecoverUpgrade   (after a crash during an upgrade or rollback: restores the recorded backup)
#   ... -Operation Rollback [-Confirm ROLLBACK]   (one step back to the kept, locally verified previous release)
[CmdletBinding()]
param(
 [Parameter(Mandatory)][ValidateSet('Menu','Status','Repair','Uninstall','Verify','Upgrade','HoldStatus','ReleaseHold','TrustRotate','TrustAddLocal','RecoverUpgrade','Rollback')][string]$Operation,
 [ValidateSet('windows-update','winget')][string]$Channel='windows-update',
 [switch]$Full,[string]$Zip,[switch]$Download,[string]$HoldCode,[switch]$PackageStateRepaired,[string]$Confirm,
 [string]$Statement,[string]$Signature,[string]$Key
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
if (![Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -or $env:ProgramFiles -ne 'C:\Program Files') {throw 'Use elevated 64-bit PowerShell on x64 Windows.'}
$guard='C:\Program Files\Patchplan Home Guard'
if ($PSScriptRoot -ne $guard) {throw 'Run the installed maintenance tool from the Guard directory.'}

# --- H-11: recovery of an interrupted upgrade ---------------------------------------------------
# Runs before self-verification, because after a crash the installed files may belong to either
# release. It restores only backup files whose SHA-256 the upgrade recorded, only to paths in the
# Guard directory or the two agent directories, and changes nothing else.
# BEGIN HOME RECOVERY
# Restores the backup that an interrupted upgrade or rollback recorded. The same text is part of
# Windows-Deployment.ps1 (verified package, Setup.ps1 -Upgrade/-Resume) and Maint-Windows.ps1
# (installed tool), because after a crash the installed files may belong to either release and
# a first migration may not have installed the tool yet. The caller holds the deployment mutex.
function Restore-HomeUpgrade([string]$Root,[string[]]$RuntimeRoots,[scriptblock]$Approve) {
 $marker=Join-Path $Root 'upgrade-transaction.json'
 if (!(Test-Path -LiteralPath $marker)) {return $false}
 $data=[IO.File]::ReadAllText($marker) | ConvertFrom-Json
 $tx=[string]$data.backup
 if ($data.schema -ne 1 -or $data.phase -cne 'replacing' -or (Split-Path -Parent $tx) -ne $Root -or (Split-Path -Leaf $tx) -cnotmatch '^upgrade-backup-[0-9TZ]+(-[a-f0-9]{8})?$') {throw 'PPH_UPGRADE: unexpected upgrade marker; local review required.'}
 if (!(Test-Path -LiteralPath $tx)) {throw 'PPH_UPGRADE: the recorded backup is missing; local review required. Nothing was changed.'}
 if ((Get-Item -LiteralPath $tx -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'PPH_UPGRADE: unsafe upgrade backup.'}
 $doc=[IO.File]::ReadAllText((Join-Path $tx 'backup.json')) | ConvertFrom-Json
 $plan=@()
 foreach ($r in @($doc.files)) {
  $path=[string]$r.path
  if ((Split-Path -Parent $path) -notin (@($Root)+$RuntimeRoots)) {throw "PPH_UPGRADE: unexpected path in upgrade backup: $path"}
  if ($r.existed) {
   if ([string]$r.blob -cnotmatch '^[0-9]{3}\.bin$') {throw 'PPH_UPGRADE: invalid backup record.'}
   $blob=Join-Path $tx ([string]$r.blob)
   if ((Get-FileHash -LiteralPath $blob -Algorithm SHA256).Hash -ne [string]$r.sha256) {throw "PPH_UPGRADE: upgrade backup changed: $path"}
   $plan+=@{path=$path;bytes=[IO.File]::ReadAllBytes($blob);hash=[string]$r.sha256}
  } else {$plan+=@{path=$path;bytes=$null;hash=$null}}
 }
 if ($Approve) {& $Approve $doc}
 foreach ($item in $plan) {
  $leaf=Split-Path -Leaf $item.path
  # Temporary files of this item that a power loss left behind (own names only).
  foreach ($old in @(Get-ChildItem -LiteralPath (Split-Path -Parent $item.path) -File -Force -ErrorAction SilentlyContinue |
     Where-Object {$_.Name -cmatch ('^'+[regex]::Escape($leaf)+'\.(home-new|home-recover|home-rollback|new)-[a-f0-9]{32}(\.bak)?$')})) {Remove-Item -LiteralPath $old.FullName -Force}
  if ($null -eq $item.bytes) {if (Test-Path -LiteralPath $item.path) {Remove-Item -LiteralPath $item.path -Force}; continue}
  if ((Test-Path -LiteralPath $item.path) -and (Get-FileHash -LiteralPath $item.path -Algorithm SHA256).Hash -eq $item.hash) {continue}
  $tmp=$item.path+'.home-recover-'+[guid]::NewGuid().ToString('N')
  try {
   $stream=[IO.File]::Open($tmp,'CreateNew','Write','None')
   try {$stream.Write($item.bytes,0,$item.bytes.Length);$stream.Flush($true)} finally {$stream.Dispose()}
   if (Test-Path -LiteralPath $item.path) {[IO.File]::Replace($tmp,$item.path,($tmp+'.bak'));Remove-Item -LiteralPath ($tmp+'.bak') -Force} else {[IO.File]::Move($tmp,$item.path)}
  } finally {Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue}
  if ((Get-FileHash -LiteralPath $item.path -Algorithm SHA256).Hash -ne $item.hash) {throw "PPH_UPGRADE: restored file differs: $($item.path)"}
 }
 Remove-Item -LiteralPath $marker -Force
 Remove-Item -LiteralPath $tx -Recurse -Force
 Write-Host "PPH_UPGRADE: interrupted $($doc.operation) to $($doc.to) rolled back to $($doc.from)."
 return $true
}
# Finishes an archive step that a power loss or an error interrupted: a closed upgrade whose
# result is the installed release ($Pin) left its complete backup under its working name.
# That is the previous release. The caller holds the deployment mutex; $Check tests protection.
function Complete-HomeRollbackCopy([string]$Root,[string]$Pin,[scriptblock]$Check) {
 if (Test-Path -LiteralPath (Join-Path $Root 'upgrade-transaction.json')) {return $false}
 $found=$null
 foreach ($dir in @(Get-ChildItem -LiteralPath $Root -Directory -Force | Where-Object {$_.Name -cmatch '^upgrade-backup-[0-9TZ]+(-[a-f0-9]{8})?$'} | Sort-Object Name)) {
  if ($Check) {& $Check $dir.FullName}
  $json=Join-Path $dir.FullName 'backup.json'
  if (!(Test-Path -LiteralPath $json)) {continue}
  try {$doc=[IO.File]::ReadAllText($json) | ConvertFrom-Json} catch {continue}
  if ($doc.schema -ne 1 -or [string]$doc.operation -cne 'upgrade' -or ([string]$doc.toPin).ToLowerInvariant() -cne $Pin.ToLowerInvariant()) {continue}
  $whole=$true
  foreach ($r in @($doc.files)) {
   if ($r.existed) {$blob=Join-Path $dir.FullName ([string]$r.blob);if (!(Test-Path -LiteralPath $blob) -or (Get-FileHash -LiteralPath $blob -Algorithm SHA256).Hash -ne [string]$r.sha256) {$whole=$false}}
  }
  if ($whole) {$found=$dir.FullName}
 }
 if (!$found) {return $false}
 $previous=Join-Path $Root 'previous-release'
 if (Test-Path -LiteralPath $previous) {Remove-Item -LiteralPath $previous -Recurse -Force}
 [IO.Directory]::Move($found,$previous)
 Write-Host 'PPH_UPGRADE: the previous release was kept for rollback; an interruption had left that step open.'
 return $true
}
# END HOME RECOVERY
$upgradeMarker=Join-Path $guard 'upgrade-transaction.json'
if ($Operation -eq 'RecoverUpgrade') {
 # The marker also exists while an upgrade or rollback is still running. The deployment mutex
 # (same name as Enter-HomeDeployment, which cannot be loaded here) proves that none is.
 $mutex=[Threading.Mutex]::new($false,'Global\PatchplanHomeDeployment')
 $owned=$false
 try {
  try {$owned=$mutex.WaitOne(0)} catch [Threading.AbandonedMutexException] {$owned=$true}
  if (!$owned) {throw 'PPH_DEPLOY_BUSY: Another local Home installation, upgrade or removal is running. Nothing was changed.'}
  $roots=@((Join-Path $env:ProgramFiles 'PatchplanHomeAgent - Windows Update'),(Join-Path $env:ProgramFiles 'PatchplanHomeAgent - WinGet System'))
  $locks=@()
  try {
   # The agent files are in use while a cycle runs. Hold both channel locks for the restore.
   foreach ($dir in $roots) {foreach ($lock in 'runner.lock','go-job.lock') {
    $path=Join-Path $dir $lock
    if (!(Test-Path -LiteralPath $path)) {continue}
    $deadline=[DateTime]::UtcNow.AddMinutes(3);$handle=$null
    while (!$handle) {
     try {$handle=[IO.File]::Open($path,'Open','ReadWrite','None')}
     catch [IO.IOException] {
      if ([DateTime]::UtcNow -ge $deadline) {throw 'PPH_TASK_BUSY: The agent is running a cycle or a package operation. Never kill it; run the same command again when it is idle.'}
      Start-Sleep -Milliseconds 500
     }
    }
    $locks+=$handle
   }}
   $done=Restore-HomeUpgrade $guard $roots {param($doc)
    if ($Confirm) {if ($Confirm -cne 'RECOVER') {throw "Confirmation does not match 'RECOVER'; no changes made."}}
    elseif ((Read-Host "Type RECOVER to restore release $($doc.from) from the recorded backup") -cne 'RECOVER') {throw 'Not confirmed; no changes made.'}
   }
  } finally {foreach ($l in $locks) {$l.Dispose()}}
 } finally {if ($owned) {$mutex.ReleaseMutex()};$mutex.Dispose()}
 if ($done) {Write-Host 'Run -Operation Repair for each installed channel.'} else {Write-Host 'No interrupted upgrade.'}
 return
}
if (Test-Path -LiteralPath $upgradeMarker) {throw 'An upgrade was interrupted. Run this tool with -Operation RecoverUpgrade first.'}

# --- self-verification against the locally pinned release -----------------------------------
function Assert-Private([string]$Path) {
 $current=$Path
 while ($current) {
  if ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {throw "Unsafe path: $current"}
  $current=Split-Path -Parent $current
 }
 $acl=Get-Acl -LiteralPath $Path
 if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin 'S-1-5-18','S-1-5-32-544') {throw "Unsafe owner: $Path"}
 foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
  if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin 'S-1-5-18','S-1-5-32-544') {throw "Unsafe permissions: $Path"}
 }
}
$manifestFile=Join-Path $guard 'manifest.json'
foreach ($p in @($guard,$manifestFile,(Join-Path $guard 'home.id'))) {Assert-Private $p}
if ((Get-FileHash -LiteralPath $manifestFile).Hash -ne (Get-Content -LiteralPath (Join-Path $guard 'home.id')).Trim()) {throw 'Local release pin differs; local review required.'}
$manifest=Get-Content -LiteralPath $manifestFile -Raw | ConvertFrom-Json
if ($manifest.profile -cne 'home' -or $manifest.target -cne 'windows-amd64') {throw 'Wrong installed Home release.'}
foreach ($file in 'Maint-Windows.ps1','ReleaseVerify.ps1','Windows-Deployment.ps1','Uninstall-Runner.ps1','Configure-Guard.ps1','patchplan-guard.exe') {
 $path=Join-Path $guard $file
 Assert-Private $path
 if (!$manifest.files.PSObject.Properties[$file] -or (Get-FileHash -LiteralPath $path).Hash -ne $manifest.files.$file) {throw "Installed maintenance file differs from the approved release: $file"}
}
. (Join-Path $guard 'Windows-Deployment.ps1')
. (Join-Path $guard 'ReleaseVerify.ps1')

function Confirm-Local([string]$Prompt,[string]$Expected) {
 if ($Confirm) {if ($Confirm -cne $Expected) {throw "Confirmation does not match '$Expected'; no changes made."};return}
 if ((Read-Host $Prompt) -cne $Expected) {throw 'Not confirmed; no changes made.'}
}
$name=if ($Channel -eq 'winget') {'WinGet System'} else {'Windows Update'}
$runtime=Join-Path $env:ProgramFiles ('PatchplanHomeAgent - '+$name)
$task='Patchplan Home Agent - '+$name

function Get-MaintenanceState {
 # The installed Go engine applies its own journal and activity rules (0 safe, 3 active, 4 busy, 5 unreadable).
 $exe=Join-Path $runtime 'patchplan-windows-inventory.exe'
 if (!(Test-Path -LiteralPath $exe)) {return @{code=0;info=$null}}
 Assert-Private $exe
 if ((Get-FileHash -LiteralPath $exe).Hash -ne $manifest.files.'patchplan-windows-inventory.exe') {throw 'Installed agent helper differs from the approved release.'}
 $out=& $exe --maintenance-check $runtime
 $code=$LASTEXITCODE
 $info=$null
 try {$info=($out | Select-Object -Last 1) | ConvertFrom-Json} catch {}
 return @{code=$code;info=$info}
}
function Assert-NoActiveMutation {
 $state=Get-MaintenanceState
 if ($state.code -eq 3 -and $state.info -and $state.info.PSObject.Properties['restartPending']) {throw "A requested restart may still happen. Restart the host, or run -Operation ReleaseHold when it was not carried out. No changes made."}
 if ($state.code -eq 3) {throw ("An installation may still be running ({0}). Wait until it finishes; never kill it. No changes made." -f $(if ($state.info -and $state.info.PSObject.Properties['reason']) {$state.info.reason} else {'no reason reported'}))}
 if ($state.code -eq 4) {throw 'The agent is running a cycle. Retry in a minute.'}
 if ($state.code -eq 5) {throw 'The local job journal or hold is unreadable; local administrator review required. Nothing was removed.'}
 if ($state.code -ne 0) {throw "Maintenance check failed (exit $($state.code))."}
}

function Invoke-Status {
 Write-Host "Installed Home package release $($manifest.version); maintenance tool verified."
 foreach ($k in @(Get-PatchplanTrustKeys)) {Write-Host "Trusted release key $($k.id) ($($k.source))"}
 $guardVersion=& (Join-Path $guard 'patchplan-guard.exe') version
 Write-Host "Guard: $guardVersion"
 # Persistent answer to: can this host go back? (read only)
 $keptFile=Join-Path $guard 'previous-release\backup.json'
 $kept=if (Test-Path -LiteralPath $keptFile) {[IO.File]::ReadAllText($keptFile) | ConvertFrom-Json} else {$null}
 $waiting=@(Get-ChildItem -LiteralPath $guard -Directory -Force | Where-Object {$_.Name -cmatch '^upgrade-backup-[0-9TZ]+(-[a-f0-9]{8})?$'}).Count
 if ($kept -and ([string]$kept.toPin).ToLowerInvariant() -ceq (Get-FileHash -LiteralPath $manifestFile).Hash.ToLowerInvariant()) {Write-Host "Rollback: release $($kept.from) is kept"}
 elseif ($waiting) {Write-Host 'Rollback: PPH_ROLLBACK_UNAVAILABLE - the copy of the previous release is not in place. Run -Operation Repair.'}
 else {Write-Host 'Rollback: no previous release is kept on this host'}
 if (Test-Path -LiteralPath $runtime) {
  $state=Get-MaintenanceState
  Write-Host ("Channel {0}: maintenance check exit {1} {2}" -f $Channel,$state.code,($state.info | ConvertTo-Json -Compress))
  Invoke-HoldStatus
  $t=Get-HomeTask $task
  Write-Host ('Scheduled task: '+$(if ($t) {$t.State} else {'Missing'}))
  if (Test-Path -LiteralPath "$runtime\runner.json") {
   Assert-HomeProtected "$runtime\runner.json"
   $settings=Get-Content -LiteralPath "$runtime\runner.json" -Raw | ConvertFrom-Json
   Assert-HomeSettings $settings ([uri]$settings.url) $Channel
   Write-Host "Local profile: $($settings.profile)"
   foreach ($flag in 'allowPatch','allowPatchAll','allowReboot') {Write-Host ($flag+': '+$settings.$flag)}
  }
  if ($t -and !(Test-HomeTaskSettings $t)) {Write-Warning 'The scheduled task still has an execution time limit from an older release; run -Operation Repair when the channel is idle.'}
 } else {Write-Host "Channel $Channel is not installed."}
}

function Invoke-Repair {
 # Offline: verifies the installed files, settings, task and Guard policy, then re-enables the task.
 if (!(Test-Path -LiteralPath "$runtime\runner.json")) {throw 'No registered Home channel to repair.'}
 Assert-HomeProtected $runtime
 Assert-HomeProtected "$runtime\runner.json"
 $settings=Get-Content -LiteralPath "$runtime\runner.json" -Raw | ConvertFrom-Json
 Assert-HomeSettings $settings ([uri]$settings.url) $Channel
 foreach ($file in 'Runner.ps1','Transport.ps1','Inventory.ps1','patchplan-windows-inventory.exe') {
  Assert-HomeProtected (Join-Path $runtime $file)
  if ((Get-FileHash -LiteralPath (Join-Path $runtime $file)).Hash -ne $manifest.files.$file) {throw "Installed runtime differs from the approved release: $file"}
 }
 Assert-NoActiveMutation
 $deployment=Enter-HomeDeployment
 try {
  [void](Complete-HomeRollbackCopy $guard (Get-FileHash -LiteralPath $manifestFile).Hash {param($p) Assert-Private $p})
  $current=Get-HomeTask $task
  if (!$current) {New-HomeDisabledTask $task $runtime $Channel}
  else {
   Assert-HomeTask $current $runtime $Channel
   if ($current.State -eq 'Running') {throw 'PPH_TASK_BUSY: Wait until the current run is idle.'}
   Disable-ScheduledTask -InputObject $current | Out-Null
   Set-HomeTaskSettings $task  # K-04: no execution time limit
  }
  if ($settings.profile -ne 'inventory') {
   $policyPath="$guard\$Channel.json"
   if (Test-Path -LiteralPath $policyPath) {
    Assert-HomeProtected $policyPath
    $pin=(Get-FileHash -LiteralPath $manifestFile).Hash
    Assert-HomeGuardPolicy $settings (Get-Content -LiteralPath $policyPath -Raw | ConvertFrom-Json) $Channel $pin
    & "$guard\patchplan-guard.exe" $Channel integrity
    if ($LASTEXITCODE) {throw 'Existing Guard integrity failed.'}
    & "$guard\patchplan-guard.exe" $Channel $settings.profile
    if ($LASTEXITCODE) {throw 'Existing Guard profile differs; local review required.'}
   } else {
    if ($settings.profile -ceq 'restricted') {throw 'Missing Restricted policy; independent local review required.'}
    & "$guard\Configure-Guard.ps1" -Channel $Channel -Manifest $manifestFile -StartUTC 0 -EndUTC 1440
   }
  }
  Enable-ScheduledTask -TaskName $task -TaskPath '\' | Out-Null
 } finally {Exit-HomeDeployment $deployment}
 Write-Host 'Home repair completed offline. Verify the next contact in Patchplan.'
}

function Invoke-Uninstall {
 if ($Full) {Confirm-Local 'Type FULL to remove this channel and retire Guard if no channel remains' 'FULL'}
 else {Confirm-Local 'Type REMOVE to remove this channel and its credentials' 'REMOVE'}
 Assert-NoActiveMutation
 & (Join-Path $guard 'Uninstall-Runner.ps1') -Channel $Channel -WinGetSystem:($Channel -eq 'winget') -FullRemoval:$Full -Confirm:$false
}

function Get-HoldField($Hold,[string]$Name) {if ($Hold.PSObject.Properties[$Name]) {return $Hold.$Name} else {return ''}}
function Invoke-HoldStatus {
 $path=Join-Path $runtime 'hold.json'
 if (!(Test-Path -LiteralPath $path)) {Write-Host 'No local mutation hold.';return}
 Assert-Private $path
 $hold=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
 $since=Get-HoldField $hold 'since'
 $when=if ($since -is [long] -or $since -is [int]) {[DateTimeOffset]::FromUnixTimeMilliseconds([long]$since).ToString('o')} else {'unknown'}
 Write-Host ("Local mutation hold: {0} (job {1}, since {2}): {3}" -f (Get-HoldField $hold 'code'),(Get-HoldField $hold 'job'),$when,(Get-HoldField $hold 'detail'))
}

# 0: a waiting restart was cancelled, 1116: none was waiting.
function Stop-WaitingRestart {
 $ErrorActionPreference='Continue'
 $null=& "$env:SystemRoot\System32\shutdown.exe" /a 2>&1
 return $LASTEXITCODE
}

function Invoke-ReleaseHold {
 $path=Join-Path $runtime 'hold.json'
 if (!(Test-Path -LiteralPath $path)) {Write-Host 'No local mutation hold is present.';return}
 Assert-Private $path
 $hold=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
 $code=[string](Get-HoldField $hold 'code')
 if ($HoldCode -cnotmatch '^[A-Z_]{1,60}$' -or $HoldCode -cne $code) {throw "Confirm the current hold code: $code."}
 # A restart that was not observed keeps the host busy until it is decided here: cancel what may
 # still be waiting. Every other activity is refused as usual.
 $restart=$code -ceq 'RESTART_NOT_OBSERVED'
 $state=Get-MaintenanceState
 if (!($restart -and $state.code -eq 3 -and $state.info -and $state.info.PSObject.Properties['restartPending'] -and $state.info.journal -ceq 'none')) {Assert-NoActiveMutation}
 $installer=New-Object -ComObject Microsoft.Update.Installer
 if ($installer.IsBusy) {throw 'Windows Update is installing. Wait until it has finished; do not stop it.'}
 if ((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -and !$PackageStateRepaired) {
  throw 'Windows reports pending servicing work. Restart or verify the update state, then run again with -PackageStateRepaired.'
 }
 Confirm-Local "Type RELEASE $HoldCode to lift the local mutation hold" ("RELEASE "+$HoldCode)
 if ($restart) {
  $exit=Stop-WaitingRestart
  if ($exit -notin 0,1116) {throw "The waiting restart could not be cancelled (shutdown.exe exit $exit). Restart the host instead; the hold remains."}
 }
 $archive=Join-Path $runtime ('hold-released-'+[DateTime]::UtcNow.Ticks+'.json')
 [IO.File]::Move($path,$archive)
 Write-Host "Local mutation hold $HoldCode released by the local administrator. Record kept in $(Split-Path -Leaf $archive)."
}

function Get-StagedRelease([string]$Archive,[string]$Holder) {
 $item=Get-Item -LiteralPath $Archive
 if ($item.PSIsContainer -or $item.Length -le 0 -or $item.Length -gt 268435456) {throw 'Package must be a regular file up to 256 MiB.'}
 return (Expand-PatchplanZip $Archive (Join-Path $Holder 'release'))
}
function New-PrivateStage {
 $holder=Join-Path $env:ProgramFiles ('PatchplanHomeStage-'+[guid]::NewGuid().ToString('N'))
 New-Item -ItemType Directory -Path $holder | Out-Null
 & icacls.exe $holder /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
 if ($LASTEXITCODE) {Remove-Item -LiteralPath $holder -Recurse -Force;throw 'Cannot secure staging directory.'}
 return $holder
}
function Invoke-GuardVerify([string]$Stage,[string]$Mode) {
 $out=& (Join-Path $guard 'patchplan-guard.exe') release-verify $Stage $Mode $manifest.version
 $code=$LASTEXITCODE
 $meaning=@{31='no valid local release trust store';32='invalid release manifest';33='signature not from a locally trusted key';34='release is for another platform';35='files differ from the signed release';36='not newer than the installed release';37='unsafe staging directory';30='usage'}
 if ($code -ne 0) {throw ('Release rejected by the installed Guard: '+$(if ($meaning.ContainsKey($code)) {$meaning[$code]} else {"exit $code"})+'. Nothing was executed.')}
 return (($out | Select-Object -Last 1) | ConvertFrom-Json)
}
function Get-SignedDownload([string]$Holder) {
 if (!(Test-Path -LiteralPath "$runtime\runner.json")) {throw 'Download uses the installed channel credentials; this channel is not installed.'}
 Assert-HomeProtected "$runtime\runner.json"
 $settings=Get-Content -LiteralPath "$runtime\runner.json" -Raw | ConvertFrom-Json
 Assert-HomeSettings $settings ([uri]$settings.url) $Channel
 $origin=([uri]$settings.url).GetLeftPart([UriPartial]::Authority)
 . (Join-Path $runtime 'Transport.ps1')
 $indexFile=Join-Path $Holder 'index.json';$sigFile=Join-Path $Holder 'index.sig';$zipFile=Join-Path $Holder 'package.zip'
 foreach ($pair in @(@('/install/release-index.json',$indexFile),@('/install/release-index.sig',$sigFile))) {
  $uri=$origin+$pair[0];$out=$pair[1]
  Invoke-HomeTls -Download -Send {param($tlsOptions);Invoke-WebRequest @tlsOptions -DisableKeepAlive -UseBasicParsing -Uri $uri -MaximumRedirection 0 -TimeoutSec 60 -OutFile $out -ErrorAction Stop}
 }
 $raw=[IO.File]::ReadAllBytes($indexFile)
 if ($raw.Length -gt 262144) {throw 'Release index too large.'}
 $index=[Text.Encoding]::ASCII.GetString($raw) | ConvertFrom-Json
 $key=@(Get-PatchplanTrustKeys | Where-Object { $_.id -ceq [string]$index.keyId })
 if (!$key.Count) {throw 'The server offers a release signed by a key this host does not trust. Nothing was downloaded.'}
 $public=ConvertFrom-PatchplanPublicKey $key[0].publicKey
 $sig=[IO.File]::ReadAllText($sigFile,[Text.Encoding]::ASCII).TrimEnd("`n")
 if ($sig -cnotmatch '^[A-Za-z0-9+/]{86}==\z' -or $index.schema -cne 'patchplan-home-release-index-v1' -or $index.product -cne 'patchplan-home' -or $index.edition -cne 'home' -or
     -not (Test-PatchplanEd25519 $public $raw ([Convert]::FromBase64String($sig)))) {throw 'The release index signature is invalid.'}
 # K-06: exact index fields, sorted unique entries (also case-insensitively) and every required artifact.
 $fields=@($index.PSObject.Properties.Name | Sort-Object)
 if (($fields -join ',') -cne 'edition,files,keyId,product,schema,version' -or $index.files -isnot [array] -or $index.files.Count -lt 1 -or $index.files.Count -gt 64) {throw 'Invalid release index fields.'}
 $seen=@{};$previous=''
 foreach ($f in $index.files) {
  if ((@($f.PSObject.Properties.Name | Sort-Object) -join ',') -cne 'name,sha256,size' -or [string]$f.name -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z' -or
      $seen.ContainsKey(([string]$f.name).ToLowerInvariant()) -or [string]::CompareOrdinal([string]$f.name,$previous) -le 0 -or
      ($f.size -isnot [int] -and $f.size -isnot [long]) -or $f.size -le 0 -or $f.size -gt 268435456 -or [string]$f.sha256 -cnotmatch '^[a-f0-9]{64}\z') {throw 'Duplicate, unsorted or invalid release index entry.'}
  $seen[([string]$f.name).ToLowerInvariant()]=$true;$previous=[string]$f.name
 }
 $missing=@(Get-PatchplanExpectedDistributed ([string]$index.version) | Where-Object { -not $seen.ContainsKey($_.ToLowerInvariant()) })
 if ($missing.Count) {throw ('The signed release index lacks required files: '+($missing -join ', '))}
 $name="patchplan-home-$($index.version)-windows-amd64.zip"
 $entry=@($index.files | Where-Object { $_.name -ceq $name })
 if ($entry.Count -ne 1) {throw 'The signed index has no package for this host.'}
 $token=$settings.token
 $uri=$origin+"/install/package/$Channel/$name"
 Invoke-HomeTls -Download -Send {param($tlsOptions);Invoke-WebRequest @tlsOptions -DisableKeepAlive -UseBasicParsing -Uri $uri -Headers @{Authorization="Bearer $token"} -MaximumRedirection 0 -TimeoutSec 120 -OutFile $zipFile -ErrorAction Stop}
 Remove-Variable token
 if ((Get-Item -LiteralPath $zipFile).Length -ne $entry[0].size -or (Get-FileHash -LiteralPath $zipFile).Hash.ToLowerInvariant() -cne $entry[0].sha256) {throw 'Downloaded package differs from the signed index.'}
 return $zipFile
}

function Invoke-VerifyOrUpgrade([switch]$Install) {
 if (!$Install -and !$Zip) {throw 'Verify needs -Zip.'}
 if ($Install -and !$Zip -and !$Download) {throw 'Upgrade needs -Zip or -Download.'}
 $holder=New-PrivateStage
 try {
  $archive=if ($Zip) {$Zip} else {Get-SignedDownload $holder}
  $stage=Get-StagedRelease $archive $holder
  if ($Install) {$info=Invoke-GuardVerify $stage 'upgrade'}
  else {
   # Verify accepts a newer release or the installed one; it never executes anything.
   try {$info=Invoke-GuardVerify $stage 'upgrade'} catch {$info=Invoke-GuardVerify $stage 'repair'}
  }
  Write-Host ("Verified release {0} for {1}, signed by trusted key {2}." -f $info.version,$info.target,$info.keyId)
  if (!$Install) {return}
  Confirm-Local "Type UPGRADE to install release $($info.version)" 'UPGRADE'
  Assert-NoActiveMutation
  $settings=Get-Content -LiteralPath "$runtime\runner.json" -Raw | ConvertFrom-Json
  & (Join-Path $stage 'Setup.ps1') -Server ([uri]$settings.url) -Channel $Channel -Upgrade
 } finally {Remove-Item -LiteralPath $holder -Recurse -Force -ErrorAction SilentlyContinue}
}

function Write-TrustStore([string]$Json) {
 $path=Join-Path $script:PPReleaseTrustDir 'release-keys.json'
 $null=Get-PatchplanTrustKeys  # existing store must be valid and protected
 $tmp=$path+'.new-'+[guid]::NewGuid().ToString('N')
 try {
  [IO.File]::WriteAllText($tmp,$Json,[Text.Encoding]::ASCII)
  [IO.File]::Replace($tmp,$path,($tmp+'.bak'))
  Remove-Item -LiteralPath ($tmp+'.bak') -Force -ErrorAction SilentlyContinue
 } finally {Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue}
 $null=Get-PatchplanTrustKeys
}
function Invoke-TrustRotate {
 # Rotation needs a statement signed by a key this host already trusts (Guard verifies it).
 if (!$Statement -or !$Signature) {throw 'TrustRotate needs -Statement and -Signature.'}
 $out=& (Join-Path $guard 'patchplan-guard.exe') rotation-verify $Statement $Signature
 if ($LASTEXITCODE) {throw "Guard rejected the rotation statement (exit $LASTEXITCODE)."}
 $json=($out | Select-Object -Last 1)
 $next=$json | ConvertFrom-Json
 Write-Host ("Rotation to sequence {0}: keys {1}" -f $next.sequence,(@($next.keys | ForEach-Object { $_.id }) -join ', '))
 Confirm-Local ("Type ROTATE {0} to apply" -f $next.sequence) ("ROTATE "+$next.sequence)
 Write-TrustStore $json
 Write-Host 'PPH_TRUST: rotation applied.'
}
function Invoke-TrustAddLocal {
 $bytes=ConvertFrom-PatchplanPublicKey $Key
 $id=Get-PatchplanKeyId $bytes
 $path=Join-Path $script:PPReleaseTrustDir 'release-keys.json'
 $keys=@(Get-PatchplanTrustKeys)
 if (!$keys.Count) {throw 'No release trust store on this host; install with the verified launcher.'}
 if (@($keys | Where-Object { $_.id -ceq $id }).Count) {throw 'Key already trusted.'}
 if ($keys.Count -ge 8) {throw 'Trust store is full; remove a key with a signed rotation first.'}
 Write-Host "Adding release key $id - compare it with the independently published trust sheet."
 Confirm-Local 'Type the key ID to trust it' $id
 $store=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
 $entries=@($store.keys | ForEach-Object { '{"added":'+[long]$_.added+',"id":"'+$_.id+'","publicKey":"'+$_.publicKey+'","source":"'+$_.source+'"}' })
 $entries+='{"added":'+[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()+',"id":"'+$id+'","publicKey":"'+$Key+'","source":"local"}'
 Write-TrustStore ('{"keys":['+($entries -join ',')+'],"schema":"patchplan-home-trust-v1","sequence":'+([long]$store.sequence+1)+'}')
 Write-Host 'PPH_TRUST: local key added.'
}

# --- H-11: rollback to the locally verified previous release ------------------------------------
# The last successful upgrade kept its backup as previous-release (backup.json, same format as
# the upgrade transaction). Rollback restores it only when every kept file matches the previous
# approved release, the Guard policies differ from the current ones in the release pin only (a
# rollback never changes local permissions), both channels are idle, and the kept release already
# had the local maintenance tool (no return to an unsigned pre-3.3.0 release). It writes the same
# transaction marker as an upgrade, so a crash is recovered with -Operation RecoverUpgrade.
# One step only: the kept release is consumed.
function Get-Sha256Hex([byte[]]$Bytes) {
 $h=[Security.Cryptography.SHA256]::Create()
 try {return ([BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()} finally {$h.Dispose()}
}
function Invoke-Rollback {
 $deployment=Enter-HomeDeployment
 try {[void](Complete-HomeRollbackCopy $guard (Get-FileHash -LiteralPath $manifestFile).Hash {param($p) Assert-Private $p})} finally {Exit-HomeDeployment $deployment}
 $previous=Join-Path $guard 'previous-release'
 if (!(Test-Path -LiteralPath $previous)) {throw 'No previous release is kept on this host.'}
 Assert-Private $previous
 Assert-Private (Join-Path $previous 'backup.json')
 $doc=Get-Content -LiteralPath (Join-Path $previous 'backup.json') -Raw | ConvertFrom-Json
 $pin=(Get-FileHash -LiteralPath $manifestFile).Hash.ToLowerInvariant()
 if ($doc.schema -ne 1 -or [string]$doc.operation -cne 'upgrade' -or ([string]$doc.toPin).ToLowerInvariant() -cne $pin) {throw 'The kept release does not belong to the installed upgrade; rollback refused.'}
 $fromPin=([string]$doc.fromPin).ToLowerInvariant()
 $dirs=@{'windows-update'=(Join-Path $env:ProgramFiles 'PatchplanHomeAgent - Windows Update');'winget'=(Join-Path $env:ProgramFiles 'PatchplanHomeAgent - WinGet System')}
 $allowed=@($guard)+@($dirs.Values)
 $kept=@{}
 foreach ($r in @($doc.files)) {
  $path=[string]$r.path
  if ((Split-Path -Parent $path) -notin $allowed -or $kept.ContainsKey($path)) {throw "Unexpected path in the kept release: $path"}
  if ($r.existed -eq $true) {
   if ([string]$r.blob -cnotmatch '^[0-9]{3}\.bin$') {throw 'Invalid kept release record.'}
   $blob=Join-Path $previous ([string]$r.blob)
   Assert-Private $blob
   $bytes=[IO.File]::ReadAllBytes($blob)
   if ((Get-Sha256Hex $bytes) -cne ([string]$r.sha256).ToLowerInvariant()) {throw "Kept backup file changed: $path. Rollback refused."}
   $kept[$path]=$bytes
  } elseif ($r.existed -eq $false) {$kept[$path]=$null} else {throw 'Invalid kept release record.'}
 }
 $oldRaw=$kept[(Join-Path $guard 'manifest.json')];$oldApprovalRaw=$kept[(Join-Path $guard 'approval.json')]
 if ($null -eq $oldRaw -or $null -eq $oldApprovalRaw -or $null -eq $kept[(Join-Path $guard 'home.id')]) {throw 'The kept release is incomplete.'}
 $old=[Text.Encoding]::UTF8.GetString($oldRaw) | ConvertFrom-Json
 $oldApproval=[Text.Encoding]::UTF8.GetString($oldApprovalRaw) | ConvertFrom-Json
 if ((Get-Sha256Hex $oldRaw) -cne $fromPin -or ([string]$oldApproval.ManifestSHA256).ToLowerInvariant() -cne $fromPin -or
     [string]$oldApproval.Version -cne [string]$old.version -or [string]$doc.from -cne [string]$old.version -or
     $old.profile -cne 'home' -or $old.target -cne 'windows-amd64' -or [version]$old.version -ge [version]$manifest.version -or
     [Text.Encoding]::ASCII.GetString($kept[(Join-Path $guard 'home.id')]).Trim().ToLowerInvariant() -cne $fromPin) {throw 'The kept release is not the locally approved previous version.'}
 foreach ($file in 'Maint-Windows.ps1','ReleaseVerify.ps1') {
  if (!$old.files.PSObject.Properties[$file]) {throw 'The kept release has no local maintenance tool; rollback refused.'}
 }
 foreach ($path in @($kept.Keys)) {
  $leaf=Split-Path -Leaf $path;$parent=Split-Path -Parent $path
  if ($parent -eq $guard -and $leaf -in 'manifest.json','approval.json','home.id') {continue}
  $channel=$null
  if ($parent -eq $guard -and $leaf -cmatch '^(windows-update|winget)\.(json|manifest\.json)$') {$channel=$Matches[1]}
  if ($channel -and $leaf -ceq "$channel.manifest.json") {
   if ($null -eq $kept[$path] -or (Get-Sha256Hex $kept[$path]) -cne $fromPin) {throw "Kept Guard pin is incomplete: $leaf"}
   continue
  }
  if ($channel) {
   if ($null -eq $kept[$path] -or !(Test-Path -LiteralPath $path)) {throw "Kept Guard policy is incomplete: $leaf"}
   Assert-Private $path
   $restored=[Text.Encoding]::UTF8.GetString($kept[$path]) | ConvertFrom-Json
   $current=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
   if (([string]$restored.manifestSHA256).ToLowerInvariant() -cne $fromPin -or ([string]$current.manifestSHA256).ToLowerInvariant() -cne $pin) {throw 'Kept Guard policy pin differs; local review required.'}
   $names=@(@($restored.PSObject.Properties.Name)+@($current.PSObject.Properties.Name) | Sort-Object -Unique)
   foreach ($n in $names) {
    if ($n -ceq 'manifestSHA256') {continue}
    if (!$restored.PSObject.Properties[$n] -or !$current.PSObject.Properties[$n] -or ($restored.$n | ConvertTo-Json -Compress) -cne ($current.$n | ConvertTo-Json -Compress)) {
     throw 'Kept Guard policy differs from the current permissions; local review required.'}
   }
   continue
  }
  if ($null -eq $kept[$path]) {
   if ($old.files.PSObject.Properties[$leaf]) {throw "Kept release lacks an approved file: $leaf"}
   continue
  }
  if (!$old.files.PSObject.Properties[$leaf] -or (Get-Sha256Hex $kept[$path]) -cne ([string]$old.files.$leaf).ToLowerInvariant()) {throw "Kept file differs from the previous approved release: $leaf"}
 }
 Write-Host ("Kept release {0} verified against its approved manifest (pin {1})." -f $old.version,$fromPin)
 Confirm-Local "Type ROLLBACK to restore release $($old.version)" 'ROLLBACK'
 $deployment=Enter-HomeDeployment
 $disabled=@();$complete=$false
 try {
  foreach ($ch in $dirs.Keys) {
   $dir=$dirs[$ch];$tn='Patchplan Home Agent - '+$(if ($ch -eq 'winget') {'WinGet System'} else {'Windows Update'})
   if (!(Test-Path -LiteralPath $dir)) {continue}
   $exe=Join-Path $dir 'patchplan-windows-inventory.exe'
   if (Test-Path -LiteralPath $exe) {
    Assert-Private $exe
    if ((Get-FileHash -LiteralPath $exe).Hash -ne $manifest.files.'patchplan-windows-inventory.exe') {throw 'Installed agent helper differs from the approved release.'}
    $null=& $exe --maintenance-check $dir
    if ($LASTEXITCODE -ne 0) {throw "Channel $ch is not idle (maintenance check exit $LASTEXITCODE). Wait; never kill an installation. No changes made."}
   }
   $t=Get-HomeTask $tn
   if ($t) {
    if ($t.State -eq 'Running') {throw 'Wait until both channels are idle.'}
    if ($t.Settings.Enabled) {Disable-ScheduledTask -InputObject $t | Out-Null;$disabled+=$tn}
   }
  }
  $marker=Join-Path $guard 'upgrade-transaction.json'
  if (Test-Path -LiteralPath $marker) {throw 'An interrupted upgrade needs local recovery first: -Operation RecoverUpgrade'}
  $txDir=Join-Path $guard ('upgrade-backup-'+[DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8))
  New-Item -ItemType Directory -Path $txDir -ErrorAction Stop | Out-Null
  Assert-Private $txDir
  $records=@();$index=0;$saved=@{}
  foreach ($path in $kept.Keys) {
   if (Test-Path -LiteralPath $path) {
    Assert-Private $path
    $bytes=[IO.File]::ReadAllBytes($path);$saved[$path]=$bytes
    $blob=Join-Path $txDir ('{0:D3}.bin' -f $index)
    $stream=[IO.File]::Open($blob,'CreateNew','Write','None')
    try {$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)} finally {$stream.Dispose()}
    $records+=[ordered]@{path=$path;existed=$true;blob=(Split-Path -Leaf $blob);sha256=(Get-Sha256Hex $bytes)}
   } else {$saved[$path]=$null;$records+=[ordered]@{path=$path;existed=$false}}
   $index++
  }
  foreach ($pair in @(@((Join-Path $txDir 'backup.json'),(@{schema=1;operation='rollback';from=$manifest.version;to=$old.version;fromPin=$pin;toPin=$fromPin;files=$records}|ConvertTo-Json -Depth 5 -Compress)),
                      @($marker,(@{schema=1;phase='replacing';backup=$txDir;from=$manifest.version;to=$old.version}|ConvertTo-Json -Compress)))) {
   $bytes=[Text.UTF8Encoding]::new($false).GetBytes($pair[1])
   $stream=[IO.File]::Open($pair[0],'CreateNew','Write','None')
   try {$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)} finally {$stream.Dispose()}
  }
  $written=[Collections.Generic.List[string]]::new()
  try {
   foreach ($path in $kept.Keys) {
    $written.Add($path)
    if ($null -eq $kept[$path]) {if (Test-Path -LiteralPath $path) {Remove-Item -LiteralPath $path -Force};continue}
    $tmp=$path+'.home-rollback-'+[guid]::NewGuid().ToString('N')
    try {
     $stream=[IO.File]::Open($tmp,'CreateNew','Write','None')
     try {$stream.Write($kept[$path],0,$kept[$path].Length);$stream.Flush($true)} finally {$stream.Dispose()}
     if (Test-Path -LiteralPath $path) {
      Set-Acl -LiteralPath $tmp -AclObject (Get-Acl -LiteralPath $path)
      [IO.File]::Replace($tmp,$path,($tmp+'.bak'));Remove-Item -LiteralPath ($tmp+'.bak') -Force
     } else {
      $acl=Get-Acl -LiteralPath $tmp;$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));Set-Acl -LiteralPath $tmp -AclObject $acl
      [IO.File]::Move($tmp,$path)
     }
    } finally {Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue}
   }
   foreach ($path in $kept.Keys) {
    if ($null -eq $kept[$path]) {if (Test-Path -LiteralPath $path) {throw "Rollback left $path in place."};continue}
    Assert-Private $path
    if ((Get-Sha256Hex ([IO.File]::ReadAllBytes($path))) -cne (Get-Sha256Hex $kept[$path])) {throw "Rolled-back file differs: $path"}
   }
   foreach ($ch in $dirs.Keys) {
    if ((Test-Path -LiteralPath (Join-Path $guard "$ch.json")) -and (Test-Path -LiteralPath $dirs[$ch])) {
     & (Join-Path $guard 'patchplan-guard.exe') $ch integrity
     if ($LASTEXITCODE) {throw "Guard integrity failed after rollback for $ch."}
    }
   }
   $complete=$true
  } catch {
   $restoreOK=$true
   foreach ($path in $written) {
    try {
     if ($null -eq $saved[$path]) {if (Test-Path -LiteralPath $path) {Remove-Item -LiteralPath $path -Force}}
     else {[IO.File]::WriteAllBytes($path,$saved[$path])}
    } catch {$restoreOK=$false}
   }
   if ($restoreOK) {Remove-Item -LiteralPath $marker -Force -ErrorAction SilentlyContinue;Remove-Item -LiteralPath $txDir -Recurse -Force -ErrorAction SilentlyContinue}
   else {Write-Warning 'Run Maint-Windows.ps1 -Operation RecoverUpgrade to restore the recorded backup. Channels remain disabled.'}
   throw
  }
  Remove-Item -LiteralPath $marker -Force
  Remove-Item -LiteralPath $txDir -Recurse -Force
  Remove-Item -LiteralPath $previous -Recurse -Force
 } finally {
  if ($complete -or !(Test-Path -LiteralPath (Join-Path $guard 'upgrade-transaction.json'))) {
   foreach ($tn in $disabled) {Enable-ScheduledTask -TaskName $tn -TaskPath '\' | Out-Null}
  }
  Exit-HomeDeployment $deployment
 }
 Write-Host "Rolled back to the locally verified release $($old.version). Credentials, policy, Guard identity and replay state retained. Run -Operation Status for each channel."
}

# Interactive local adapter. Dispatch only existing operations and never supply
# -Confirm: destructive operations must ask for the original local confirmation.
function Invoke-Menu {
 if ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected -or $Confirm -or $Full -or $Zip -or $Download -or $HoldCode -or $PackageStateRepaired -or $Statement -or $Signature -or $Key) {throw 'Menu requires an interactive local terminal without operation parameters.'}
 $selected=$Channel
 $tool=Join-Path $guard 'Maint-Windows.ps1'
 while ($true) {
  $selectedName=if ($selected -eq 'winget') {'WinGet System'} else {'Windows Update'}
  Write-Host ""
  Write-Host "Patchplan Home | Windows | installed package $($manifest.version)"
  foreach ($id in 'windows-update','winget') {
   $label=if ($id -eq 'winget') {'WinGet System'} else {'Windows Update'}
   $localDir=Join-Path $env:ProgramFiles ('PatchplanHomeAgent - '+$label)
   $localTask=Get-HomeTask ('Patchplan Home Agent - '+$label)
   $state=if ($localTask) {$localTask.State} else {'No root task'}
   $presence=if (Test-Path -LiteralPath $localDir) {'Runtime present'} else {'No runtime'}
   Write-Host ("  {0}: {1}; {2}" -f $label,$presence,$state)
  }
  Write-Host "Selected channel: $selectedName"
  Write-Host '1  Status and diagnostics    2  Repair (offline)'
  Write-Host '3  Upgrade from server       4  Verify local ZIP'
  Write-Host '5  Upgrade from local ZIP    6  Rollback (offline)'
  Write-Host '7  Local hold status         8  Uninstall (retain Guard history)'
  Write-Host '9  Full removal              C  Change channel'
  Write-Host 'H  Enrollment, permissions and logs   0  Exit'
  $choice=Read-Host 'Select'
  if ($choice -in '0','') {return}
  if ($choice -eq 'c') {
   $selected=if ($selected -eq 'winget') {'windows-update'} else {'winget'}
   continue
  }
  if ($choice -eq 'h') {
   Write-Host 'Remove the selected channel locally, create a fresh enrollment code, then run the independently verified installer. Choose permissions locally.'
   Write-Host 'CLEAN/RECOVER remain in the signed installer. Upgrade and rollback affect both installed channels because Guard is shared.'
   Write-Host "Protected log: $(Join-Path $env:ProgramFiles ('PatchplanHomeAgent - '+$selectedName+'\runner.log'))"
   Write-Host 'Use the explicit existing CLI commands for hold release and trust rotation.'
   continue
  }
  $params=@{Channel=$selected}
  switch ($choice) {
   '1' {$params.Operation='Status'}
   '2' {$params.Operation='Repair'}
   '3' {$params.Operation='Upgrade';$params.Download=$true}
   '4' {$params.Operation='Verify'}
   '5' {$params.Operation='Upgrade'}
   '6' {$params.Operation='Rollback'}
   '7' {$params.Operation='HoldStatus'}
   '8' {$params.Operation='Uninstall'}
   '9' {$params.Operation='Uninstall';$params.Full=$true}
   default {Write-Host 'Unknown choice.';continue}
  }
  if (!$params.ContainsKey('Operation')) {continue}
  if ($choice -in '4','5') {
   $path=Read-Host 'Absolute path to signed ZIP (Enter to cancel)'
   if (!$path -or $path -notmatch '^[A-Za-z]:[\\/]') {Write-Host 'Cancelled or not an absolute local path.';continue}
   $params.Zip=$path
  }
  if ($params.Operation -in 'Upgrade','Rollback') {Write-Host 'This operation affects both installed Windows channels.'}
  try {& $tool @params} catch {Write-Warning 'Operation did not complete. Run the corresponding explicit maintenance command for detailed diagnostics.'}
  if ($params.Operation -in 'Repair','Upgrade','Rollback','Uninstall') {
   Write-Host 'Open the menu again if the agent remains installed.'
   return
  }
 }
}

switch ($Operation) {
 'Menu' {Invoke-Menu}
 'Status' {Invoke-Status}
 'Repair' {Invoke-Repair}
 'Uninstall' {Invoke-Uninstall}
 'Verify' {Invoke-VerifyOrUpgrade}
 'Upgrade' {Invoke-VerifyOrUpgrade -Install}
 'HoldStatus' {Invoke-HoldStatus}
 'ReleaseHold' {Invoke-ReleaseHold}
 'TrustRotate' {Invoke-TrustRotate}
 'TrustAddLocal' {Invoke-TrustAddLocal}
 'Rollback' {Invoke-Rollback}
}
