#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([Parameter(Mandatory)][uri]$Server,[switch]$Reconcile)
$ErrorActionPreference='Stop'
if ($Server.Scheme -ne 'https' -or $Server.AbsolutePath -ne '/' -or $Server.UserInfo -or $Server.Query -or $Server.Fragment) {throw 'Use the exact HTTPS origin.'}
# Manual upgrade also requires an independently verified Home ZIP.
$staged=Get-Content -LiteralPath "$PSScriptRoot\manifest.json" -Raw | ConvertFrom-Json
$stagedApproval=Get-Content -LiteralPath "$PSScriptRoot\approval.json" -Raw | ConvertFrom-Json
if ($staged.profile -cne 'home' -or $staged.target -cne 'windows-amd64' -or $stagedApproval.Version -cne $staged.version -or (Get-FileHash -LiteralPath "$PSScriptRoot\manifest.json").Hash -ne $stagedApproval.ManifestSHA256) {throw 'Wrong Home upgrade package.'}
foreach ($file in $staged.files.PSObject.Properties) {
 if ($file.Name -cnotmatch '^[a-zA-Z0-9._-]+$' -or (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $file.Name)).Hash -ne $file.Value) {throw 'Home upgrade artifact hash mismatch.'}
}
# The verified Setup wrapper supplies this same local mutex (recursive for the calling thread).
. "$PSScriptRoot\Windows-Deployment.ps1"
$deployment=Enter-HomeDeployment
try {
$base='C:\Program Files\Patchplan Home Guard'
$oldManifest=Join-Path $base 'manifest.json'
$oldRaw=[IO.File]::ReadAllBytes($oldManifest)
$old=Get-Content -LiteralPath $oldManifest -Raw | ConvertFrom-Json
$oldPin=(Get-FileHash -LiteralPath $oldManifest).Hash.ToLowerInvariant()
$approval=Get-Content -LiteralPath "$base\approval.json" -Raw | ConvertFrom-Json
if ($old.schema -cne 'patchplan-release-v1' -or $old.profile -cne 'home' -or $old.target -cne 'windows-amd64' -or $approval.ManifestSHA256 -cne $oldPin -or $approval.Version -cne $old.version -or (Get-Content "$base\home.id").Trim().ToLowerInvariant() -cne $oldPin) {throw 'Existing Home release pin is invalid.'}
$new=Get-Content -LiteralPath "$PSScriptRoot\manifest.json" -Raw | ConvertFrom-Json
$newPin=(Get-FileHash -LiteralPath "$PSScriptRoot\manifest.json").Hash.ToLowerInvariant()
$newApproval=Get-Content -LiteralPath "$PSScriptRoot\approval.json" -Raw | ConvertFrom-Json
if ($new.profile -cne 'home' -or $new.target -cne 'windows-amd64' -or $newApproval.ManifestSHA256 -cne $newPin -or $newApproval.Version -cne $new.version -or ([version]$new.version -le [version]$old.version -and !($Reconcile -and $oldPin -ceq $newPin))) {throw 'Only a newer verified Home build may upgrade the agent.'}
function Assert-Protected([string]$Path) {
 $current=$Path
 while ($current) {
  $item=Get-Item -LiteralPath $current -Force
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {throw "Unsafe path: $current"}
  $current=Split-Path -Parent $current
 }
 $acl=Get-Acl -LiteralPath $Path
 $trusted=@('S-1-5-18','S-1-5-32-544')
 if ($trusted -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) {throw "Untrusted owner: $Path"}
 foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
  if ($rule.AccessControlType -eq 'Allow' -and -not ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and ($rule.FileSystemRights.value__ -band 0x500d0156) -and $trusted -notcontains $rule.IdentityReference.Value) {throw "Untrusted write access: $Path"}
 }
}
function Assert-Hash([string]$Path,[string]$Hash) {
 Assert-Protected $Path
 if ((Get-FileHash -LiteralPath $Path).Hash -ne $Hash) {throw "Installed artifact differs: $Path"}
}
function Replace-Bytes([string]$Path,[byte[]]$Bytes) {
 $tmp=$Path+'.home-new-'+[guid]::NewGuid().ToString('N')
 try {
  [IO.File]::WriteAllBytes($tmp,$Bytes)
  $acl=Get-Acl -LiteralPath $Path
  Set-Acl -LiteralPath $tmp -AclObject $acl
  [IO.File]::Replace($tmp,$Path,($tmp+'.bak'))
  Remove-Item -LiteralPath ($tmp+'.bak') -Force
 } finally {Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue}
}
Assert-Protected $base
Assert-Protected "$base\approval.json"
Assert-Protected "$base\home.id"
Assert-Hash $oldManifest $oldPin
$files=@('Runner.ps1','Transport.ps1','Inventory.ps1','patchplan-windows-inventory.exe')
$replace=@{};$backup=@{};$channels=@();$disabled=@();$locks=@();$complete=$false;$restoreOK=$true;$rollbackCopy=$true
try {
 foreach ($channel in 'windows-update','winget') {
  $name=if ($channel -eq 'winget') {'WinGet System'} else {'Windows Update'}
  $dir=Join-Path $env:ProgramFiles ('PatchplanHomeAgent - '+$name)
  if (!(Test-Path -LiteralPath $dir)) {
   if (Get-HomeTask "Patchplan Home Agent - $name") {throw "Task without runtime: $name. Check local deployment."}
   $policyPath="$base\$channel.json";$manifestPath="$base\$channel.manifest.json"
   if (Test-Path -LiteralPath $policyPath) {
    Assert-Protected $policyPath
    Assert-Protected "$base\$channel"
    $policy=Get-Content -LiteralPath $policyPath -Raw | ConvertFrom-Json
    Assert-Protected $manifestPath
    $history=Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    Assert-Hash $manifestPath $policy.manifestSHA256
    if ($history.profile -cne 'home' -or $history.target -cne 'windows-amd64' -or [version]$history.version -gt [version]$old.version -or $policy.channel -cne $channel -or $policy.profile -cnotin 'managed','restricted') {throw 'Invalid retained channel policy or manifest.'}
    foreach ($flag in 'allowPatch','allowPatchAll','allowReboot') {if ($policy.$flag -isnot [bool]) {throw 'Invalid retained permissions.'}}
    if ($policy.device -cnotmatch '^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$' -or $policy.startUTC -lt 0 -or $policy.endUTC -gt 1440 -or $policy.startUTC -ge $policy.endUTC -or ($policy.allowPatchAll -and !$policy.allowPatch) -or ($channel -eq 'winget' -and $policy.allowReboot)) {throw 'Retained local Guard policy is invalid.'}
    if ($history.version -ceq $old.version -and $policy.manifestSHA256 -cne $oldPin) {throw 'Conflicting retained release pin.'}
    if ($policy.manifestSHA256 -ceq $newPin) {continue}
    $policy.manifestSHA256=$newPin
    $replace[$policyPath]=[Text.Encoding]::UTF8.GetBytes(($policy|ConvertTo-Json -Compress))
    $replace[$manifestPath]=[IO.File]::ReadAllBytes("$PSScriptRoot\manifest.json")
   } elseif ((Test-Path -LiteralPath $manifestPath) -or (Test-Path -LiteralPath "$base\$channel")) {throw 'Incomplete retained Guard state.'}
   continue
  }
  Assert-HomeProtected $dir;Assert-HomeProtected "$dir\runner.json"
  foreach ($leaf in 'runner.log','runner.log.1','last-result.json') {if (Test-Path -LiteralPath "$dir\$leaf") {Assert-HomeProtected "$dir\$leaf"}}
  $settings=Get-Content -LiteralPath "$dir\runner.json" -Raw | ConvertFrom-Json
  Assert-HomeSettings $settings $Server $channel
  $task=Get-HomeTask "Patchplan Home Agent - $name"
  $requiresRepair=!$task
  $wasEnabled=$false
  if ($task) {
   Assert-HomeTask $task $dir $channel
   if ($task.State -eq 'Running') {throw 'Wait until both channels are idle.'}
   $wasEnabled=$task.Settings.Enabled
   if ($wasEnabled) {Disable-ScheduledTask -InputObject $task | Out-Null;$disabled+= $task.TaskName}
   if ((Get-HomeTask $task.TaskName -Required).State -eq 'Running') {throw 'Channel became active.'}
  }
  foreach ($lock in 'runner.lock','go-job.lock') {
   $path=Join-Path $dir $lock
   if (Test-Path -LiteralPath $path) {Assert-Protected $path}
   if (!(Test-Path -LiteralPath $path)) {
    [IO.File]::Open($path,'CreateNew','Write','None').Dispose()
    $acl=Get-Acl -LiteralPath $path;$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));Set-Acl -LiteralPath $path -AclObject $acl
   }
   $locks+= [IO.File]::Open($path,'Open','ReadWrite','None')
  }
  $recovery=Get-HomeRecoveryPlan $dir $channel
  if ($recovery -and !$wasEnabled) {Write-Warning "Run Repair for $name after upgrade to resume the disabled task."}
  foreach ($file in $files) {Assert-Hash "$dir\$file" $old.files.$file;$replace["$dir\$file"]=[IO.File]::ReadAllBytes("$PSScriptRoot\$file")}
  if ($settings.profile -ne 'inventory') {
   $policyPath="$base\$channel.json";$manifestPath="$base\$channel.manifest.json"
   if (!(Test-Path -LiteralPath $policyPath)) {
    if ($wasEnabled -or $settings.profile -cne 'managed' -or (Test-Path -LiteralPath $manifestPath) -or (Test-Path -LiteralPath "$base\$channel")) {throw 'Missing or incomplete Guard policy; independent local review required.'}
    # No independent Guard state ever existed, and the task was not enabled.
    # Upgrade verified runtime only; local Repair must provision the policy.
    $requiresRepair=$true
   } else {
   Assert-Hash $manifestPath $oldPin;Assert-Protected $policyPath;Assert-Protected "$base\$channel"
   $policy=Get-Content -LiteralPath $policyPath -Raw | ConvertFrom-Json
   if ($policy.manifestSHA256 -cne $oldPin -or $policy.profile -cne $settings.profile -or $policy.channel -cne $channel) {throw 'Local Guard policy mismatch.'}
   foreach ($flag in 'allowPatch','allowPatchAll','allowReboot') {if ($policy.$flag -isnot [bool] -or $settings.$flag -isnot [bool] -or ($policy.$flag -and !$settings.$flag)) {throw 'Local Guard rights mismatch.'}}
   $policy.manifestSHA256=$newPin
   $replace[$policyPath]=[Text.Encoding]::UTF8.GetBytes(($policy|ConvertTo-Json -Compress))
   $replace[$manifestPath]=[IO.File]::ReadAllBytes("$PSScriptRoot\manifest.json")
   }
  } else {
   foreach ($flag in 'allowPatch','allowPatchAll','allowReboot') {if ($settings.$flag -ne $false) {throw 'Inventory rights mismatch.'}}
   # An inventory reinstall may retain a dormant, previously used managed policy.
   $policyPath="$base\$channel.json";$manifestPath="$base\$channel.manifest.json"
   if (Test-Path -LiteralPath $policyPath) {
    Assert-Protected $policyPath;Assert-Protected "$base\$channel";Assert-Protected $manifestPath
    $policy=Get-Content -LiteralPath $policyPath -Raw | ConvertFrom-Json
    $history=Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    Assert-Hash $manifestPath $policy.manifestSHA256
    if ($policy.channel -cne $channel -or $policy.profile -cnotin 'managed','restricted' -or $history.profile -cne 'home' -or $history.target -cne 'windows-amd64' -or [version]$history.version -gt [version]$old.version -or ($history.version -ceq $old.version -and $policy.manifestSHA256 -cne $oldPin)) {throw 'Invalid dormant Guard history.'}
    $policy.manifestSHA256=$newPin
    $replace[$policyPath]=[Text.Encoding]::UTF8.GetBytes(($policy|ConvertTo-Json -Compress))
    $replace[$manifestPath]=[IO.File]::ReadAllBytes("$PSScriptRoot\manifest.json")
   } elseif ((Test-Path -LiteralPath $manifestPath) -or (Test-Path -LiteralPath "$base\$channel")) {throw 'Incomplete dormant Guard state.'}
  }
  $channels+= @{name=$name;channel=$channel;profile=$settings.profile;dir=$dir;repair=$requiresRepair;recovery=$recovery;settings=$settings}
 }
 if (!$channels.Count -and !$Reconcile) {throw 'No installed Home channels.'}
 foreach ($file in 'patchplan-guard.exe','Configure-Guard.ps1') {Assert-Hash "$base\$file" $old.files.$file;$replace["$base\$file"]=[IO.File]::ReadAllBytes("$PSScriptRoot\$file")}
 # Install a release-pinned offline uninstaller and lifecycle helper; earlier builds did not store them.
 foreach ($file in 'Uninstall-Runner.ps1','Windows-Deployment.ps1') {
  $local="$base\$file"
  if (Test-Path -LiteralPath $local) {
   if (!$old.files.PSObject.Properties[$file]) {throw 'Unexpected installed lifecycle file.'}
   Assert-Hash $local $old.files.$file
  } elseif ($old.files.PSObject.Properties['Windows-Deployment.ps1']) {throw 'Missing pinned lifecycle file.'}
  $replace[$local]=[IO.File]::ReadAllBytes("$PSScriptRoot\$file")
 }
 # 3.3.0 (H-05, P0-A): offline maintenance tool and release verifier; absent before 3.3.0.
 foreach ($file in 'Maint-Windows.ps1','ReleaseVerify.ps1') {
  $local="$base\$file"
  if (Test-Path -LiteralPath $local) {
   if (!$old.files.PSObject.Properties[$file]) {throw 'Unexpected installed maintenance file.'}
   Assert-Hash $local $old.files.$file
  }
  $replace[$local]=[IO.File]::ReadAllBytes("$PSScriptRoot\$file")
 }
 # Normalize idle tasks before any signed file replacement or transaction marker.
 foreach ($c in $channels) {if (!$c.repair) {Set-HomeTaskSettings ('Patchplan Home Agent - '+$c.name)}}
 if ($oldPin -ceq $newPin) {
  foreach ($path in @($replace.Keys)) {
   if (!$path.StartsWith($base+'\') -or $path -in @("$base\patchplan-guard.exe","$base\Configure-Guard.ps1")) {$replace.Remove($path)}
  }
  if (!$replace.Count) {return}
 }
 foreach ($file in 'manifest.json','approval.json') {$replace["$base\$file"]=[IO.File]::ReadAllBytes("$PSScriptRoot\$file")}
 $replace["$base\home.id"]=[Text.Encoding]::ASCII.GetBytes($newPin)
 foreach ($path in $replace.Keys) {
  if (Test-Path -LiteralPath $path) {Assert-Protected $path;$backup[$path]=[IO.File]::ReadAllBytes($path)} else {$backup[$path]=$null}
 }
 # H-11: flush a backup of every path that will change and write a phase marker before the
 # first replacement. After a crash the runtime fails its startup integrity check (no jobs run)
 # and Maint-Windows.ps1 -Operation RecoverUpgrade restores the recorded backup.
 $marker=Join-Path $base 'upgrade-transaction.json'
 if (Test-Path -LiteralPath $marker) {throw 'An interrupted upgrade needs local recovery first: Maint-Windows.ps1 -Operation RecoverUpgrade'}
 # Without a marker, a backup directory is a leftover of an operation that ended before the
 # marker was written or after it was removed.
 foreach ($orphan in @(Get-ChildItem -LiteralPath $base -Directory -Force | Where-Object {$_.Name -cmatch '^upgrade-backup-[0-9TZ]+(-[a-f0-9]{8})?$'})) {Assert-Protected $orphan.FullName;Remove-Item -LiteralPath $orphan.FullName -Recurse -Force}
 $txDir=Join-Path $base ('upgrade-backup-'+[DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8))
 New-Item -ItemType Directory -Path $txDir -ErrorAction Stop | Out-Null
 Assert-Protected $txDir
 $records=@();$index=0
 foreach ($path in $replace.Keys) {
  if ($null -ne $backup[$path]) {
   $blob=Join-Path $txDir ('{0:D3}.bin' -f $index)
   $stream=[IO.File]::Open($blob,'CreateNew','Write','None')
   try {$stream.Write($backup[$path],0,$backup[$path].Length);$stream.Flush($true)} finally {$stream.Dispose()}
   $records+=[ordered]@{path=$path;existed=$true;blob=(Split-Path -Leaf $blob);sha256=(Get-FileHash -LiteralPath $blob -Algorithm SHA256).Hash}
  } else {$records+=[ordered]@{path=$path;existed=$false}}
  $index++
 }
 foreach ($pair in @(@((Join-Path $txDir 'backup.json'),(@{schema=1;operation='upgrade';from=$old.version;to=$new.version;fromPin=$oldPin;toPin=$newPin;files=$records}|ConvertTo-Json -Depth 5 -Compress)),
                     @($marker,(@{schema=1;phase='replacing';backup=$txDir;from=$old.version;to=$new.version}|ConvertTo-Json -Compress)))) {
  $bytes=[Text.UTF8Encoding]::new($false).GetBytes($pair[1])
  $stream=[IO.File]::Open($pair[0],'CreateNew','Write','None')
  try {$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)} finally {$stream.Dispose()}
 }
 try {
  $written=[Collections.Generic.List[string]]::new()
  foreach ($path in $replace.Keys) {
   $written.Add($path)
   if ($null -eq $backup[$path]) {
    $temp=$path+'.new-'+[guid]::NewGuid().ToString('N')
    try {
     [IO.File]::WriteAllBytes($temp,$replace[$path])
     $acl=Get-Acl -LiteralPath $temp;$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));Set-Acl -LiteralPath $temp -AclObject $acl
     Assert-Protected $temp
     [IO.File]::Move($temp,$path)
    } finally {Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue}
   } else {Replace-Bytes $path $replace[$path]}
  }
  foreach ($artifact in 'patchplan-guard.exe','Configure-Guard.ps1','Uninstall-Runner.ps1','Windows-Deployment.ps1','Maint-Windows.ps1','ReleaseVerify.ps1') {Assert-Hash "$base\$artifact" $new.files.$artifact}
  foreach ($c in $channels) {
   foreach ($file in $files) {Assert-Hash "$($c.dir)\$file" $new.files.$file}
   if ($c.profile -ne 'inventory' -and !$c.repair) {
    & "$base\patchplan-guard.exe" $c.channel integrity
    if ($LASTEXITCODE) {throw 'Guard integrity failed.'}
   }
  }
  $complete=$true
  # The previous release stays available for a locally verified rollback.
  $previous=Join-Path $base 'previous-release'
  # Close the verified transaction before the backup leaves the path the marker names (as on Linux):
  # RecoverUpgrade cannot restore or finish a marker whose backup directory is gone.
  Remove-Item -LiteralPath $marker -Force
  try {
   if (Test-Path -LiteralPath $previous) {Remove-Item -LiteralPath $previous -Recurse -Force}
   [IO.Directory]::Move($txDir,$previous)
  } catch {$rollbackCopy=$false;Write-Warning 'The new release is verified and active, but the previous release could not be kept for rollback.'}
 } catch {
  foreach ($path in $written) {
   try {
    if ($null -eq $backup[$path]) {if (Test-Path -LiteralPath $path) {Remove-Item -LiteralPath $path -Force}} elseif ((Get-FileHash -LiteralPath $path).Hash -ne [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($backup[$path])).Replace('-','')) {Replace-Bytes $path $backup[$path]}
   } catch {$restoreOK=$false;Write-Warning "Rollback failed for $path. Channels remain disabled."}
  }
  if ($restoreOK) {Remove-Item -LiteralPath $marker -Force -ErrorAction SilentlyContinue;Remove-Item -LiteralPath $txDir -Recurse -Force -ErrorAction SilentlyContinue}
  else {Write-Warning 'Run Maint-Windows.ps1 -Operation RecoverUpgrade to restore the recorded backup.'}
  throw
 }
 # Only after all replacements have passed integrity checks. No claims or execution.
 if ($complete) {
  . "$PSScriptRoot\Transport.ps1"
  foreach ($c in $channels) {
   if ($c.recovery) {Send-HomeSavedResult $c.recovery $c.settings $Server}
  }
 }
} finally {
 foreach ($l in $locks) {$l.Dispose()}
 if ($restoreOK) {foreach ($name in $disabled) {Enable-ScheduledTask -TaskName $name -TaskPath '\' | Out-Null}}
}
if ($complete) {
 Write-Host 'Home build verified for all installed Windows channels; credentials, Guard permissions and replay history retained.'
 # A failed archive is part of the result, never hidden behind the success message.
 if (!$rollbackCopy) {Write-Warning 'PPH_ROLLBACK_UNAVAILABLE: no previous release is kept on this host; -Operation Rollback is not possible for this upgrade.'}
 foreach ($c in $channels) {if ($c.repair) {Write-Warning ('PPH_REPAIR_REQUIRED: '+$c.name+' remains inactive. Choose Repair to finish local setup.')}}
}

} finally {Exit-HomeDeployment $deployment}
