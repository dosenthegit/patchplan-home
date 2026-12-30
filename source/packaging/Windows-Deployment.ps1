# Shared local Windows deployment checks. No network or changes to local permissions.
function Enter-HomeDeployment {
    $mutex=[Threading.Mutex]::new($false,'Global\PatchplanHomeDeployment')
    try {
        try {$acquired=$mutex.WaitOne(0)} catch [Threading.AbandonedMutexException] {$acquired=$true}
        if (!$acquired) {throw 'PPH_DEPLOY_BUSY: Another local Home installation, upgrade or removal is running.'}
        return $mutex
    } catch {$mutex.Dispose();throw}
}
function Exit-HomeDeployment($Mutex) {if ($Mutex) {$Mutex.ReleaseMutex();$Mutex.Dispose()}}
function Assert-HomeProtected([string]$Path) {
    $current=$Path
    while ($current) {
        if ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {throw "PPH_UNSAFE_PATH: $current"}
        $current=Split-Path -Parent $current
    }
    $acl=Get-Acl -LiteralPath $Path
    $trusted=@('S-1-5-18','S-1-5-32-544')
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) {throw "PPH_UNSAFE_OWNER: $Path"}
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted) {throw "PPH_UNSAFE_ACL: $Path"}
    }
}
function Assert-HomeSettings($Settings,[uri]$Server,[string]$Channel) {
    if ($Settings.channel -cne $Channel -or $Settings.url.TrimEnd('/') -cne $Server.GetLeftPart([UriPartial]::Authority) -or $Settings.token -cnotmatch '^[a-f0-9]{64}$' -or $Settings.profile -cnotin 'inventory','managed','restricted') {throw 'PPH_CONFIG_INVALID: Local channel, server or credentials differ.'}
    foreach ($flag in 'allowPatch','allowPatchAll','allowReboot') {if ($Settings.$flag -isnot [bool]) {throw 'PPH_CONFIG_INVALID: Invalid local permissions.'}}
    if (($Settings.profile -ceq 'inventory' -and ($Settings.allowPatch -or $Settings.allowPatchAll -or $Settings.allowReboot)) -or ($Settings.allowPatchAll -and !$Settings.allowPatch) -or ($Channel -eq 'winget' -and ($Settings.allowReboot -or $Settings.wingetSystem -ne $true))) {throw 'PPH_CONFIG_INVALID: Inconsistent local permissions.'}
}
function Assert-HomeGuardPolicy($Settings,$Policy,[string]$Channel,[string]$Pin) {
    if ($Policy.channel -cne $Channel -or $Policy.profile -cne $Settings.profile -or $Policy.manifestSHA256 -ne $Pin) {throw 'PPH_POLICY_MISMATCH: Guard profile or release differs.'}
    foreach ($flag in 'allowPatch','allowPatchAll','allowReboot') {
        if ($Policy.$flag -isnot [bool] -or ($Policy.$flag -and !$Settings.$flag)) {throw 'PPH_POLICY_MISMATCH: Guard permissions exceed local configuration.'}
    }
}
function Get-HomeCleanPolicy($Policy,[string]$Access,[string]$Channel) {
    if ($Policy.profile -cne 'managed' -or $Policy.channel -cne $Channel) {throw 'Restricted or mismatched policy must be managed independently.'}
    # Keep device, manifest, and replay state. Only locally confirmed flags change.
    $Policy.allowPatch=($Access -ne 'Inventory')
    $Policy.allowPatchAll=($Access -eq 'Full')
    $Policy.allowReboot=($Access -eq 'Full' -and $Channel -eq 'windows-update')
    $Policy.startUTC=0;$Policy.endUTC=1440
    return $Policy
}
function Get-HomeTaskArguments([string]$Runtime,[string]$Channel) {
    $policy=''
    if ($Channel -eq 'windows-update' -and (Get-ExecutionPolicy -Scope MachinePolicy) -eq 'Undefined' -and (Get-ExecutionPolicy -Scope UserPolicy) -eq 'Undefined' -and (Get-ExecutionPolicy -Scope LocalMachine) -in 'Undefined','RemoteSigned' -and (Get-ExecutionPolicy -Scope CurrentUser) -notin 'AllSigned','Restricted') {$policy=' -ExecutionPolicy RemoteSigned'}
    return ('-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden{0} -File "{1}" -Config "{2}"' -f $policy,(Join-Path $Runtime 'Runner.ps1'),(Join-Path $Runtime 'runner.json'))
}
function Get-HomeTaskExecutable([string]$Channel) {
    if ($Channel -eq 'winget') {return (Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe')}
    return (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe')
}
# K-04: a Home task can run a package installation that must never be interrupted, so it has no
# execution time limit (PT0S = no limit). IgnoreNew prevents a second instance while one runs;
# runner.lock and executor.lock add the agent's own mutual exclusion. A stuck run stays visible
# (no contact, local hold), never "successful", and never runs in parallel.
function New-HomeTaskSettings {
    return (New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -DontStopOnIdleEnd)
}
function Test-HomeTaskSettings($Task) {
    return ([string]$Task.Settings.ExecutionTimeLimit -in 'PT0S','' -and [string]$Task.Settings.MultipleInstances -eq 'IgnoreNew' -and
            -not $Task.Settings.StopIfGoingOnBatteries)
}
# Enumerate the scheduler once, then match the exact root task. A missing task is
# different from a failed CIM/provider query; never turn a provider failure into absence.
function Get-HomeTask([string]$Name,[switch]$Required) {
    $found=@(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -eq '\' -and $_.TaskName -eq $Name })
    if ($found.Count -gt 1 -or ($Required -and $found.Count -ne 1)) {throw 'PPH_TASK_LOOKUP: Expected one root scheduled task.'}
    if ($found.Count -eq 1) {return $found[0]}
}
# Normalizes an existing task (created before 3.3.0 with a 12-hour limit) without changing whether
# it is enabled, its action, triggers or principal. Callers have already checked it is not running.
function Set-HomeTaskSettings([string]$Name) {
    $current=Get-HomeTask $Name -Required
    if (Test-HomeTaskSettings $current) {return}
    if ($current.State -eq 'Running') {throw 'PPH_TASK_BUSY: Wait until the current run is idle.'}
    $settings=New-HomeTaskSettings
    $settings.Enabled=$current.Settings.Enabled
    Set-ScheduledTask -TaskName $Name -TaskPath '\' -Settings $settings | Out-Null
    if (!(Test-HomeTaskSettings (Get-HomeTask $Name -Required))) {throw 'PPH_TASK_SETTINGS: Could not remove the task time limit.'}
}
function New-HomeDisabledTask([string]$Name,[string]$Runtime,[string]$Channel) {
    $exe=Get-HomeTaskExecutable $Channel
    if (!(Test-Path -LiteralPath $exe -PathType Leaf)) {throw 'Required PowerShell executable is missing.'}
    $action=New-ScheduledTaskAction -Execute $exe -WorkingDirectory $Runtime -Argument (Get-HomeTaskArguments $Runtime $Channel)
    $principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $triggers=@((New-ScheduledTaskTrigger -AtStartup),(New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)))
    $settings=New-HomeTaskSettings
    $settings.Enabled=$false
    Register-ScheduledTask -TaskName $Name -TaskPath '\' -Action $action -Trigger $triggers -Settings $settings -Principal $principal -Force | Out-Null
}
function Assert-HomeTask($Task,[string]$Runtime,[string]$Channel) {
    if (!$Task -or @($Task.Actions).Count -ne 1 -or $Task.Principal.UserId -notin 'SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18' -or [string]$Task.Principal.LogonType -ne 'ServiceAccount' -or [string]$Task.Principal.RunLevel -ne 'Highest') {throw 'PPH_TASK_INVALID: Unexpected task principal or actions.'}
    $action=$Task.Actions[0]
    $expected=Get-HomeTaskArguments $Runtime $Channel
    # An administrator may have selected the stricter system execution policy.
    if ($action.Execute -ne (Get-HomeTaskExecutable $Channel) -or $action.WorkingDirectory -ne $Runtime -or $action.Arguments -notin @($expected,$expected.Replace(' -ExecutionPolicy RemoteSigned',''))) {throw 'PPH_TASK_INVALID: Unexpected scheduled task command.'}
}
function Write-HomePolicy([string]$Path,$Policy) {
    Assert-HomeProtected $Path
    $temp=$Path+'.new-'+[guid]::NewGuid().ToString('N')
    try {
        [IO.File]::WriteAllBytes($temp,[Text.Encoding]::UTF8.GetBytes(($Policy|ConvertTo-Json -Compress)))
        Set-Acl -LiteralPath $temp -AclObject (Get-Acl -LiteralPath $Path)
        Assert-HomeProtected $temp
        [IO.File]::Replace($temp,$Path,($temp+'.bak'))
        Remove-Item -LiteralPath ($temp+'.bak') -Force
    } finally {Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue}
}

# --- one rule for every local operation ---------------------------------------------------------
# The Go engine alone reads the job journal, the hold and running work, and decides whether local
# maintenance may start (exit 0 idle, 3 an operation or requested restart is open, 4 a cycle runs,
# 5 unreadable). PowerShell never interprets, sends or changes a job result. The engine comes from
# the directory of this file: the verified package, or for the installed tools the agent directory;
# either way it must be the file that the manifest beside this script names.
function Get-HomeMaintenanceState([string]$Directory,[switch]$LockHeld) {
    $engine=Join-Path $PSScriptRoot 'patchplan-windows-inventory.exe'
    if (!(Test-Path -LiteralPath $engine)) {
        $engine=Join-Path $Directory 'patchplan-windows-inventory.exe'
        if (!(Test-Path -LiteralPath $engine)) {
            if (Test-Path -LiteralPath (Join-Path $Directory 'pending-go.json')) {return @{code=5;info=$null}}
            return @{code=0;info=$null}
        }
        Assert-HomeProtected $engine
    }
    $approved=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'manifest.json')) | ConvertFrom-Json
    if ((Get-FileHash -LiteralPath $engine).Hash -ne $approved.files.'patchplan-windows-inventory.exe') {throw 'PPH_ENGINE: The job engine differs from the approved release. Use the tools of a verified package.'}
    $arguments=@('--maintenance-check',$Directory)
    if ($LockHeld) {$arguments+='--lock-held'}
    $global:LASTEXITCODE=-1
    $out=& $engine @arguments
    $code=$LASTEXITCODE
    $info=$null
    try {$info=($out | Select-Object -Last 1) | ConvertFrom-Json} catch {$info=$null}
    if ($code -eq 0 -and !$info) {$code=-1}
    return @{code=$code;info=$info}
}
function Assert-HomeIdle([string]$Directory,[switch]$LockHeld) {
    $state=Get-HomeMaintenanceState $Directory -LockHeld:$LockHeld
    $has={param($n) $state.info -and $state.info.PSObject.Properties[$n]}
    if ($state.code -eq 3 -and (& $has 'restartPending')) {throw 'PPH_RESTART_PENDING: A requested restart may still happen. Restart the host, or run -Operation ReleaseHold when it was not carried out. No changes made.'}
    if ($state.code -eq 3) {throw ("PPH_JOURNAL_ACTIVE: An installation may still be running ({0}). Wait until it finishes; never kill it. No changes made." -f $(if (& $has 'reason') {$state.info.reason} else {'no reason reported'}))}
    if ($state.code -eq 4) {throw 'PPH_TASK_BUSY: The agent is running a cycle. Retry in a minute.'}
    if ($state.code -eq 5) {throw 'PPH_JOURNAL_INVALID: The local job journal or hold is unreadable; local administrator review required. Nothing was changed.'}
    if ($state.code -ne 0) {throw "PPH_ENGINE: Maintenance check failed (exit $($state.code)). No changes made."}
    return $state.info
}
# Takes both locks of one channel, so that no agent cycle or job can start, and only then asks the
# engine. The caller has paused the scheduled task, and closes the locks after its last change.
function Lock-HomeChannel([string]$Directory) {
    $locks=@()
    try {
        foreach ($leaf in 'runner.lock','go-job.lock') {
            $path=Join-Path $Directory $leaf
            if (!(Test-Path -LiteralPath $path)) {
                [IO.File]::Open($path,'CreateNew','Write','None').Dispose()
                $acl=Get-Acl -LiteralPath $path;$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));Set-Acl -LiteralPath $path -AclObject $acl
            }
            Assert-HomeProtected $path
            try {$locks+=[IO.File]::Open($path,'Open','ReadWrite','None')}
            catch [IO.IOException] {throw 'PPH_TASK_BUSY: The agent is running a cycle or a package operation. Never kill it; retry when it is idle. No changes made.'}
        }
        $info=Assert-HomeIdle $Directory -LockHeld
        if ($info -and $info.PSObject.Properties['journal'] -and $info.journal -cne 'none') {Write-Host "PPH_RECOVERY: job $($info.job), phase $($info.journal), is preserved for the next agent run."}
        return @{locks=$locks;info=$info}
    } catch {Close-HomeLocks $locks;throw}
}
function Close-HomeLocks($Locks) {foreach ($lock in @($Locks)) {if ($lock) {$lock.Dispose()}}}

# BEGIN HOME RECOVERY
# Restores the backup that an interrupted upgrade or rollback recorded. The same text is part of
# Windows-Deployment.ps1 (verified package, Setup.ps1 -Upgrade/-Resume) and Maint-Windows.ps1
# (installed tool), because after a crash the installed files may belong to either release and
# a first migration may not have installed the tool yet. The caller holds the deployment mutex.
# It also holds both locks of every installed channel. $Engine is the engine of a verified package.
function Assert-HomeRecoveryIdle($Doc,[string[]]$RuntimeRoots,[string]$Engine) {
 foreach ($dir in $RuntimeRoots) {
  if (!(Test-Path -LiteralPath $dir)) {continue}
  $use=$Engine
  if (!$use) {
   # Either release may be installed: the backup names the digest of both engines.
   $use=Join-Path $dir 'patchplan-windows-inventory.exe'
   $record=@($Doc.files | Where-Object {[string]$_.path -eq $use})
   $known=@($record | ForEach-Object {[string]$_.sha256;if ($_.PSObject.Properties['next']) {[string]$_.next}} | Where-Object {$_})
   if (!(Test-Path -LiteralPath $use) -or (Get-FileHash -LiteralPath $use -Algorithm SHA256).Hash -notin $known) {throw 'PPH_UPGRADE: the installed job engine cannot be verified. Recover with Setup.ps1 -Resume from a verified package. Nothing was changed.'}
  }
  $global:LASTEXITCODE=-1
  $null=& $use --maintenance-check $dir --lock-held
  # 5: a damaged journal or hold is kept as it is; restoring the files does not depend on it.
  if ($LASTEXITCODE -notin 0,5) {throw "PPH_UPGRADE: an operation or a requested restart is still open in $dir (exit $LASTEXITCODE). Never kill it; run the same command again when it has finished. Nothing was changed."}
 }
}
function Restore-HomeUpgrade([string]$Root,[string[]]$RuntimeRoots,[scriptblock]$Approve,[string]$Engine='') {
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
 Assert-HomeRecoveryIdle $doc $RuntimeRoots $Engine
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
