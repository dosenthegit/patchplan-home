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

# Called with both worker locks held and the scheduled task paused.
function Get-HomeRecoveryPlan([string]$Directory,[string]$Channel) {
    $path=Join-Path $Directory 'pending-go.json'
    if (!(Test-Path -LiteralPath $path)) {return}
    Assert-HomeProtected $path
    $item=Get-Item -LiteralPath $path -Force
    if ($item.PSIsContainer -or $item.Length -gt 2097152) {throw "PPH_JOURNAL_INVALID ($Channel)"}
    try {$entry=Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop}
    catch {throw "PPH_JOURNAL_INVALID ($Channel): unreadable journal."}
    $id=$entry.offer.id
    if ($entry -is [array] -or $entry.schema -ne 2 -or $id -isnot [string] -or $id -cnotmatch '^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}\z') {throw "PPH_JOURNAL_INVALID ($Channel): invalid job ID."}
    if ($entry.offer.action -cne $Channel -and !($Channel -eq 'windows-update' -and $entry.offer.action -ceq 'reboot')) {throw "PPH_JOURNAL_INVALID ($Channel): channel mismatch."}
    # 3.3.0 (H-04): a stale reservation, an interrupted job or a saved result never blocks local
    # repair or upgrade; the agent abandons or reports it itself. Only an installation step that
    # may still run stops the operation, and nothing is killed. The journal is preserved.
    if ($entry.phase -cnotin 'claiming','result','executing','reboot') {throw "PPH_JOURNAL_BLOCKED ($Channel, $id): unknown phase. Preserve the journal."}
    $executorLock=Join-Path $Directory 'executor.lock'
    if (Test-Path -LiteralPath $executorLock) {
        try {[IO.File]::Open($executorLock,'Open','Read','None').Dispose()}
        catch [IO.IOException] {throw "PPH_JOURNAL_ACTIVE ($Channel, $id): an installation step may still be running. Wait until it finishes; never kill it."}
    }
    if ($entry.phase -ceq 'reboot' -and (!$entry.boot -or [long]$entry.started -le 0 -or $Channel -ne 'windows-update')) {throw "PPH_JOURNAL_INVALID ($Channel): missing restart evidence."}
    if ($entry.phase -ceq 'result') {
        $r=$entry.result
        if ($r.id -cne $id -or $r.state -cnotin 'action','failed','installed','unknown','noop','verified' -or $r.message -isnot [string] -or !$r.message) {throw "PPH_JOURNAL_INVALID ($Channel): inconsistent result."}
    }
    Write-Host "PPH_RECOVERY: $Channel job $id phase $($entry.phase). No job execution during upgrade."
    return @{path=$path;id=$id;phase=$entry.phase;hash=(Get-FileHash -LiteralPath $path).Hash;result=$entry.result}
}

function Send-HomeSavedResult($Plan,$Settings,[uri]$Server) {
    if (!$Plan -or $Plan.phase -cne 'result') {return}
    $r=$Plan.result
    $payload=@{id=$Plan.id;state=$r.state;message=('Local result: '+$r.state+' (see protected host logs for details)');packageOutput=''}
    if ($r.code -is [string] -and $r.code -cmatch '^[A-Z_]{1,80}\z') {$payload.code=$r.code}
    if ($r.state -ceq 'failed' -and !$payload.code) {$payload.code='LOCAL_OPERATION_FAILED'}
    if ($r.installed -is [string]) {$payload.installed=$r.installed}
    if ($r.reboot -is [bool]) {$payload.reboot=$r.reboot}
    $tls=if ($Settings.tlsPolicy) {$Settings.tlsPolicy} else {'SystemDefault'}
    try {
        $reply=Invoke-PatchplanRequest -Server $Server -Operation report -Payload $payload -Token $Settings.token -TlsPolicy $tls -CertPath $Settings.certPath -UseDotNet
        if ($reply.ok -isnot [bool] -or !$reply.ok) {throw 'No acknowledgement'}
        if ((Get-FileHash -LiteralPath $Plan.path).Hash -ne $Plan.hash) {throw 'Journal changed'}
        $archive=Join-Path (Split-Path -Parent $Plan.path) ('reported-'+$Plan.id+'.json')
        [IO.File]::Move($Plan.path,$archive)
        if ($reply.stale) {Write-Warning "PPH_RESULT_STALE: Server already closed $($Plan.id). Local result archived."}
        else {Write-Host "PPH_RESULT_CONFIRMED: $($Plan.id) archived."}
    } catch {Write-Warning "PPH_REPORT_DEFERRED: $($Plan.id) retained for the scheduled agent. No installation retry."}
}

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
