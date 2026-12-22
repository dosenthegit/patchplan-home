param([Parameter(Mandatory)][string]$Config, [switch]$InventoryOnly,
    [ValidateSet('claim','report','execute','boot','reboot')][string]$GoWorker, [switch]$InventoryJson)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$agentVersion = '3.3.0'
$script:runnerLog = $null
$script:runnerStage = 'startup'
$script:inventoryHash = ''
$script:goReady = $false
$script:pendingDiagnostic = $null
# PATCHPLAN_WINDOWS_INVENTORY

function Write-RunnerLog([string]$Event, [System.Collections.IDictionary]$Details = @{}) {
    if (-not $script:runnerLog) { return }
    try {
        $path = $script:runnerLog
        if ([IO.File]::Exists($path) -and ([IO.FileInfo]::new($path)).Length -ge 65536) {
            Move-Item -LiteralPath $path -Destination ($path + '.1') -Force
        }
        $record = [ordered]@{time=[DateTimeOffset]::UtcNow.ToString('o');event=$Event;stage=$script:runnerStage}
        foreach ($key in $Details.Keys) { $record[$key] = $Details[$key] }
        [IO.File]::AppendAllText($path, ($record | ConvertTo-Json -Compress) + [Environment]::NewLine,
            [Text.UTF8Encoding]::new($false))
    } catch { <# Logging must not interrupt an agent run. #> }
}

function Write-RunnerFailure([System.Management.Automation.ErrorRecord]$Failure) {
    try {
        $exception = $Failure.Exception
        $details = [ordered]@{line=$Failure.InvocationInfo.ScriptLineNumber;type=$exception.GetType().FullName;code=$exception.HResult}
        if ($GoWorker) { $details['workerOperation'] = $GoWorker }
        while ($exception) {
            if ($exception.Data.Contains('patchplanCurlExit')) { $details['curlExit'] = $exception.Data['patchplanCurlExit'] }
            if ($exception.Data.Contains('patchplanHttpStatus')) { $details['httpStatus'] = $exception.Data['patchplanHttpStatus'] }
            if ($exception -is [Net.WebException]) { $details['networkStatus'] = [string]$exception.Status }
            if ($exception.PSObject.Properties['Response'] -and $exception.Response -and
                $exception.Response.PSObject.Properties['StatusCode']) {
                $details['httpStatus'] = [int]$exception.Response.StatusCode
            }
            $exception = $exception.InnerException
        }
        Write-RunnerLog 'error' $details
    } catch { <# Keep the original error visible to Task Scheduler. #> }
}

function New-Result([string]$State, [string]$Message, [string]$Installed='', [bool]$Reboot=$false, [string]$PackageOutput='', [string]$Code='') {
    return @{state=$State; message=$Message; installed=$Installed; reboot=$Reboot; packageOutput=$PackageOutput; code=$Code}
}

function Invoke-JobApi([string]$Operation, [hashtable]$Payload) {
    if ($Operation -eq 'report') {
        # Persist local diagnostics before the report is redacted and the journal acknowledged.
        $detail = @{state=$Payload.state; id=$Payload.id; message=[string]$Payload.message}
        if ($Payload.ContainsKey('code')) { $detail.code = $Payload.code }
        if ($Payload.ContainsKey('packageOutput')) { $detail.packageOutput = [string]$Payload.packageOutput }
        foreach ($field in 'message','packageOutput') {
            if ($detail.ContainsKey($field) -and $detail[$field].Length -gt 8192) { $detail[$field] = $detail[$field].Substring(0,8192) }
        }
        $script:runnerStage='save-local-result'
        try {Save-LastResult $detail} catch {Write-RunnerLog 'local-result-write-failed' @{code=$_.Exception.HResult}}
        $script:runnerStage='api-report'
        Write-RunnerLog 'job-result' $detail
        if ($Payload.state -eq 'failed' -and (-not $Payload.ContainsKey('code') -or -not $Payload.code)) { $Payload.code = 'LOCAL_OPERATION_FAILED' }
        $Payload.packageOutput = ''
        $Payload.message = 'Local result: ' + $Payload.state + ' (see protected host logs for details)' 
    }
    if ($Operation -eq 'poll') {
        # 3.3.0 (C/N-08): advisory local state. The hold itself is lifted only on this host.
        if (-not $Payload.ContainsKey('localHold')) { $Payload.localHold = Get-LocalHoldStatus }
        if (-not $Payload.ContainsKey('claim')) {
            $diagnostic = Get-DeliveryDiagnostic
            if ($diagnostic) { $Payload.deliveryDiagnostic = $diagnostic }
        }
    }
    if ($Operation -eq 'poll' -and $Payload.ContainsKey('agentVersion')) {
        $Payload.agentApi=1
        $account = if ([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) { 'SYSTEM' } else { 'user' }
        $Payload.agentProfile = if ($settings.PSObject.Properties['profile'] -and $settings.profile -cin 'managed','restricted') { $settings.profile } else { 'inventory' }
        $Payload.guardProfile = 'inventory'
        $local = $null
        if ($Payload.agentProfile -ne 'inventory') {
            $local = Get-GuardStatus
            if ($local -is [string]) { $Payload.guardStatus = $local; $local = $null }
            else { $Payload.guardProfile = $local.profile; $Payload.guardVersion = $local.guard }
        }
        # What the server is told about local rights. Every job still needs its own admission.
        $Payload.permissions = @{
            account=$account
            patch=[bool]($local -and $local.patch -and (Test-LocalAction $settings.channel))
            bulk=[bool]($local -and $local.bulk -and (Test-LocalJob ([pscustomobject]@{action=$settings.channel;packages=@()})))
            reboot=[bool]($local -and $local.restart -and $settings.channel -eq 'windows-update' -and (Test-LocalAction 'reboot'))
        }
    }
    $script:runnerStage = 'api-' + $Operation
    $certificate = if ($settings.PSObject.Properties['certPath']) { $settings.certPath } else { '' }
    $request = @{Server=$uri;Operation=$Operation;Payload=$Payload;Token=$settings.token
        TlsPolicy=$tls;CertPath=$certificate;AllowHttp=($allowHttp -or $uri.IsLoopback)}
    $useDotNet=($GoWorker -in 'claim','report' -or ($settings.PSObject.Properties['tlsTransport'] -and $settings.tlsTransport -ceq 'dotnet'))
    $result = Invoke-PatchplanRequest @request -UseDotNet:$useDotNet
    if ($Operation -eq 'poll' -and $script:pendingDiagnostic) {
        Remove-Item -LiteralPath $script:pendingDiagnostic -ErrorAction SilentlyContinue
        $script:pendingDiagnostic = $null
    }
    Write-RunnerLog 'api-success' @{tlsPolicy=$script:PatchplanSuccessfulTls}
    return $result
}

# Never execute a Guard or trust a policy that an ordinary user can replace.
function Assert-AdminWriteOnly([string]$Path) {
    $trusted = @('S-1-5-18','S-1-5-32-544')
    foreach ($item in @($Path,(Split-Path -Parent $Path))) {
        if ((Get-Item -LiteralPath $item -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Trust path is a reparse point.' }
        $acl = Get-Acl -LiteralPath $item
        if ($trusted -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { throw 'Trust path owner must be SYSTEM or Administrators.' }
        foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow' -and -not ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
                ($rule.FileSystemRights.value__ -band 0x500d0156) -and $trusted -notcontains $rule.IdentityReference.Value) { throw 'Trust path is writable by an untrusted principal.' }
        }
    }
}
# Only an administrator/user in the installed local execution context can set
# these flags in runner.json. The server cannot modify these values.
function Test-LocalAction([string]$Action) {
    if ($uri.Scheme -ne 'https' -or -not $settings.PSObject.Properties['profile'] -or $settings.profile -cnotin 'managed','restricted') { return $false }
    $field = switch ($Action) {
        'windows-update' { 'allowPatch' }
        'winget' { 'allowPatch' }
        'reboot' { 'allowReboot' }
        default { return $false }
    }
    if ($settings.PSObject.Properties[$field]) {
        return ($settings.$field -is [bool] -and $settings.$field)
    }
    return $false
}
function Test-LocalJob($Offer) {
    if (-not (Test-JobPackages $Offer) -or -not (Test-LocalAction $Offer.action)) { return $false }
    if ($Offer.action -eq 'reboot' -or $Offer.packages.Count -gt 0) { return $true }
    if (-not $settings.PSObject.Properties['allowPatchAll']) { return $false }
    return ($settings.allowPatchAll -is [bool] -and $settings.allowPatchAll)
}
function Test-JobPackages($Offer) {
    if ($Offer.action -isnot [string]) { return $false }
    if ($Offer.action -eq 'reboot') {
        if ($settings.channel -ne 'windows-update') { return $false }
        return ((-not $Offer.PSObject.Properties['packages'] -or ($Offer.packages -is [array] -and $Offer.packages.Count -eq 0)) -and (-not $Offer.PSObject.Properties['excluded'] -or $null -eq $Offer.excluded -or @($Offer.excluded).Count -eq 0))
    }
    if ($Offer.action -ne $settings.channel -or -not $Offer.PSObject.Properties['packages'] -or $Offer.packages -isnot [array]) { return $false }
    $excluded = @()
    if ($Offer.PSObject.Properties['excluded'] -and $null -ne $Offer.excluded) {
        if ($Offer.excluded -isnot [array]) { return $false }
        $excluded = $Offer.excluded
    }
    if ($Offer.packages.Count -gt 50 -or @($excluded).Count -gt 2500) { return $false }
    foreach ($value in @($Offer.packages)+@($excluded)) {
        if (-not (Test-PackageName $settings.channel $value)) { return $false }
    }
    return $true
}
# One package grammar for Guard, the Linux agent, the Go engine and this runner (3.3.0, N-06).
function Test-PackageName([string]$Channel, $Value) {
    if ($Value -isnot [string]) { return $false }
    if ($Channel -ceq 'windows-update') { return $Value -cmatch '^KB[0-9]{4,10}\z' }
    if ($Channel -ceq 'winget') { return ($Value -cmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,149}\z' -and -not $Value.EndsWith('.') -and -not $Value.Contains('..')) }
    return $false
}
function ConvertTo-HomeGuardBytes($Offer) {
    if (-not (Test-JobPackages $Offer) -or $Offer.id -isnot [string] -or
        $Offer.id -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\z' -or
        ($Offer.deadline -isnot [long] -and $Offer.deadline -isnot [int]) -or
        $settings.profile -cnotin 'managed','restricted') { throw 'Invalid local Guard request' }
    [string[]]$packages = @()
    [string[]]$excluded = @()
    if ($Offer.PSObject.Properties['packages']) { $packages = [string[]]$Offer.packages }
    if ($Offer.PSObject.Properties['excluded'] -and $null -ne $Offer.excluded) { $excluded = [string[]]$Offer.excluded }
    $body = [ordered]@{
        id = [string]$Offer.id
        action = [string]$Offer.action
        deadline = [long]$Offer.deadline
        packages = $packages
        excluded = $excluded
        profile = [string]$settings.profile
    }
    $json = ConvertTo-Json -InputObject $body -Depth 5 -Compress -ErrorAction Stop
    $bytes = [Text.UTF8Encoding]::new($false,$true).GetBytes($json)
    if ($bytes.Length -gt 524288) { throw 'Guard request too large' }
    return ,$bytes
}

function Invoke-HomeGuardAdmission([string]$Executable,[ValidateSet('windows-update','winget')][string]$Channel,[byte[]]$Bytes) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Executable
    $start.Arguments = $Channel + ' admit'
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    # Process creates a StreamWriter even for BaseStream writes. Prevent a
    # preamble before the first byte, including on .NET Framework / PS 5.1.
    $utf8 = [Text.UTF8Encoding]::new($false,$true)
    if ($start.PSObject.Properties['StandardInputEncoding']) {
        $start.StandardInputEncoding = $utf8
        $process = [Diagnostics.Process]::Start($start)
    } else {
        $previousInput = [Console]::InputEncoding
        try {
            [Console]::InputEncoding = $utf8
            $process = [Diagnostics.Process]::Start($start)
        } finally { [Console]::InputEncoding = $previousInput }
    }
    try {
        if ($process.StandardInput.Encoding.GetPreamble().Length -ne 0) { throw 'Unexpected Guard input preamble' }
        $stream = $process.StandardInput.BaseStream
        try {
            $write = $stream.WriteAsync($Bytes,0,$Bytes.Length)
            if (-not $write.Wait(10000)) { throw 'Guard input timed out' }
        } finally { $stream.Dispose() }
        if (-not $process.WaitForExit(15000)) { throw 'Guard timed out' }
        return $process.ExitCode
    } finally {
        try { if (-not $process.HasExited) { $process.Kill() } } finally { $process.Dispose() }
    }
}

function ConvertFrom-GuardExit([int]$Status) {
    switch ($Status) {
        0 { return '' }
        10 { return 'GUARD_POLICY_INVALID' }
        11 { return 'INTEGRITY_CHECK_FAILED' }
        12 { return 'OUTSIDE_MAINTENANCE_WINDOW' }
        13 { return 'START_WINDOW_EXPIRED' }
        14 { return 'PATCH_NOT_ALLOWED' }
        15 { return 'BULK_PATCH_NOT_ALLOWED' }
        16 { return 'REBOOT_NOT_ALLOWED' }
        17 { return 'APPROVAL_REQUIRED' }
        18 { return 'GUARD_REPLAY_OR_RATE_LIMIT' }
        19 { return 'GUARD_PROFILE_MISMATCH' }
        20 { return 'GUARD_JSON_INVALID' }
        21 { return 'GUARD_JOB_INVALID' }
        22 { return 'GUARD_PACKAGE_INVALID' }
        23 { return 'GUARD_TRANSPORT_FAILED' }
        default { return 'GUARD_DENIED' }
    }
}
# '' when the installed Guard may be asked for a decision; otherwise the reason it may not.
function Get-GuardBarrier([string]$Base='C:\Program Files\Patchplan Home Guard') {
    if ($settings.channel -cnotin 'windows-update','winget') { return 'LOCAL_POLICY_DENIED' }
    $path = Join-Path $Base 'patchplan-guard.exe'
    if (-not [IO.File]::Exists($path)) { return 'GUARD_NOT_INSTALLED' }
    if (-not [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) { return 'LOCAL_POLICY_DENIED' }
    if (-not $settings.PSObject.Properties['profile'] -or $settings.profile -isnot [string] -or $settings.profile -cnotin 'managed','restricted') { return 'LOCAL_POLICY_DENIED' }
    foreach ($item in @($path,(Join-Path $Base ($settings.channel+'.json')),(Join-Path $Base ($settings.channel+'.manifest.json')),(Join-Path $Base $settings.channel))) {
        Assert-AdminWriteOnly $item
    }
    return ''
}
# One read-only call for version, profile and rights. Returns the status object or a reason code.
function Get-GuardStatus {
    try {
        $barrier = Get-GuardBarrier
        if ($barrier) { return $barrier }
        $probe = Invoke-HiddenProcess 'C:\Program Files\Patchplan Home Guard\patchplan-guard.exe' @($settings.channel,'status') 15000
        if ($probe.code -ne 0) { return (ConvertFrom-GuardExit $probe.code) }
        return (ConvertFrom-GuardStatus $probe.out $settings.channel $settings.profile)
    } catch { return 'GUARD_POLICY_INVALID' }
}
function ConvertFrom-GuardStatus([string]$Text,[string]$Channel,[string]$ExpectedProfile) {
    $value = $Text | ConvertFrom-Json
    $names = @($value.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object) -join ','
    if ($names -cne 'bulk,channel,guard,patch,profile,restart,schema' -or $value.schema -ne 1 -or $value.channel -cne $Channel -or
        $value.guard -isnot [string] -or $value.guard -cnotmatch '^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}\z' -or
        $value.patch -isnot [bool] -or $value.bulk -isnot [bool] -or $value.restart -isnot [bool]) { return 'GUARD_POLICY_INVALID' }
    if ($value.profile -cne $ExpectedProfile) { return 'GUARD_PROFILE_MISMATCH' }
    return $value
}
function Get-GuardDenial($Offer) {
    try {
        $barrier = Get-GuardBarrier
        if ($barrier) { return $barrier }
        try { $bytes = ConvertTo-HomeGuardBytes $Offer } catch {
            Write-RunnerLog 'guard-input-invalid' @{channel=$settings.channel}
            return 'GUARD_JOB_INVALID'
        }
        # Guard compares the profile inside the request with its own policy (exit 19).
        try { $status = Invoke-HomeGuardAdmission 'C:\Program Files\Patchplan Home Guard\patchplan-guard.exe' $settings.channel $bytes } catch {
            Write-RunnerLog 'guard-transport-failed' @{channel=$settings.channel;type=$_.Exception.GetType().Name}
            return 'GUARD_TRANSPORT_FAILED'
        }
        Write-RunnerLog 'guard-decision' @{channel=$settings.channel;operation='admit';exitCode=$status}
        return (ConvertFrom-GuardExit $status)
    } catch { return 'GUARD_POLICY_INVALID' }
}
function Get-MaintenanceDenial($Offer) {
    if (-not (Test-JobPackages $Offer)) { return 'LOCAL_POLICY_DENIED' }
    if ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() -ge [long]$Offer.deadline) { return 'START_WINDOW_EXPIRED' }
    if ($uri.Scheme -ne 'https' -or -not $settings.PSObject.Properties['profile'] -or $settings.profile -cnotin 'managed','restricted') { return 'LOCAL_POLICY_DENIED' }
    if (-not (Test-LocalAction $Offer.action)) {
        if ($Offer.action -eq 'reboot') { return 'REBOOT_NOT_ALLOWED' }
        return 'PATCH_NOT_ALLOWED'
    }
    if (-not (Test-LocalJob $Offer)) { return 'BULK_PATCH_NOT_ALLOWED' }
    return (Get-GuardDenial $Offer)
}

function Save-LastResult([hashtable]$Detail) {
    $path = Join-Path $directory 'last-result.json'
    if ([IO.File]::Exists($path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected result path.' }
    $tmp = Join-Path $directory ([guid]::NewGuid().ToString('N')+'.result.tmp')
    $Detail.time = [DateTimeOffset]::UtcNow.ToString('o')
    $bytes = [Text.Encoding]::UTF8.GetBytes(($Detail | ConvertTo-Json -Depth 8 -Compress))
    try {
        $stream = [IO.File]::Open($tmp,'CreateNew','Write','None')
        try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
        if ([IO.File]::Exists($path)) { [IO.File]::Replace($tmp,$path,($tmp+'.bak')); [IO.File]::Delete($tmp+'.bak') } else { [IO.File]::Move($tmp,$path) }
    } finally { if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) } }
}

# N-14: boot identity "bootid=<Windows boot counter>;tick=<uptime ms>". A new boot is observed only
# when the counter changed or the monotonic uptime went back. Wall-clock times are not compared.
function Get-BootIdentity {
    $id = ''
    try {
        $value = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' -Name BootId -ErrorAction Stop).BootId
        if ($value -is [int] -or $value -is [long] -or $value -is [uint32]) { $id = [string]([long]$value -band 0xffffffffL) }
    } catch { $id = '' }
    if ([Environment].GetProperty('TickCount64')) { $tick = [long][Environment]::TickCount64 }
    else {
        $os = Get-CimInstance Win32_OperatingSystem -Property LastBootUpTime,LocalDateTime
        $tick = [long]([Math]::Max(0, ($os.LocalDateTime - $os.LastBootUpTime).TotalMilliseconds))
    }
    return ('bootid={0};tick={1}' -f $id,$tick)
}
# Persistent local mutation hold (same file format as the Linux agent and the Go engine).
function Get-LocalHold {
    $path = Join-Path $directory 'hold.json'
    if (-not [IO.File]::Exists($path)) { return $null }
    try {
        Assert-HomePrivatePath $path
        $hold = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($hold.code -isnot [string] -or $hold.code -cnotmatch '^[A-Z_]{1,60}\z') { throw 'Invalid hold' }
        return $hold
    } catch { return [pscustomobject]@{code='HOLD_UNREADABLE';since=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()} }
}
function Get-LocalHoldStatus {
    $hold = Get-LocalHold
    if (-not $hold) { return $null }
    $since = 0L
    if ($hold.PSObject.Properties['since'] -and ($hold.since -is [long] -or $hold.since -is [int])) { $since = [long]$hold.since }
    $job = if ($hold.PSObject.Properties['job'] -and $hold.job -is [string]) { $hold.job } else { '' }
    return @{code=[string]$hold.code;since=$since;job=$job}
}
function Get-DeliveryDiagnostic {
    $path = Join-Path $directory 'diagnostic.json'
    if (-not [IO.File]::Exists($path)) { return $null }
    try {
        Assert-HomePrivatePath $path
        $d = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
        if ([string]$d.id -cmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\z' -and ($d.status -is [int] -or $d.status -is [long])) {
            # Delivered with this poll; removed after a successful request.
            $script:pendingDiagnostic = $path
            return @{id=[string]$d.id;status=[int]$d.status;state=[string]$d.state}
        }
    } catch { }
    return $null
}
# The execute step holds executor.lock exclusively for its whole life, so the Go engine and the
# local maintenance tool can see that an installation may be running (and never kill it).
function Lock-Executor {
    $path = Join-Path $directory 'executor.lock'
    try { return [IO.File]::Open($path, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) }
    catch [IO.IOException] { throw 'Another Patchplan installation step is still running.' }
}
function Get-HttpStatus($Exception) {
    while ($Exception) {
        if ($Exception.Data -and $Exception.Data.Contains('patchplanHttpStatus')) { return [int]$Exception.Data['patchplanHttpStatus'] }
        if ($Exception.PSObject.Properties['Response'] -and $Exception.Response -and $Exception.Response.PSObject.Properties['StatusCode']) { return [int]$Exception.Response.StatusCode }
        $Exception = $Exception.InnerException
    }
    return 0
}

function Invoke-WindowsUpdates([string[]]$Packages, [string[]]$Excluded = @()) {
    if (@($Packages).Count -gt 50 -or @($Excluded).Count -gt 2500 -or @(@($Packages)+@($Excluded) | Where-Object { $null -ne $_ -and -not (Test-PackageName 'windows-update' $_) }).Count -gt 0) {
        return New-Result 'failed' 'Invalid KB number.' -Code 'GUARD_PACKAGE_INVALID'
    }
    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'Patchplan'
    $searcher = $session.CreateUpdateSearcher()
    $search = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    if ([int]$search.ResultCode -ne 2) {
        return New-Result 'failed' ("Windows Update search returned code {0}." -f $search.ResultCode)
    }
    $selected = [Collections.Generic.List[object]]::new()
    $matchesKb = @{}
    for ($i=0; $i -lt $search.Updates.Count; $i++) {
        $update = $search.Updates.Item($i)
        $ids = @(foreach ($number in $update.KBArticleIDs) { 'KB' + $number })
        if (@($ids | Where-Object { $_ -in $Excluded }).Count) { continue }
        if (@($Packages).Count -eq 0 -or @($ids | Where-Object { $_ -in $Packages }).Count -gt 0) {
            $selected.Add(@{update=$update; label=("$($ids -join ', ') $($update.Title)").Trim()})
            foreach ($kb in $ids) { $matchesKb[$kb] = $true }
        }
    }
    $missing = @($Packages | Where-Object { -not $matchesKb.ContainsKey($_) })
    if ($missing.Count -gt 0) {
        $existing = @{}
        $installedSearch = $searcher.Search("IsInstalled=1 and Type='Software'")
        if ([int]$installedSearch.ResultCode -eq 2) {
            for ($i=0; $i -lt $installedSearch.Updates.Count; $i++) {
                foreach ($number in $installedSearch.Updates.Item($i).KBArticleIDs) { $existing['KB' + $number] = $true }
            }
        }
        $missing = @($missing | Where-Object { -not $existing.ContainsKey($_) })
    }
    $notes = [Collections.Generic.List[string]]::new()
    if ($missing.Count -gt 0) { $notes.Add('KB missing from both offered and installed updates: ' + ($missing -join ', ')) }
    $installed = [Collections.Generic.List[string]]::new()
    $systemInfo = New-Object -ComObject Microsoft.Update.SystemInfo
    $requiresReboot = [bool]$systemInfo.RebootRequired
    $errors = 0
    foreach ($row in $selected) {
        if ($requiresReboot) { $notes.Add('A restart is required before installing more updates.'); break }
        $update = $row.update
        try {
            if ($update.InstallationBehavior.CanRequestUserInput) {
                $notes.Add('Skipped interactive update: ' + $row.label)
                continue
            }
            if (-not $update.EulaAccepted) {
                if ($settings.PSObject.Properties['acceptEulas'] -and $settings.acceptEulas -eq $true) { $update.AcceptEula() }
                else { $notes.Add('License terms require local acceptance: ' + $row.label); continue }
            }
            $collection = New-Object -ComObject Microsoft.Update.UpdateColl
            $null = $collection.Add($update)
            if (-not $update.IsDownloaded) {
                $downloader = $session.CreateUpdateDownloader()
                $downloader.Updates = $collection
                $download = $downloader.Download()
                if ([int]$download.GetUpdateResult(0).ResultCode -ne 2) {
                    throw ('Download failed, HRESULT 0x{0:X8}' -f $download.GetUpdateResult(0).HResult)
                }
            }
            $installer = $session.CreateUpdateInstaller()
            $installer.Updates = $collection
            $installer.AllowSourcePrompts = $false
            if ($installer.RebootRequiredBeforeInstallation) {
                $requiresReboot = $true
                $notes.Add('Windows Update requires a restart before it can continue.')
                break
            }
            $install = $installer.Install()
            $detail = $install.GetUpdateResult(0)
            $requiresReboot = [bool]$install.RebootRequired
            if ([int]$detail.ResultCode -ne 2) { throw ('Installation failed, HRESULT 0x{0:X8}' -f $detail.HResult) }
            $installed.Add($row.label)
        } catch {
            $errors++
            $notes.Add($row.label + ': ' + $_.Exception.Message)
        }
    }
    $state = if ($errors -and -not $installed.Count) {'failed'} elseif ($notes.Count) {'action'} elseif ($installed.Count) {'installed'} else {'noop'}
    $message = if ($notes.Count) {$notes -join "`n"} elseif ($installed.Count) {'Windows Update reported a successful installation.'} else {'None of the selected Windows updates needed installation.'}
    return New-Result $state $message ($installed -join "`n") $requiresReboot
}

function Invoke-HiddenProcess([string]$Path, [string[]]$Arguments, [int]$TimeoutMs = -1) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Path
    $start.Arguments = ($Arguments | ForEach-Object {
        '"' + ($_ -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"'
    }) -join ' '
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = [Text.Encoding]::UTF8
    $start.StandardErrorEncoding = [Text.Encoding]::UTF8
    $process = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutMs)) {
            try { $process.Kill() } catch [InvalidOperationException] { }
            throw 'The agent subprocess timed out.'
        }
        @{code=$process.ExitCode;out=$stdout.GetAwaiter().GetResult();err=$stderr.GetAwaiter().GetResult()}
    } finally { $process.Dispose() }
}

function Get-GoExecutable {
    $binary = Join-Path $directory 'patchplan-windows-inventory.exe'
    foreach ($path in @($directory,$binary)) {
        if ((Get-Item -LiteralPath $path -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected reparse point.' }
    }
    if (-not $script:inventoryHash -or (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash -ne $script:inventoryHash) { throw 'Install the verified local helper.' }
    return $binary
}

function Test-GoRuntime {
    if (-not $script:inventoryHash -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { return $false }
    $script:goRuntimeStep = 'resolve-runtime'
    $binary = Get-GoExecutable
    try {
        $script:goRuntimeStep = 'launch-runtime-check'
        $probe = Invoke-HiddenProcess $binary @('--check-runtime') 15000
        $script:goRuntimeStep = 'validate-runtime-check'
        if ($probe.code -ne 0 -or $probe.out.Trim() -ne 'patchplan-windows-go:1') {
            throw 'The Go executable failed its runtime check.'
        }
        return $true
    } finally {
        # The local executable is immutable.
    }
}

function Initialize-GoRuntime([string]$RunnerPath) {
    try { $script:goReady = Test-GoRuntime }
    catch {
        Write-RunnerLog 'go-runtime-failed' @{version=$agentVersion}
        $script:goReady = $false
        return $false
    }
    return $script:goReady
}

function Invoke-CentralWindowsScan {
    $claim = Invoke-JobApi 'poll' @{trivy=@{action='claim'}}
    if (-not $claim.id) { return }
    try {
        $scan = Invoke-HiddenProcess (Get-GoExecutable) @('--evidence') 90000
        if ($scan.code -ne 0 -or -not $scan.out.Trim() -or [Text.Encoding]::UTF8.GetByteCount($scan.out) -gt 750000) { throw 'Windows registry inventory failed or exceeded the request limit.' }
        $evidence = ConvertFrom-Json -InputObject $scan.out
    } catch {
        Write-RunnerFailure $_
        $evidence = @{platform='windows';failed=$true}
    }
    $null = Invoke-JobApi 'poll' @{trivy=@{action='evidence';id=$claim.id;evidence=$evidence}}
}

function Invoke-GoJob($Offer) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Get-GoExecutable
    # Win32 filenames cannot contain quotes. These are resolved file paths.
    $start.Arguments = '--run-job "{0}" "{1}" "{2}" "{3}"' -f (Get-Process -Id $PID).Path,$PSCommandPath,$Config,$settings.channel
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardError = $true
    $start.StandardErrorEncoding = [Text.Encoding]::UTF8
    $process = Start-HomeUtf8InputProcess $start
    try {
        $stderr = $process.StandardError.ReadToEndAsync()
        $json = if ($null -eq $Offer) { 'null' } else { ConvertTo-Json -InputObject $Offer -Depth 10 -Compress }
        Send-HomeUtf8ProcessInput $process $json
        $process.WaitForExit()
        # 10 hold active, 11 previous job still executing, 12 result kept for later delivery:
        # expected states, not failures. Inventory continues in this run (N-08).
        $known = @{10='go-job-held';11='go-job-still-active';12='go-job-undelivered'}
        if ($known.ContainsKey($process.ExitCode)) {
            Write-RunnerLog $known[$process.ExitCode] @{exitCode=$process.ExitCode}
            return $process.ExitCode
        }
        if ($process.ExitCode -ne 0) {
            $diagnostic = $stderr.GetAwaiter().GetResult().Trim()
            if ($diagnostic -match 'Windows adapter operation (claim|report|execute|boot|reboot) (failed|timed out|returned invalid JSON)(: exit status -?[0-9]+)?') {
                Write-RunnerLog 'go-job-process-failed' @{exitCode=$process.ExitCode;detail=$Matches[0]}
            } else {
                Write-RunnerLog 'go-job-process-failed' @{exitCode=$process.ExitCode}
            }
            throw 'The Windows Go job process failed. Its job journal has been retained.'
        }
        return 0
    } finally { $process.Dispose() }
}

function Request-WindowsRestart {
    Write-RunnerLog 'restart-requested'
    & "$env:SystemRoot\System32\shutdown.exe" /r /t 0 | Out-Null
    $code = $LASTEXITCODE
    Write-RunnerLog 'restart-command-result' @{exitCode=$code}
    return $code
}

function Invoke-GoWorker([string]$Operation) {
    [Console]::InputEncoding = [Text.UTF8Encoding]::new($false,$true)
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    $ProgressPreference = 'SilentlyContinue'
    $WarningPreference = 'SilentlyContinue'
    $requestJson = [Console]::In.ReadToEnd()
    $request = if ($requestJson -ne 'null') { ConvertFrom-Json -InputObject $requestJson }
    return (Invoke-GoOperation $Operation $request)
}

# One operation for the Go job engine. The engine decides when; local policy and Guard decide if.
function Invoke-GoOperation([string]$Operation, $request) {
    switch ($Operation) {
        'claim' { Invoke-JobApi 'poll' @{claim=@{id=$request.id;reservation=$request.reservation}} }
        'report' {
            $payload = @{}
            foreach ($property in $request.PSObject.Properties) { $payload[$property.Name] = $property.Value }
            # Return the HTTP status so the Go engine can classify the delivery (N-08).
            try { Invoke-JobApi 'report' $payload }
            catch {
                $status = Get-HttpStatus $_.Exception
                if ($status -ge 400 -and $status -le 599) { @{ok=$false;httpStatus=$status} } else { throw }
            }
        }
        'boot' { Get-BootIdentity }
        'reboot' {
            # The engine has journaled the restart before this step and never repeats it. Guard
            # admits the job here, once. null means that Windows accepted the restart request.
            $executorLock = Lock-Executor
            try {
                if ($request.action -ne 'reboot' -or -not (Test-JobPackages $request)) {
                    return New-Result 'action' 'Invalid restart job.' -Code 'GUARD_JOB_INVALID'
                }
                $denial = Get-MaintenanceDenial $request
                if ($denial) { return New-Result 'action' ('Local maintenance denied: '+$denial) -Code $denial }
                $code = Request-WindowsRestart
                if ($code -ne 0) { return New-Result 'failed' ('shutdown.exe returned code ' + $code) -Code 'RESTART_FAILED' }
                return $null
            } finally { $executorLock.Dispose() }
        }
        'execute' {
            # Held for the whole step; never released early, never killed (H-10). Validation
            # failures before any change return an explicit action result. Any exception makes
            # the worker fail, and the Go engine then reports unknown and sets a hold (N-13).
            $executorLock = Lock-Executor
            try {
                if ($request.action -ne $settings.channel -or -not (Test-JobPackages $request)) {
                    return New-Result 'action' 'Invalid job action or package list.' -Code 'GUARD_JOB_INVALID'
                }
                $denial = Get-MaintenanceDenial $request
                if ($denial) { return New-Result 'action' ('Local maintenance denied: '+$denial) -Code $denial }
                $packages = [string[]]@($request.packages)
                $excluded = @()
                if ($request.PSObject.Properties['excluded'] -and $null -ne $request.excluded) { $excluded = [string[]]@($request.excluded) }
                if ($settings.channel -eq 'windows-update') {
                    Invoke-WindowsUpdates -Packages $packages -Excluded $excluded
                } else {
                    Update-SystemWinGetPackages -Packages $packages -Excluded $excluded
                }
            } finally { $executorLock.Dispose() }
        }
    }
}

function Import-PatchplanWinGetModule {
    $modulesRoot = Join-Path $env:ProgramFiles 'PowerShell\Modules\Microsoft.WinGet.Client'
    $manifest = Get-ChildItem -LiteralPath $modulesRoot -Filter 'Microsoft.WinGet.Client.psd1' -Recurse -File |
        Where-Object { $_.Directory.Name -match '^\d+\.\d+\.\d+(\.\d+)?$' } |
        Sort-Object -Property { [version]$_.Directory.Name } -Descending | Select-Object -First 1
    if (-not $manifest) { throw 'Microsoft.WinGet.Client is missing from the machine-wide module directory.' }
    Import-Module -Name $manifest.FullName -Global -ErrorAction Stop
}

function Update-SystemWinGetPackages([string[]]$Packages, [string[]]$Excluded = @()) {
    if (-not [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem -or
        -not $settings.PSObject.Properties['acceptWinget'] -or $settings.acceptWinget -ne $true) {
        return New-Result 'failed' 'SYSTEM and locally accepted WinGet agreements are required.'
    }
    if (@($Packages).Count -gt 50 -or @($Excluded).Count -gt 2500 -or @(@($Packages)+@($Excluded) | Where-Object { $null -ne $_ -and -not (Test-PackageName 'winget' $_) }).Count -gt 0) {
        return New-Result 'failed' 'Invalid WinGet package ID.' -Code 'GUARD_PACKAGE_INVALID'
    }
    Import-PatchplanWinGetModule
    $before = @(Get-WinGetPackage -AcceptSourceAgreements)
    $candidates = @($before | Where-Object { $_.IsUpdateAvailable -and $_.Id -notin $Excluded -and (@($Packages).Count -eq 0 -or $_.Id -in $Packages) })
    $notes = [Collections.Generic.List[string]]::new()
    $changed = [Collections.Generic.List[string]]::new()
    foreach ($pkg in $Packages) {
        if (-not @($before | Where-Object { $_.Id -eq $pkg }).Count) { $notes.Add("Package $pkg was not found among installed system applications.") }
    }
    $needsReboot = $false
    $failures = 0
    foreach ($pkg in $candidates) {
        try {
            $update = Update-WinGetPackage -PSCatalogPackage $pkg -Mode Silent -Scope System -AcceptPackageAgreements -Confirm:$false
            if ($null -ne $update -and $update.PSObject.Properties['RebootRequired'] -and $update.RebootRequired) { $needsReboot = $true }
            if ($null -ne $update -and $update.PSObject.Properties['Status'] -and [string]$update.Status -ne 'Ok') {
                $notes.Add("$($pkg.Id) returned status $($update.Status).")
            }
            $after = @(Get-WinGetPackage -Id $pkg.Id -MatchOption EqualsCaseInsensitive -AcceptSourceAgreements |
                Where-Object { $_.Source -eq $pkg.Source })
            if ($after.Count -eq 1 -and $after[0].InstalledVersion -and $after[0].InstalledVersion -ne $pkg.InstalledVersion) {
                $changed.Add("$($pkg.Id) $($pkg.InstalledVersion) -> $($after[0].InstalledVersion)")
            } else { $notes.Add("Could not confirm a version change for $($pkg.Id).") }
        } catch { $failures++; $notes.Add("$($pkg.Id): " + $_.Exception.Message) }
    }
    $state = if ($failures -and -not $changed.Count) {'failed'} elseif ($notes.Count) {'action'} elseif ($changed.Count) {'installed'} else {'noop'}
    $message = if ($notes.Count) {$notes -join "`n"} elseif ($changed.Count) {'WinGet reported version changes for system-installed applications.'} else {'No applicable system-wide upgrades were found.'}
    return New-Result $state $message ($changed -join "`n") $needsReboot
}

function Assert-HomePrivatePath([string]$Path) {
    $current=$Path
    while ($current) {
        if ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Unsafe Home path.'}
        $current=Split-Path -Parent $current
    }
    $acl=Get-Acl -LiteralPath $Path
    $trusted=@('S-1-5-18','S-1-5-32-544')
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) {throw 'Unsafe Home owner.'}
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted) {throw 'Unsafe Home permissions.'}
    }
}
$pins='C:\Program Files\Patchplan Home Guard'
# Validate private paths before loading credentials, log files or helper code.
$Config=[IO.Path]::GetFullPath($Config)
if ($Config -ne (Join-Path $PSScriptRoot 'runner.json')) {throw 'Unexpected Home configuration path.'}
foreach ($protected in @($PSScriptRoot,$pins,$Config,(Join-Path $pins 'home.id'),(Join-Path $pins 'manifest.json'))) {Assert-HomePrivatePath $protected}
foreach ($leaf in 'runner.log','runner.log.1','runner.lock','go-job.lock','pending-go.json','last-result.json',
        'hold.json','diagnostic.json','executor.lock','last-result-go.json') {
    $local=Join-Path $PSScriptRoot $leaf
    if (Test-Path -LiteralPath $local) {Assert-HomePrivatePath $local}
}
$manifestFile=Join-Path $pins 'manifest.json'
if ((Get-FileHash -LiteralPath $manifestFile).Hash -ne (Get-Content -LiteralPath "$pins\home.id")) { throw 'Home manifest changed' }
$manifest=Get-Content -Raw -LiteralPath $manifestFile | ConvertFrom-Json
if ($manifest.profile -cne 'home' -or $manifest.target -cne 'windows-amd64') {throw 'Wrong Home runtime'}
foreach ($file in 'Runner.ps1','Transport.ps1','Inventory.ps1','patchplan-windows-inventory.exe','patchplan-guard.exe') {
    $parent=if ($file -eq 'patchplan-guard.exe') {$pins} else {$PSScriptRoot}
    Assert-HomePrivatePath (Join-Path $parent $file)
    if ((Get-FileHash -LiteralPath (Join-Path $parent $file)).Hash -ne $manifest.files.$file) {throw 'Home runtime changed'}
}
$Config = [IO.Path]::GetFullPath($Config)
$directory = Split-Path -Parent $Config
if (-not $InventoryOnly) { $script:runnerLog = Join-Path $directory 'runner.log' }
try {
    $settings = Get-Content -LiteralPath $Config -Raw -Encoding UTF8 | ConvertFrom-Json
    $tls = if ($settings.PSObject.Properties['tlsPolicy']) { [string]$settings.tlsPolicy } else { 'SystemDefault' }
    if ($tls -notin 'Tls12','Tls13','SystemDefault') { throw 'Invalid agent TLS policy.' }
    $uri = [Uri]$settings.url
    $allowHttp = $settings.PSObject.Properties['allowHttp'] -and
        ($settings.allowHttp -is [bool]) -and $settings.allowHttp
    if ((($uri.Scheme -ne 'https') -and -not ($uri.Scheme -eq 'http' -and ($uri.IsLoopback -or $allowHttp))) -or
        $uri.AbsolutePath -ne '/' -or $uri.Query -or $uri.Fragment -or $uri.UserInfo) { throw 'Enter an HTTPS origin without a path. LAN HTTP requires explicit test mode.' }
    if ($settings.token -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid agent token.' }
    if ($settings.channel -notin 'windows-update','winget') { throw 'Invalid agent channel.' }
    . (Join-Path $PSScriptRoot 'Transport.ps1')
    if ($GoWorker) {
        $result = Invoke-GoWorker $GoWorker
        if ($null -eq $result) { 'null' } else { ConvertTo-Json -InputObject $result -Depth 10 -Compress }
        return
    }
    if ($InventoryOnly) {
        . (Join-Path $PSScriptRoot 'Inventory.ps1')
        if ($InventoryJson) {
            [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
            $snapshot = Get-PatchplanInventory
            ConvertTo-Json -InputObject $snapshot -Depth 15 -Compress
        } else {
            Get-PatchplanInventory
        }
        return
    }
} catch {
    Write-RunnerFailure $_
    throw
}
$lockPath = Join-Path $directory 'runner.lock'
try { $lock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) }
catch [IO.IOException] {
    if (($_.Exception.HResult -band 0xffff) -in 32,33) { Write-RunnerLog 'lock-busy'; exit 0 }
    Write-RunnerFailure $_
    throw
} catch {
    Write-RunnerFailure $_
    throw
}
try {
    $transport = if (!$settings.PSObject.Properties['tlsTransport'] -and $tls -ne 'SystemDefault' -and $GoWorker -notin 'claim','report' -and (Get-PatchplanCurl)) { 'curl' } else { 'dotnet' }
    Write-RunnerLog 'started' @{transport=$transport;system=[Security.Principal.WindowsIdentity]::GetCurrent().IsSystem;tls=$tls;channel=$settings.channel}
    $goJournal = Join-Path $directory 'pending-go.json'
    # The Go engine owns the only job journal and state machine, including restarts. Jobs are refused
    # (offers ignored, nothing claimed) while a journal is pending or a local hold exists.
    # Inventory always continues.
    $jobBlocked = $false
    if (Test-Path -LiteralPath $goJournal) {
        try { $null = Invoke-GoJob $null } catch { Write-RunnerFailure $_ }
        if (Test-Path -LiteralPath $goJournal) { $jobBlocked = $true }
    }
    if (Get-LocalHold) { $jobBlocked = $true }

    if (-not (Initialize-GoRuntime $PSCommandPath)) { return }
    $windowsEvidence = $settings.channel -eq 'windows-update' -and $script:goReady
    $reply = Invoke-JobApi 'poll' @{agentVersion=$agentVersion;trivyEvidence=$windowsEvidence;inventoryAttemptProtocol=$true;packageExceptions=$true;wantInstalledPackages=$true;reserveJob=$true}
    if ($null -eq $reply.job -and -not $reply.PSObject.Properties['removal'] -and $reply.PSObject.Properties['inventoryDue'] -and $reply.inventoryDue) {
        $attempt = if ($reply.PSObject.Properties['inventoryAttempt']) { $reply.inventoryAttempt } else { $null }
        if ($attempt) {
            $start = Invoke-JobApi 'poll' @{inventoryStart=$attempt}
            if (-not $start.inventoryStartAccepted) { return }
        }
        $scanFailure = $null
        try {
            $executable = (Get-Process -Id $PID).Path
            $scan = Invoke-HiddenProcess $executable @('-NoLogo','-NoProfile','-NonInteractive',
                '-File',$PSCommandPath,'-Config',$Config,'-InventoryOnly','-InventoryJson') 120000
            if ($scan.code -ne 0 -or -not $scan.out.Trim()) {
                Write-RunnerLog 'inventory-process-failed' @{exitCode=$scan.code;stdoutLength=$scan.out.Length;stderrLength=$scan.err.Length}
                throw ('The Windows inventory process returned no usable results (exit code {0}).' -f $scan.code)
            }
            $snapshot = ConvertFrom-Json -InputObject $scan.out
        } catch {
            $scanFailure = [string]$_.Exception.Message
            if (-not $scanFailure) { $scanFailure = 'The inventory scan failed or timed out.' }
            if ($scanFailure.Length -gt 900) { $scanFailure = $scanFailure.Substring(0,900) }
            Write-RunnerLog 'inventory-failed' @{message=$scanFailure}
        }
        $inventoryPayload = @{packageExceptions=$true;wantInstalledPackages=$true;reserveJob=$true;trivyEvidence=$windowsEvidence}
        if ($attempt) { $inventoryPayload.inventoryAttempt = $attempt }
        if ($scanFailure) { $inventoryPayload.inventoryFailure = $scanFailure }
        else { $inventoryPayload.inventory = $snapshot }
        $reply = Invoke-JobApi 'poll' $inventoryPayload
        if (-not $reply.PSObject.Properties['inventorySuperseded'] -and $null -eq $scanFailure -and $reply.PSObject.Properties['inventoryAccepted'] -and $reply.inventoryAccepted -eq $false) {
            Write-Warning 'Patchplan rejected the inventory report.'
        }
    }
    if ($reply.PSObject.Properties['removal'] -and $reply.removal) {
        if ([string]$reply.removal.id -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$') { throw 'Invalid host removal identifier.' }
        throw 'Remote removal disabled.'
    }
    if ($windowsEvidence -and $reply.PSObject.Properties['trivyDue'] -and $reply.trivyDue) {
        Invoke-CentralWindowsScan
        return
    }
    $job = $reply.job
    if ($null -eq $job) { return }
    if ($jobBlocked) {
        # Nothing is claimed: the reservation lapses on the server (T12).
        Write-RunnerLog 'job-ignored' @{reason='local hold or pending journal'}
        return
    }
    # Claim, journal, execution or restart, delivery and recovery: one engine for every action.
    if (-not (Test-JobPackages $job)) { throw 'Invalid job action or package list.' }
    $null = Invoke-GoJob $job
} catch {
    Write-RunnerFailure $_
    throw
} finally { $lock.Dispose() }
