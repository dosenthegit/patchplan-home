#Requires -Version 5.1
# the PowerShell half of a restart job. Runs the production worker with simulated Guard, clock
# and shutdown; nothing restarts. The state machine itself is tested in agents/windows/go/job.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$source = Join-Path (Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'agents') 'windows') 'Runner.ps1'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
foreach ($name in 'New-Result','Test-LocalAction','Test-LocalJob','Test-JobPackages','Test-PackageName','Get-MaintenanceDenial','Lock-Executor','Test-LockConflict','Invoke-GoOperation') {
    $fn = $ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name}.GetNewClosure(),$true)
    if (-not $fn) { throw "Missing runner function: $name" }
    . ([scriptblock]::Create($fn.Extent.Text))
}
function Write-RunnerLog { }
if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
    # Development on another system: the same lock conflict has another number there.
    function Test-LockConflict($Exception) { while ($Exception.InnerException) { $Exception = $Exception.InnerException }; return ($Exception -is [IO.IOException] -and $Exception.Message -match 'being used by another process') }
}
$script:calls = [Collections.Generic.List[string]]::new()
$script:guard = ''; $script:shutdown = 0
function Get-GuardDenial($Offer) { $script:calls.Add('guard-admit'); return $script:guard }
function Request-WindowsRestart { $script:calls.Add('shutdown'); return $script:shutdown }
$directory = Join-Path ([IO.Path]::GetTempPath()) ('patchplan-restart-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $directory
$uri = [uri]'https://example.test'
function Invoke-Case([string]$Action,[bool]$Allowed,[long]$Seconds,[string]$Guard,[int]$Shutdown,[string]$Channel='windows-update') {
    $script:calls.Clear(); $script:guard = $Guard; $script:shutdown = $Shutdown
    $script:settings = [pscustomobject]@{channel=$Channel;profile='managed';allowPatch=$true;allowPatchAll=$true;allowReboot=$Allowed}
    $offer = @{id='12345678-1234-1234-1234-123456789012';reservation=('a'*32);action=$Action;packages=@();excluded=$null
        deadline=[DateTimeOffset]::UtcNow.AddSeconds($Seconds).ToUnixTimeMilliseconds()} | ConvertTo-Json -Compress
    return (Invoke-GoOperation 'reboot' (ConvertFrom-Json -InputObject $offer))
}
function Assert-Case([string]$What,$Result,[string]$State,[string]$Code,[string]$Calls) {
    $actualState = if ($null -eq $Result) { '' } else { $Result.state }
    $actualCode = if ($null -eq $Result) { '' } else { $Result.code }
    if ($actualState -cne $State -or $actualCode -cne $Code -or ($script:calls -join ',') -cne $Calls) {
        throw ("{0}: state '{1}' code '{2}' calls '{3}'" -f $What,$actualState,$actualCode,($script:calls -join ','))
    }
}
try {
    # Exactly one Guard admission and one restart request; null tells the engine that Windows accepted it.
    Assert-Case 'allowed' (Invoke-Case 'reboot' $true 60 '' 0) '' '' 'guard-admit,shutdown'
    Assert-Case 'local policy' (Invoke-Case 'reboot' $false 60 '' 0) 'action' 'REBOOT_NOT_ALLOWED' ''
    Assert-Case 'Guard denial' (Invoke-Case 'reboot' $true 60 'GUARD_REPLAY_OR_RATE_LIMIT' 0) 'action' 'GUARD_REPLAY_OR_RATE_LIMIT' 'guard-admit'
    Assert-Case 'expired window' (Invoke-Case 'reboot' $true -5 '' 0) 'action' 'START_WINDOW_EXPIRED' ''
    Assert-Case 'refused by Windows' (Invoke-Case 'reboot' $true 60 '' 5) 'failed' 'RESTART_FAILED' 'guard-admit,shutdown'
    Assert-Case 'patch job sent as restart' (Invoke-Case 'windows-update' $true 60 '' 0) 'action' 'GUARD_JOB_INVALID' ''
    Assert-Case 'WinGet channel' (Invoke-Case 'reboot' $true 60 '' 0 'winget') 'action' 'GUARD_JOB_INVALID' ''
    # A failure before the request is an explicit refusal, never an open restart: an installation
    # step that holds executor.lock, and a Guard that cannot answer.
    $held = [IO.File]::Open((Join-Path $directory 'executor.lock'),'OpenOrCreate','ReadWrite','None')
    try { Assert-Case 'running installation' (Invoke-Case 'reboot' $true 60 '' 0) 'action' 'PACKAGE_MANAGER_BUSY' '' } finally { $held.Dispose() }
    function Get-GuardDenial($Offer) { throw 'Guard is missing.' }
    Assert-Case 'Guard failure' (Invoke-Case 'reboot' $true 60 '' 0) 'action' 'LOCAL_POLICY_DENIED' ''

    # Local release of a restart that was not observed: only that hold passes a waiting restart, and
    # only after the restart was cancelled. Production functions, simulated host.
    $maint = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'packaging') 'Maint-Windows.ps1'),[ref]$tokens,[ref]$errors)
    $deploy = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'packaging') 'Windows-Deployment.ps1'),[ref]$tokens,[ref]$errors)
    foreach ($name in 'Assert-HomeIdle','Get-HoldField','Invoke-ReleaseHold') {
        $fn = $(if ($name -eq 'Assert-HomeIdle') { $deploy } else { $maint }).Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name}.GetNewClosure(),$true)
        . ([scriptblock]::Create($fn.Extent.Text))
    }
    function Assert-Private { }
    function Confirm-Local { }
    function Test-Path { param([Parameter(Position=0)][string]$Path,[string]$LiteralPath) if ($Path -like 'HKLM:*') { return $false } return (Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath) }
    function New-Object { return [pscustomobject]@{IsBusy=$false} }
    function Get-HomeMaintenanceState([string]$Directory,[switch]$LockHeld) { return $script:state }
    function Stop-WaitingRestart { $script:calls.Add('cancel'); return $script:cancel }
    $runtime = $directory; $PackageStateRepaired = $false
    $waiting = [pscustomobject]@{journal='none';mutationActive=$true;restartPending=$true}
    foreach ($case in @(
        @('RESTART_NOT_OBSERVED',3,$waiting,0,'','cancel'),
        @('RESTART_NOT_OBSERVED',3,$waiting,1116,'','cancel'),
        @('RESTART_NOT_OBSERVED',3,([pscustomobject]@{journal='result';restartPending=$true}),0,'','cancel'),
        @('RESTART_NOT_OBSERVED',3,$waiting,5,'could not be cancelled','cancel'),
        @('RESTART_NOT_OBSERVED',3,([pscustomobject]@{journal='none';mutationActive=$true}),0,'may still be running',''),
        @('RESTART_NOT_OBSERVED',3,([pscustomobject]@{journal='reboot';restartPending=$true}),0,'may still happen',''),
        @('OUTCOME_UNKNOWN',3,$waiting,0,'may still happen',''),
        @('OUTCOME_UNKNOWN',0,$null,0,'',''))) {
        $HoldCode = $case[0]; $script:state = @{code=$case[1];info=$case[2]}; $script:cancel = $case[3]; $script:calls.Clear()
        $hold = Join-Path $directory 'hold.json'
        [IO.File]::WriteAllText($hold,(@{schema=1;code=$HoldCode;since=1} | ConvertTo-Json -Compress))
        $message = ''
        try { Invoke-ReleaseHold 6>$null } catch { $message = $_.Exception.Message }
        $kept = [IO.File]::Exists($hold)
        if ($kept -ne [bool]$case[4] -or $message -notmatch $case[4] -or ($script:calls -join ',') -cne $case[5]) {
            throw ("release {0}: '{1}', hold kept {2}, calls '{3}'" -f ($case[0..1] -join '/'),$message,$kept,($script:calls -join ','))
        }
    }
    Write-Output 'PASS: Windows restart worker: one Guard admission, one request, denial, expiry, refusal, running installation and local release.'
} finally { Remove-Item -LiteralPath $directory -Recurse -Force }
