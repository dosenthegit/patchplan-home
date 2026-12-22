#Requires -Version 5.1
# K38: the PowerShell half of a restart job. Runs the production worker with simulated Guard, clock
# and shutdown; nothing restarts. The state machine itself is tested in agents/windows/go/job.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$source = Join-Path (Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'agents') 'windows') 'Runner.ps1'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
foreach ($name in 'New-Result','Test-LocalAction','Test-LocalJob','Test-JobPackages','Test-PackageName','Get-MaintenanceDenial','Lock-Executor','Invoke-GoOperation') {
    $fn = $ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name}.GetNewClosure(),$true)
    if (-not $fn) { throw "Missing runner function: $name" }
    . ([scriptblock]::Create($fn.Extent.Text))
}
function Write-RunnerLog { }
$script:calls = [Collections.Generic.List[string]]::new()
$script:guard = ''; $script:shutdown = 0
function Get-GuardDenial($Mode,$Offer) { $script:calls.Add('guard-' + $Mode); return $script:guard }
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
    # An installation step holds executor.lock: the worker fails before Guard and before any request.
    $held = [IO.File]::Open((Join-Path $directory 'executor.lock'),'OpenOrCreate','ReadWrite','None')
    try {
        $failed = $false
        try { $null = Invoke-Case 'reboot' $true 60 '' 0 } catch { $failed = $_.Exception.Message -match 'still running' }
        if (-not $failed -or $script:calls.Count) { throw 'Restart requested during an installation.' }
    } finally { $held.Dispose() }
    Write-Output 'PASS: Windows restart worker: one Guard admission, one request, denial, expiry, refusal and running installation.'
} finally { Remove-Item -LiteralPath $directory -Recurse -Force }
