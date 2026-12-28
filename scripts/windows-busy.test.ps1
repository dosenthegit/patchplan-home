#Requires -Version 5.1
# 3.4.1: when the Windows worker says that a job may be tried again, and when never. The production functions
# of Runner.ps1 run with a simulated Windows Update Agent, WinGet module and Guard. The file locks and the
# installer mutex are real. Nothing is installed.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$source = Join-Path (Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'agents') 'windows') 'Runner.ps1'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
foreach ($name in 'New-Result','New-BusyResult','Test-LocalAction','Test-LocalJob','Test-JobPackages','Test-PackageName','Get-MaintenanceDenial','Lock-Executor',
    'Test-LockConflict','Test-InstallerTransaction','Get-InstallRefusal','Invoke-WindowsUpdates','Update-SystemWinGetPackages','Invoke-GoOperation','Invoke-JobApi') {
    $fn = $ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name}.GetNewClosure(),$true)
    if (-not $fn) { throw "Missing runner function: $name" }
    $text = $fn.Extent.Text
    # The only change: this test does not run as SYSTEM.
    if ($name -eq 'Update-SystemWinGetPackages') { $text = $text.Replace('[Security.Principal.WindowsIdentity]::GetCurrent().IsSystem','$true') }
    . ([scriptblock]::Create($text))
}
$script:log = [Collections.Generic.List[string]]::new()
function Write-RunnerLog([string]$Event,$Details) { $script:log.Add($Event + ' ' + ($Details | ConvertTo-Json -Compress)) }
function Get-GuardDenial($Offer) { $script:calls.Add('guard'); return $script:guard }
function Assert-HomePrivatePath([string]$Path) { if ($script:unsafe) { throw 'Unsafe Home owner.' } }
function Import-PatchplanWinGetModule { }

# --- simulated Windows Update Agent and WinGet ---------------------------------------------------
$script:calls = [Collections.Generic.List[string]]::new()
$script:busy = @($false); $script:fail = @{}; $script:guard = ''; $script:unsafe = $false
function Add-Method($Object,[string]$Name,[scriptblock]$Body) { $Object | Add-Member -MemberType ScriptMethod -Name $Name -Value $Body -PassThru | Out-Null }
function New-List([object[]]$Items) { $list = [pscustomobject]@{Count=$Items.Count;Items=$Items}; Add-Method $list 'Item' { param($i) $this.Items[$i] }; return $list }
function New-Update([string]$Kb,[bool]$Eula=$true) {
    $u = [pscustomobject]@{KBArticleIDs=@($Kb.Substring(2));Title='Update';InstallationBehavior=[pscustomobject]@{CanRequestUserInput=$false};EulaAccepted=$Eula;IsDownloaded=$true}
    Add-Method $u 'AcceptEula' { $script:calls.Add('eula') }
    return $u
}
function New-Installer {
    $i = [pscustomobject]@{Updates=$null;AllowSourcePrompts=$true;RebootRequiredBeforeInstallation=$false}
    $i | Add-Member -MemberType ScriptProperty -Name IsBusy -Value {
        $script:calls.Add('isbusy'); $now = $script:busy[0]; if ($script:busy.Count -gt 1) { $script:busy = @($script:busy[1..($script:busy.Count-1)]) }
        if ($now -is [string]) { throw $now }; return $now }
    Add-Method $i 'Install' {
        $kb = 'KB' + $this.Updates.Items[0].KBArticleIDs[0]; $script:calls.Add('install ' + $kb)
        $code = if ($script:fail.ContainsKey($kb)) { 4 } else { 2 }
        $r = [pscustomobject]@{RebootRequired=$false;Code=$code}
        Add-Method $r 'GetUpdateResult' { param($n) [pscustomobject]@{ResultCode=$this.Code;HResult=-2145124330} } # 0x80240016 WU_E_INSTALL_NOT_ALLOWED
        return $r }
    return $i
}
function New-Object {
    param([string]$ComObject)
    switch ($ComObject) {
        'Microsoft.Update.Session' {
            $s = [pscustomobject]@{ClientApplicationID=''}
            Add-Method $s 'CreateUpdateSearcher' { $x = [pscustomobject]@{}; Add-Method $x 'Search' { param($q) [pscustomobject]@{ResultCode=2;Updates=(New-List $script:offers)} }; $x }
            Add-Method $s 'CreateUpdateInstaller' { New-Installer }
            return $s }
        'Microsoft.Update.SystemInfo' { return [pscustomobject]@{RebootRequired=$false} }
        'Microsoft.Update.UpdateColl' { $c = [pscustomobject]@{Items=[Collections.Generic.List[object]]::new()}; Add-Method $c 'Add' { param($u) $this.Items.Add($u); 0 }; return $c }
        default { throw "Unexpected object $ComObject" }
    }
}
$script:versions = @{}
function Get-WinGetPackage {
    param([string]$Id,[string]$MatchOption,[switch]$AcceptSourceAgreements)
    foreach ($k in ($script:versions.Keys | Sort-Object)) { if (-not $Id -or $k -eq $Id) { [pscustomobject]@{Id=$k;InstalledVersion=$script:versions[$k];IsUpdateAvailable=$true;Source='winget'} } }
}
function Update-WinGetPackage {
    param($PSCatalogPackage,$Mode,$Scope,[switch]$AcceptPackageAgreements,[switch]$Confirm)
    $script:calls.Add('winget ' + $PSCatalogPackage.Id)
    if ($script:fail.ContainsKey($PSCatalogPackage.Id)) { throw 'Installer failed: another installation is in progress (1618)' }
    $script:versions[$PSCatalogPackage.Id] = '2'
    return [pscustomobject]@{Status='Ok';RebootRequired=$false}
}

$root = Join-Path ([IO.Path]::GetTempPath()) ('patchplan-busy-' + [guid]::NewGuid().ToString('N'))
$wu = Join-Path $root 'PatchplanHomeAgent - Windows Update'; $winget = Join-Path $root 'PatchplanHomeAgent - WinGet System'
$null = New-Item -ItemType Directory -Path $wu,$winget
$uri = [uri]'https://example.test'
function Invoke-Worker([string]$Channel,[string[]]$Packages) {
    $script:calls.Clear()
    $script:directory = if ($Channel -eq 'winget') { $winget } else { $wu }
    $script:settings = [pscustomobject]@{channel=$Channel;profile='managed';allowPatch=$true;allowPatchAll=$true;allowReboot=$true;acceptWinget=$true;acceptEulas=$true;token='t'}
    $offer = @{id='12345678-1234-1234-1234-123456789012';reservation=('a'*32);action=$Channel;packages=$Packages;excluded=$null;attempt=2
        deadline=[DateTimeOffset]::UtcNow.AddSeconds(60).ToUnixTimeMilliseconds()} | ConvertTo-Json -Compress
    return (Invoke-GoOperation 'execute' (ConvertFrom-Json -InputObject $offer))
}
function Assert-Result([string]$What,$Result,[string]$State,[string]$Code,[bool]$Safe,[string]$Calls) {
    $isSafe = $Result.ContainsKey('retryDisposition') -and $Result.retryDisposition -ceq 'SAFE_PRE_MUTATION_BUSY'
    if ($Result.state -cne $State -or $Result.code -cne $Code -or $isSafe -ne $Safe -or ($script:calls -join ',') -cne $Calls) {
        throw ("{0}: {1} calls '{2}'" -f $What,($Result | ConvertTo-Json -Compress),($script:calls -join ','))
    }
    if ($isSafe -and ($Result.installed -or $Result.packageOutput -or $Result.reboot)) { throw "$What`: a safe result contains a change" }
}
function Open-Lock([string]$Folder) { return [IO.File]::Open((Join-Path $Folder 'executor.lock'),'OpenOrCreate','ReadWrite','None') }
if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
    # Development on another system: the same lock conflict has another number there.
    function Test-LockConflict($Exception) { while ($Exception.InnerException) { $Exception = $Exception.InnerException }; return ($Exception -is [IO.IOException] -and $Exception.Message -match 'being used by another process') }
}
try {
    $script:offers = @((New-Update 'KB5000001'),(New-Update 'KB5000002'))
    # W-01: the Windows Update Agent is busy before the first change. Not even a license is accepted.
    $script:busy = @($true)
    Assert-Result 'WUA busy' (Invoke-Worker 'windows-update' @('KB5000001')) 'action' 'PACKAGE_MANAGER_BUSY' $true 'guard,isbusy'
    $script:offers = @((New-Update 'KB5000001' $false))
    Assert-Result 'WUA busy before a license' (Invoke-Worker 'windows-update' @()) 'action' 'PACKAGE_MANAGER_BUSY' $true 'guard,isbusy'
    $script:busy = @('access denied')
    Assert-Result 'WUA state unreadable' (Invoke-Worker 'windows-update' @()) 'action' 'PACKAGE_STATE_UNREADABLE' $false 'guard,isbusy'
    $script:busy = @($false); $script:offers = @((New-Update 'KB5000001'),(New-Update 'KB5000002'))
    Assert-Result 'WUA free' (Invoke-Worker 'windows-update' @()) 'installed' '' $false 'guard,isbusy,install KB5000001,install KB5000002'
    # W-05: the second update of a batch meets another installation. The batch is not repeated.
    $script:busy = @($false,$true); $script:fail = @{KB5000002=1}
    $r = Invoke-Worker 'windows-update' @()
    Assert-Result 'partial batch' $r 'action' '' $false 'guard,isbusy,install KB5000001,install KB5000002'
    if ($r.installed -notmatch 'KB5000001') { throw 'The partial result was lost.' }
    $script:fail = @{KB5000001=1;KB5000002=1}; $script:busy = @($false)
    Assert-Result 'HRESULT after the start' (Invoke-Worker 'windows-update' @()) 'failed' '' $false 'guard,isbusy,install KB5000001,install KB5000002'

    # W-02: a Windows Installer transaction, with the real mutex.
    $script:fail = @{}; $script:versions = @{'App.One'='1';'App.Two'='1'}
    if (Test-InstallerTransaction) { throw 'This test needs a computer without a running Windows Installer transaction.' }
    $mutex = [Threading.Mutex]::new($false,'Global\_MSIExecute')
    try {
        Assert-Result 'MSI busy' (Invoke-Worker 'winget' @('App.One')) 'action' 'PACKAGE_MANAGER_BUSY' $true 'guard'
        Assert-Result 'MSI busy, Windows Update' (Invoke-Worker 'windows-update' @()) 'action' 'PACKAGE_MANAGER_BUSY' $true 'guard,isbusy'
    } finally { $mutex.Dispose() }
    # W-06, W-04: one of two programs changed; and an installer that fails with "in progress" after its start.
    $script:fail = @{'App.Two'=1}
    $r = Invoke-Worker 'winget' @()
    Assert-Result 'partial WinGet' $r 'action' '' $false 'guard,winget App.One,winget App.Two'
    if ($r.installed -cne 'App.One 1 -> 2') { throw 'The partial result was lost.' }
    Assert-Result 'WinGet text after the start' (Invoke-Worker 'winget' @('App.Two')) 'failed' '' $false 'guard,winget App.Two'
    $script:fail = @{}
    Assert-Result 'WinGet free' (Invoke-Worker 'winget' @('App.Two')) 'installed' '' $false 'guard,winget App.Two'

    # W-03, W-07, C-03: both channels, both locks, no worker beside another one.
    foreach ($folder in $wu,$winget) {
        $held = Open-Lock $folder
        try { foreach ($channel in 'windows-update','winget') { Assert-Result "lock of $folder" (Invoke-Worker $channel @()) 'action' 'PACKAGE_MANAGER_BUSY' $true '' } } finally { $held.Dispose() }
    }
    $script:directory = $wu; $locks = Lock-Executor
    if (@($locks).Count -ne 2) { throw 'The worker does not hold the locks of both channels.' }
    foreach ($folder in $wu,$winget) { $free = $true; try { (Open-Lock $folder).Dispose() } catch { $free = $false }; if ($free) { throw "executor.lock in $folder is free while a worker runs." } }
    foreach ($lock in $locks) { $lock.Dispose() }
    foreach ($folder in $wu,$winget) { (Open-Lock $folder).Dispose() }
    $script:unsafe = $true
    Assert-Result 'folder of the other channel is not protected' (Invoke-Worker 'windows-update' @()) 'action' 'PACKAGE_STATE_UNREADABLE' $false ''
    $script:unsafe = $false
    Remove-Item -LiteralPath (Join-Path $winget 'executor.lock'); $null = New-Item -ItemType Directory -Path (Join-Path $winget 'executor.lock')
    Assert-Result 'lock that is no file' (Invoke-Worker 'windows-update' @()) 'action' 'PACKAGE_STATE_UNREADABLE' $false ''
    Remove-Item -LiteralPath $winget -Recurse
    Assert-Result 'one channel only' (Invoke-Worker 'windows-update' @('KB5000001')) 'installed' '' $false 'guard,isbusy,install KB5000001'
    # S-04: policy comes first, and a denial is final.
    $script:guard = 'GUARD_REPLAY_OR_RATE_LIMIT'; $script:busy = @($true)
    Assert-Result 'Guard denial' (Invoke-Worker 'windows-update' @()) 'action' 'GUARD_REPLAY_OR_RATE_LIMIT' $false 'guard'

    # W-10, S-11: what goes to the server and what goes to the log.
    $script:runnerStage = ''; $script:pendingDiagnostic = $null; $script:PatchplanSuccessfulTls = ''; $tls = 'SystemDefault'; $allowHttp = $false; $GoWorker = 'report'
    function Invoke-PatchplanRequest([uri]$Server,$Operation,$Payload,$Token,$TlsPolicy,$CertPath,[bool]$AllowHttp,[switch]$UseDotNet) { $script:sent = $Payload; return [pscustomobject]@{ok=$true} }
    $report = '{"id":"12345678-1234-1234-1234-123456789012","state":"action","message":"\u00e5\u00e4\u00f6 \u2192 busy","code":"PACKAGE_MANAGER_BUSY","packageOutput":"C:\\secret","retryDisposition":"SAFE_PRE_MUTATION_BUSY","reservation":"' + ('b'*32) + '","mutationStarted":false}'
    $null = Invoke-GoOperation 'report' (ConvertFrom-Json -InputObject $report)
    if ($script:sent.reservation -cne ('b'*32) -or $script:sent.retryDisposition -cne 'SAFE_PRE_MUTATION_BUSY' -or $script:sent.mutationStarted -isnot [bool] -or $script:sent.mutationStarted -or
        $script:sent.packageOutput -cne '' -or $script:sent.message -match 'busy') { throw ($script:sent | ConvertTo-Json) }
    if (($script:log -join "`n") -match 'b{32}') { throw 'The reservation was logged.' }
    Write-Output 'PASS: Windows busy worker: confirmed, unreadable and free hosts, partial batches, both channel locks, one-channel hosts and the report.'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
