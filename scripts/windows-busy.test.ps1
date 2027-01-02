#Requires -Version 5.1
# 3.4.1: when the Windows worker says that a job may be tried again, and when never. The production functions
# of Runner.ps1 run with a simulated Windows Update Agent, WinGet module and Guard. The file locks and the
# installer mutex are real. Nothing is installed. Also: the last look before the first change (M03), what
# counts as an unknown outcome (M04) and the versions that a job is for (M01).
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$source = Join-Path (Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'agents') 'windows') 'Runner.ps1'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
foreach ($name in 'New-Result','New-BusyResult','Test-LocalAction','Test-LocalJob','Test-JobPackages','Test-PackageName','Get-MaintenanceDenial','Lock-Executor',
    'Test-LockConflict','Test-InstallerTransaction','Get-InstallRefusal','Get-StartRefusal','Get-StartDenial','New-UnknownResult','New-ChangedResult','Get-Field','Get-JobVersions','Test-JobVersions','Get-JobSources','Test-JobIntent','Add-Evidence','New-Outcome','Get-Refusal','New-JobResult','Get-UpdateIdentity','Join-Identities','New-UnclearResult','Get-TargetVersion','Test-InstalledVersion','Test-WinGetVersionParameter','Invoke-WindowsUpdates','Update-SystemWinGetPackages','Invoke-GoOperation','Invoke-JobApi') {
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
# What the last look reads again on the host.
function Get-GuardStatus { $script:asked++; if ($script:onStatus) { & $script:onStatus }; return $script:status }
function Get-GuardHours { return $script:hours }
function Get-CurrentSettings { if ($null -eq $script:current) { throw 'No settings.' }; return $script:current }
function Assert-HomePrivatePath([string]$Path) { if ($script:unsafe) { throw 'Unsafe Home owner.' } }
function Import-PatchplanWinGetModule { }

# --- simulated Windows Update Agent and WinGet ---------------------------------------------------
$script:calls = [Collections.Generic.List[string]]::new()
$script:busy = @($false); $script:fail = @{}; $script:guard = ''; $script:unsafe = $false; $script:download = $null; $script:present = @()
function Reset-Host { $script:asked = 0; $script:onStatus = $null; $script:late = $false; $script:status = [pscustomobject]@{patch=$true;bulk=$true;restart=$true}; $script:hours = [pscustomobject]@{startUTC=0;endUTC=1440} }
$script:keepSettings = $false; Reset-Host
function Add-Method($Object,[string]$Name,[scriptblock]$Body) { $Object | Add-Member -MemberType ScriptMethod -Name $Name -Value $Body -PassThru | Out-Null }
function New-List([object[]]$Items) { $list = [pscustomobject]@{Count=$Items.Count;Items=$Items}; Add-Method $list 'Item' { param($i) $this.Items[$i] }; return $list }
function Get-Id([string]$Kb,[int]$Revision=1) { return '00000000-0000-4000-8000-' + $Kb.Substring(2).PadLeft(12,'0') + '.' + $Revision }
function New-Update([string]$Kb,[bool]$Eula=$true) {
    $u = [pscustomobject]@{Identity=[pscustomobject]@{UpdateID=((Get-Id $Kb) -split '\.')[0].ToUpperInvariant();RevisionNumber=1};KBArticleIDs=@($Kb.Substring(2));Title='Update';InstallationBehavior=[pscustomobject]@{CanRequestUserInput=$false};EulaAccepted=$Eula;IsDownloaded=$true}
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
        $how = if ($script:fail.ContainsKey($kb)) { $script:fail[$kb] } else { 2 }
        if ($how -is [string] -and $how -eq 'throw') { throw 'RPC server unavailable' }
        $r = [pscustomobject]@{RebootRequired=$false;Code=$how}
        if ($how -is [string]) { $r.Code = 4; $r.RebootRequired = if ($how -eq 'reboot') { $true } else { $null } }
        Add-Method $r 'GetUpdateResult' { param($n) [pscustomobject]@{ResultCode=$this.Code;HResult=-2145124330} } # 0x80240016 WU_E_INSTALL_NOT_ALLOWED
        return $r }
    return $i
}
function New-Object {
    param([string]$ComObject)
    switch ($ComObject) {
        'Microsoft.Update.Session' {
            $s = [pscustomobject]@{ClientApplicationID=''}
            Add-Method $s 'CreateUpdateSearcher' { $x = [pscustomobject]@{Online=$true;IncludePotentiallySupersededUpdates=$false}; Add-Method $x 'Search' { param($q) $script:searches++; [pscustomobject]@{ResultCode=2;Updates=(New-List @(if ($q -like 'IsInstalled=1*') { $script:present } else { $script:offers }))} }; $x }
            Add-Method $s 'CreateUpdateInstaller' { New-Installer }
            Add-Method $s 'CreateUpdateDownloader' { $d = [pscustomobject]@{Updates=$null}
                Add-Method $d 'Download' { $script:calls.Add('download'); & $script:download; $x = [pscustomobject]@{}; Add-Method $x 'GetUpdateResult' { param($n) [pscustomobject]@{ResultCode=2;HResult=0} }; $x }; $d }
            return $s }
        'Microsoft.Update.SystemInfo' { return [pscustomobject]@{RebootRequired=$false} }
        'Microsoft.Update.UpdateColl' { $c = [pscustomobject]@{Items=[Collections.Generic.List[object]]::new()}; Add-Method $c 'Add' { param($u) $this.Items.Add($u); 0 }; return $c }
        default { throw "Unexpected object $ComObject" }
    }
}
$script:versions = @{}; $script:catalog = 'winget'; $script:newest = '2'; $script:twice = $false
function Get-WinGetPackage {
    param([string]$Id,[string]$MatchOption,[switch]$AcceptSourceAgreements)
    foreach ($k in ($script:versions.Keys | Sort-Object)) { if (-not $Id -or $k -eq $Id) {
        $p = [pscustomobject]@{Id=$k;InstalledVersion=$script:versions[$k];IsUpdateAvailable=($script:versions[$k] -notin $script:newest,'2.0');Source=$script:catalog;AvailableVersions=@($script:newest,'1')}
        Add-Method $p 'CompareToVersion' { param($v) if ([version](($this.InstalledVersion + '.0.0') -replace '^(\d+\.\d+\.\d+).*','$1') -eq [version](($v + '.0.0') -replace '^(\d+\.\d+\.\d+).*','$1')) { 'Equal' } else { 'Lesser' } }
        $p; if ($script:twice) { $p } } }
}
function Update-WinGetPackage {
    param($PSCatalogPackage,$Version,$Mode,$Scope,[switch]$AcceptPackageAgreements,[switch]$Confirm)
    $script:calls.Add('winget ' + $PSCatalogPackage.Id + $(if ($Version) { ' ' + $Version }))
    $how = if ($script:fail.ContainsKey($PSCatalogPackage.Id)) { $script:fail[$PSCatalogPackage.Id] } else { '' }
    if ($how -eq 'throw') { throw 'Installer failed: another installation is in progress (1618)' }
    if ($how -eq 'nothing') { return }
    if ($how -eq 'unchanged') { return [pscustomobject]@{Status='Ok';RebootRequired=$false} }
    if ($how -eq 'other spelling') { $script:versions[$PSCatalogPackage.Id] = '2.0'; return [pscustomobject]@{Status='Ok';RebootRequired=$false} }
    if ($how -eq 'two entries') { $script:versions[$PSCatalogPackage.Id] = '2'; $script:twice = $true; return [pscustomobject]@{Status='Ok';RebootRequired=$false} }
    if ($how -eq 'other version') { $script:versions[$PSCatalogPackage.Id] = '3'; return [pscustomobject]@{Status='Ok';RebootRequired=$false} }
    if ($how -eq 'half') { $script:versions[$PSCatalogPackage.Id] = '1.5'; $how = 'InstallError' }
    if ($how -eq 'done, restart') { $script:versions[$PSCatalogPackage.Id] = '2'; return [pscustomobject]@{Status='Ok';RebootRequired=$true} }
    if ($how -eq 'error, two entries') { $script:twice = $true; $how = 'InstallError' }
    if ($how -eq 'restart') { return [pscustomobject]@{Status='InstallError';RebootRequired=$true;InstallerErrorCode=3010} }
    if ($how) { return [pscustomobject]@{Status=$how;RebootRequired=$false;InstallerErrorCode=1603} }
    $script:versions[$PSCatalogPackage.Id] = $script:newest
    return [pscustomobject]@{Status='Ok';RebootRequired=$false}
}

$root = Join-Path ([IO.Path]::GetTempPath()) ('patchplan-busy-' + [guid]::NewGuid().ToString('N'))
$wu = Join-Path $root 'PatchplanHomeAgent - Windows Update'; $winget = Join-Path $root 'PatchplanHomeAgent - WinGet System'
$null = New-Item -ItemType Directory -Path $wu,$winget
$uri = [uri]'https://example.test'
function Invoke-Worker([string]$Channel,[string[]]$Packages,$Versions=$null,$Sources=$null,[string]$Intent='',$Excluded=$null) {
    $script:calls.Clear(); $script:searches = 0
    $script:directory = if ($Channel -eq 'winget') { $winget } else { $wu }
    $script:settings = [pscustomobject]@{channel=$Channel;profile='managed';allowPatch=$true;allowPatchAll=$true;allowReboot=$true;acceptWinget=$true;acceptEulas=$true;token='t'}
    if (-not $script:keepSettings) { $script:current = $script:settings }
    $offer = @{versions=$Versions;id='12345678-1234-1234-1234-123456789012';reservation=('a'*32);action=$Channel;packages=$Packages;excluded=$Excluded;attempt=2;sources=$Sources;intent=$Intent
        deadline=[DateTimeOffset]::UtcNow.AddSeconds(60).ToUnixTimeMilliseconds()} | ConvertTo-Json -Compress
    $offer = ConvertFrom-Json -InputObject $offer
    return (Invoke-GoOperation 'execute' $offer)
}
function Assert-Result([string]$What,$Result,[string]$State,[string]$Code,[bool]$Safe,[string]$Calls) {
    $isSafe = $Result.ContainsKey('retryDisposition') -and $Result.retryDisposition -ceq 'SAFE_PRE_MUTATION_BUSY'
    if ($Result.state -cne $State -or $Result.code -cne $Code -or $isSafe -ne $Safe -or ($script:calls -join ',') -cne $Calls) {
        throw ("{0}: {1} calls '{2}'" -f $What,($Result | ConvertTo-Json -Compress),($script:calls -join ','))
    }
    if ($isSafe -and ($Result.installed -or $Result.packageOutput -or $Result.reboot)) { throw "$What`: a safe result contains a change" }
}
function Assert-Evidence([string]$What,$Result,[string]$Rows,[string]$Outcomes) {
    $r = @($Result.changes.rows | ForEach-Object { $_['id'] + ' ' + $(if ($_['identity']) { ($_['identity'] -split '\.')[1] } else { $_['to'] + ' ' + $_['source'] }) }) -join ', '
    $o = @($Result['outcomes'] | Where-Object { $_ } | ForEach-Object { ($_['id'],$_['state'],$_['from'],$_['to'] | Where-Object { $_ }) -join ' ' }) -join ', '
    if (-not $Result.changes.complete -or $r -cne $Rows -or $o -cne $Outcomes) { throw ("{0}: '{1}' '{2}' {3}" -f $What,$r,$o,($Result | ConvertTo-Json -Compress -Depth 6)) }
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
    $script:busy = @($false,$true); $script:fail = @{KB5000002=4}
    $r = Invoke-Worker 'windows-update' @()
    Assert-Result 'partial batch' $r 'action' '' $false 'guard,isbusy,install KB5000001,install KB5000002'
    if ($r.installed -notmatch 'KB5000001') { throw 'The partial result was lost.' }
    $script:fail = @{KB5000001=4;KB5000002=4}; $script:busy = @($false)
    Assert-Result 'HRESULT after the start' (Invoke-Worker 'windows-update' @()) 'failed' '' $false 'guard,isbusy,install KB5000001,install KB5000002'

    # M04, W-05, F-03: an installation without a final answer ends the batch and is unknown, also after a success.
    foreach ($how in 'throw','reboot','no restart answer',5,3,1,0) {
        $script:fail = @{KB5000001=$how}
        Assert-Result "Windows Update: $how" (Invoke-Worker 'windows-update' @()) 'unknown' 'OUTCOME_UNKNOWN' $false 'guard,isbusy,install KB5000001'
    }
    $script:fail = @{KB5000002='throw'}; $script:offers += New-Update 'KB5000003'
    $r = Invoke-Worker 'windows-update' @()
    Assert-Result 'unknown after a success' $r 'unknown' 'OUTCOME_UNKNOWN' $false 'guard,isbusy,install KB5000001,install KB5000002'
    if ($r.installed -notmatch 'KB5000001' -or $r.installed -match 'KB5000002') { throw 'The partial result was lost.' }

    # M03: what the host says right before the first change, after the search. Guard is not asked for an admission again.
    $script:fail = @{}; $script:offers = @(New-Update 'KB5000001'); $script:versions = @{'App.One'='1'}
    $past = [DateTimeOffset]::UtcNow.AddHours(-1)
    foreach ($channel in 'windows-update','winget') {
        $deny = { param([string]$What,[string]$Code,[string]$Calls='guard') Assert-Result "$channel $What" (Invoke-Worker $channel @()) 'action' $Code $false $Calls; Reset-Host }
        $script:status = 'INTEGRITY_CHECK_FAILED'; & $deny 'Guard integrity' 'INTEGRITY_CHECK_FAILED'
        $script:status.patch = $false; & $deny 'Guard right' 'PATCH_NOT_ALLOWED'
        $script:status.bulk = $false; & $deny 'Guard right for everything' 'BULK_PATCH_NOT_ALLOWED'
        $script:hours.endUTC = 0; & $deny 'Guard hours' 'OUTSIDE_MAINTENANCE_WINDOW'
        $script:hours.startUTC = $null; & $deny 'Guard hours unreadable' 'GUARD_POLICY_INVALID'
        $script:onStatus = { $offer.deadline = $past.ToUnixTimeMilliseconds() }; & $deny 'start window' 'START_WINDOW_EXPIRED'
        $script:keepSettings = $true
        $script:current = [pscustomobject]@{channel=$channel;profile='managed';allowPatch=$false;allowPatchAll=$true}; & $deny 'right of the agent' 'PATCH_NOT_ALLOWED'
        $script:current = [pscustomobject]@{channel=$channel;profile='managed';allowPatch=$true;allowPatchAll=$false}; & $deny 'right for everything' 'BULK_PATCH_NOT_ALLOWED'
        $script:current = $null; & $deny 'settings' 'LOCAL_POLICY_DENIED'
        $script:keepSettings = $false
        $script:busy = @($true); $script:hours.endUTC = 0; & $deny 'closed and busy: never retried' 'OUTSIDE_MAINTENANCE_WINDOW'; $script:busy = @($false)
    }
    # A long download ends after the window: nothing is installed. An installation that has started goes on.
    $script:offers[0].IsDownloaded = $false; $script:download = { $script:hours.endUTC = 0 }
    Assert-Result 'window closed during the download' (Invoke-Worker 'windows-update' @()) 'action' 'OUTSIDE_MAINTENANCE_WINDOW' $false 'guard,isbusy,download'
    Reset-Host
    $script:offers = @((New-Update 'KB5000001'),(New-Update 'KB5000002')); $script:offers[1].IsDownloaded = $false
    Assert-Result 'window closed after the first installation' (Invoke-Worker 'windows-update' @()) 'installed' '' $false 'guard,isbusy,install KB5000001,download,install KB5000002'
    Reset-Host; $script:offers = @((New-Update 'KB5000001'),(New-Update 'KB5000002'))

    # X-01: only the updates that the job is for: UpdateID and revision, never the KB or the title.
    $one = Get-Id 'KB5000001'; $r = @{KB5000001=$one}
    Assert-Result 'as ordered' (Invoke-Worker 'windows-update' @('KB5000001') $r) 'installed' '' $false 'guard,isbusy,install KB5000001'
    $script:offers[0].Title = 'Another title'
    Assert-Result 'another title' (Invoke-Worker 'windows-update' @('KB5000001') $r) 'installed' '' $false 'guard,isbusy,install KB5000001'
    $script:offers[0].Identity.RevisionNumber = 2
    Assert-Result 'another revision under the same title' (Invoke-Worker 'windows-update' @('KB5000001') $r) 'action' 'CANDIDATE_CHANGED' $false 'guard'
    foreach ($bad in $null,0,'1') {
        $script:offers[0].Identity.RevisionNumber = $bad
        Assert-Result "revision '$bad'" (Invoke-Worker 'windows-update' @('KB5000001') $r) 'action' 'CANDIDATE_UNCLEAR' $false 'guard'
    }
    $script:offers[0].Identity.RevisionNumber = 1
    $extra = New-Update 'KB5000009'; $extra.KBArticleIDs = @('5000009','5000001'); $script:offers += $extra
    Assert-Result 'one more update under the same KB' (Invoke-Worker 'windows-update' @('KB5000001') $r) 'action' 'CANDIDATE_CHANGED' $false 'guard'
    $script:offers = @($script:offers[2],$script:offers[0]) # another order than in the inventory
    Assert-Result 'both updates' (Invoke-Worker 'windows-update' @('KB5000001') @{KB5000001=($one + "`n" + (Get-Id 'KB5000009'))}) 'installed' '' $false 'guard,isbusy,install KB5000009,install KB5000001'
    $script:offers = @((New-Update 'KB5000001'),(New-Update 'KB5000001'))
    Assert-Result 'the same update twice' (Invoke-Worker 'windows-update' @('KB5000001') $r) 'action' 'CANDIDATE_UNCLEAR' $false 'guard'
    $script:offers = @(New-Update 'KB5000001'); $script:offers[0].IsDownloaded = $false; $script:download = { $script:offers[0].Identity.RevisionNumber = 7 }
    Assert-Result 'the update changes during the download' (Invoke-Worker 'windows-update' @('KB5000001') $r) 'failed' '' $false 'guard,isbusy,download'
    # K02: every package of the job has its version, or nothing is looked for.
    $script:offers = @((New-Update 'KB5000001'),(New-Update 'KB5000002'))
    Assert-Result 'updates for one of two KBs' (Invoke-Worker 'windows-update' @('KB5000001','KB5000002') $r) 'action' 'CANDIDATE_UNCLEAR' $false 'guard'
    # X-02: "already installed" needs the same update as well.
    $script:offers = @(); $script:present = @(New-Update 'KB5000001')
    Assert-Result 'already installed' (Invoke-Worker 'windows-update' @('KB5000001') $r) 'noop' '' $false 'guard'
    $script:present[0].Identity.RevisionNumber = 2
    Assert-Result 'another revision is installed' (Invoke-Worker 'windows-update' @('KB5000001') $r) 'action' 'CANDIDATE_CHANGED' $false 'guard'
    Assert-Result 'an order for the KB only' (Invoke-Worker 'windows-update' @('KB5000001')) 'noop' '' $false 'guard'
    # X-03: ID, source and version. The version in the command comes from the package object of this host.
    $app = @{'App.One'="2`nwinget"}
    Assert-Result 'WinGet as ordered' (Invoke-Worker 'winget' @('App.One') $app) 'installed' '' $false 'guard,winget App.One 2'
    $script:versions = @{'App.One'='1'}
    Assert-Result 'WinGet in another spelling' (Invoke-Worker 'winget' @('app.one') @{'app.one'="2`nwinget"}) 'installed' '' $false 'guard,winget App.One 2'
    Assert-Result 'WinGet already installed' (Invoke-Worker 'winget' @('App.One') $app) 'noop' '' $false 'guard'
    Assert-Result 'WinGet, another one is installed' (Invoke-Worker 'winget' @('App.One') @{'App.One'="1.9`nwinget"}) 'action' 'CANDIDATE_CHANGED' $false 'guard'
    $script:versions = @{'App.One'='1'}; $script:newest = '3'
    Assert-Result 'WinGet newer version' (Invoke-Worker 'winget' @('App.One') $app) 'action' 'CANDIDATE_CHANGED' $false 'guard'
    $script:newest = '2'; $script:catalog = 'private'
    Assert-Result 'WinGet other source' (Invoke-Worker 'winget' @('App.One') $app) 'action' 'CANDIDATE_CHANGED' $false 'guard'
    $script:catalog = 'winget'; $script:twice = $true
    Assert-Result 'WinGet two entries' (Invoke-Worker 'winget' @('App.One') $app) 'action' 'CANDIDATE_UNCLEAR' $false 'guard'
    $script:twice = $false
    Assert-Result 'WinGet without a source in the order' (Invoke-Worker 'winget' @('App.One') @{'App.One'='2'}) 'action' 'CANDIDATE_UNCLEAR' $false 'guard'
    Assert-Result 'WinGet, a version for one of two' (Invoke-Worker 'winget' @('App.One','App.Two') $app) 'action' 'CANDIDATE_UNCLEAR' $false 'guard'
    $script:fail = @{'App.One'='other spelling'}
    Assert-Result 'WinGet calls 2.0 equal to 2' (Invoke-Worker 'winget' @('App.One') $app) 'installed' '' $false 'guard,winget App.One 2'
    foreach ($how in 'other version','unchanged') { # X-05
        $script:versions = @{'App.One'='1'}; $script:fail = @{'App.One'=$how}
        Assert-Result "WinGet Ok, but $how" (Invoke-Worker 'winget' @('App.One') $app) 'unknown' 'OUTCOME_UNKNOWN' $false 'guard,winget App.One 2'
    }
    $module = ${function:Update-WinGetPackage}; $script:versions = @{'App.One'='1'}; $script:fail = @{}
    function Update-WinGetPackage { param($PSCatalogPackage,$Mode,$Scope,[switch]$AcceptPackageAgreements,[switch]$Confirm) $script:calls.Add('old module') }
    Assert-Result 'a module that cannot choose a version' (Invoke-Worker 'winget' @('App.One') $app) 'action' 'CANDIDATE_UNCLEAR' $false 'guard'
    ${function:Update-WinGetPackage} = $module
    $script:offers = @((New-Update 'KB5000001'),(New-Update 'KB5000002')); $script:present = @()

    # N01, N03, N12, N13: the latest version that this computer offers, from the approved source only.
    $a = $script:offers[0].Identity.UpdateID.ToLowerInvariant(); $b = $script:offers[1].Identity.UpdateID.ToLowerInvariant(); $kb = @{KB5000001=$a}
    $script:fail = @{}; $script:busy = @($false)
    $script:offers[0].Identity.RevisionNumber = 7
    $r = Invoke-Worker 'windows-update' @('KB5000001') $null $kb 'latest'
    Assert-Result 'latest: another revision' $r 'installed' '' $false 'guard,isbusy,install KB5000001'; Assert-Evidence 'latest: another revision' $r 'KB5000001 7' 'KB5000001 updated'
    foreach ($approved in $b,'') { $r = Invoke-Worker 'windows-update' @('KB5000001') $null @{KB5000001=$approved} 'latest'; Assert-Result 'latest: another UpdateID' $r 'action' 'SOURCE_CHANGED' $false 'guard'; if ($r.outcomes[0].state -cne 'source') { throw 'outcome' } }
    Assert-Result 'latest: one of two approved updates is gone' (Invoke-Worker 'windows-update' @('KB5000001') $null @{KB5000001="$a`n$b"} 'latest') 'action' 'SOURCE_CHANGED' $false 'guard'
    $script:present = @(New-Update 'KB5000001'); $script:present[0].Identity.UpdateID = $b
    Assert-Result 'latest: one of two approved updates is installed' (Invoke-Worker 'windows-update' @('KB5000001') $null @{KB5000001="$a`n$b"} 'latest') 'installed' '' $false 'guard,isbusy,install KB5000001'
    $script:present = @(New-Update 'KB5000003'); $c = $script:present[0].Identity.UpdateID.ToLowerInvariant()
    $r = Invoke-Worker 'windows-update' @('KB5000001','KB5000003') $null @{KB5000001=$a;KB5000003=$c} 'latest'
    Assert-Result 'latest: one is current' $r 'installed' '' $false 'guard,isbusy,install KB5000001'; Assert-Evidence 'latest: one is current' $r 'KB5000001 7' 'KB5000001 updated, KB5000003 current'
    $r = Invoke-Worker 'windows-update' @('KB5000003') $null @{KB5000003=$c} 'latest'; Assert-Result 'latest: current' $r 'noop' '' $false 'guard'; Assert-Evidence 'latest: current' $r '' 'KB5000003 current'
    Assert-Result 'latest: one is unknown' (Invoke-Worker 'windows-update' @('KB5000001','KB5000009') $null @{KB5000001=$a;KB5000009=''} 'latest') 'action' 'PACKAGE_STATUS_UNKNOWN' $false 'guard'
    Assert-Result 'latest: excepted' (Invoke-Worker 'windows-update' @('KB5000001','KB5000002') $null @{KB5000001=$a;KB5000002=$b} 'latest' @('KB5000002')) 'action' 'PACKAGE_HELD' $false 'guard'
    $script:fail = @{KB5000002=4}
    $r = Invoke-Worker 'windows-update' @('KB5000001','KB5000002') $null @{KB5000001=$a;KB5000002=$b} 'latest'
    Assert-Result 'latest: a part' $r 'action' 'PARTIAL_RESULT' $false 'guard,isbusy,install KB5000001,install KB5000002'; Assert-Evidence 'latest: a part' $r 'KB5000001 7' 'KB5000001 updated, KB5000002 unchanged'
    $script:fail = @{}; $script:present = @()
    # 3.5.0: what is installed is searched only when the offers do not answer for the whole order.
    foreach ($case in @(@('KB5000001'),$null,$kb,'latest',1),@(@('KB5000001','KB5000002'),$null,@{KB5000001=$a;KB5000002=$b},'latest',1),@(@('KB5000001'),$null,@{KB5000001="$a`n$b"},'latest',2),@(@('KB5000001','KB5000009'),$null,@{KB5000001=$a;KB5000009=''},'latest',2),
        @(@('KB5000002'),@{KB5000002=(Get-Id 'KB5000002')},$null,'',1),@(@('KB5000009'),$null,$null,'',2),@(@(),$null,$null,'all',1)) {
        $null = Invoke-Worker 'windows-update' $case[0] $case[1] $case[2] $case[3]
        if ($script:searches -ne $case[4]) { throw ('searches: ' + $script:searches + ' for ' + ($case | ConvertTo-Json -Compress -Depth 4)) }
    }
    # D10: nothing is left of an order. It never becomes an order for everything.
    foreach ($left in @(@('KB5000001'),@('KB5000001')),@(@('KB5000009'),@())) {
        foreach ($order in @($null,$null,''),@($null,@{$left[0][0]=$a},'latest'),@(@{$left[0][0]=(Get-Id $left[0][0])},$null,'')) {
            $r = Invoke-Worker 'windows-update' $left[0] $order[0] $order[1] $order[2] $left[1]
            if (@($script:calls | Where-Object { $_ -like 'install*' }).Count -or $r.state -ceq 'installed') { throw ('widened: ' + ($r | ConvertTo-Json -Compress -Depth 4)) }
        }
    }
    $r = Invoke-Worker 'windows-update' @() $null $null 'all'; Assert-Result 'all' $r 'installed' '' $false 'guard,isbusy,install KB5000001,install KB5000002'; Assert-Evidence 'all' $r 'KB5000001 7, KB5000002 1' ''
    $script:offers[1].Identity.UpdateID = 'x'; $r = Invoke-Worker 'windows-update' @() $null $null 'all'; if ($r.changes.complete -or @($r.changes.rows).Count) { throw 'An update without an identity leaves no complete list.' }
    $script:offers = @((New-Update 'KB5000001'),(New-Update 'KB5000002'))

    $script:versions = @{'App.One'='1'}; $script:newest = '3'
    $r = Invoke-Worker 'winget' @('App.One') $null @{'App.One'='winget'} 'latest'
    Assert-Result 'WinGet latest' $r 'installed' '' $false 'guard,winget App.One 3'; Assert-Evidence 'WinGet latest' $r 'App.One 3 winget' 'App.One updated 1 3'
    $script:newest = '2'; $script:versions = @{'App.One'='1';'App.Two'='2'}
    $r = Invoke-Worker 'winget' @('App.One','App.Two') $null @{'App.One'='winget';'App.Two'=''} 'latest'
    Assert-Result 'WinGet latest: one is current' $r 'installed' '' $false 'guard,winget App.One 2'; Assert-Evidence 'WinGet latest: one is current' $r 'App.One 2 winget' 'App.One updated 1 2, App.Two current 2 2'
    $r = Invoke-Worker 'winget' @('App.Two') $null @{'App.Two'='winget'} 'latest'; Assert-Result 'WinGet latest: current' $r 'noop' '' $false 'guard'; Assert-Evidence 'WinGet latest: current' $r '' 'App.Two current 2 2'
    $script:versions = @{'App.One'='1'}
    foreach ($case in @('private','SOURCE_CHANGED'),@('','SOURCE_CHANGED')) { Assert-Result 'WinGet latest: another source' (Invoke-Worker 'winget' @('App.One') $null @{'App.One'=$case[0]} 'latest') 'action' $case[1] $false 'guard' }
    Assert-Result 'WinGet latest: one is not installed' (Invoke-Worker 'winget' @('App.One','App.Nine') $null @{'App.One'='winget';'App.Nine'=''} 'latest') 'action' 'PACKAGE_NOT_INSTALLED' $false 'guard'
    $script:twice = $true; Assert-Result 'WinGet latest: two entries' (Invoke-Worker 'winget' @('App.One') $null @{'App.One'='winget'} 'latest') 'action' 'PACKAGE_STATUS_UNKNOWN' $false 'guard'; $script:twice = $false
    foreach ($how in 'unchanged','other version') { $script:versions = @{'App.One'='1'}; $script:fail = @{'App.One'=$how}; Assert-Result "WinGet latest: Ok, but $how" (Invoke-Worker 'winget' @('App.One') $null @{'App.One'='winget'} 'latest') 'unknown' 'OUTCOME_UNKNOWN' $false 'guard,winget App.One 2' }
    $script:versions = @{'App.One'='1'}; $script:fail = @{}
    # A module without the parameter can still do it: the version is compared afterwards.
    function Update-WinGetPackage { param($PSCatalogPackage,$Mode,$Scope,[switch]$AcceptPackageAgreements,[switch]$Confirm) $script:calls.Add('old module'); $script:versions[$PSCatalogPackage.Id] = '2'; return [pscustomobject]@{Status='Ok';RebootRequired=$false} }
    Assert-Result 'WinGet latest without a version parameter' (Invoke-Worker 'winget' @('App.One') $null @{'App.One'='winget'} 'latest') 'installed' '' $false 'guard,old module'
    ${function:Update-WinGetPackage} = $module
    # N05, N06: fields that do not fit what was approved start nothing. A missing one never means "everything".
    foreach ($bad in @(@(),$null,$null,'latest'),@(@(),$null,$null,'exact'),@(@('App.One'),$null,$null,'all'),@(@('App.One'),$null,$null,'latest'),@(@('App.One'),$null,$null,'exact'),@(@('App.One'),$null,$null,'ALL'),@(@('App.One'),$app,@{'App.One'='winget'},'latest'),@(@('App.One','App.Two'),$null,@{'App.One'='winget'},'latest'),@(@('App.One'),$null,@{'App.One'='winget'},''),@(@(),$null,@{'App.One'='winget'},'all')) {
        Assert-Result ('fields: ' + ($bad | ConvertTo-Json -Compress -Depth 3)) (Invoke-Worker 'winget' $bad[0] $bad[1] $bad[2] $bad[3]) 'action' 'GUARD_JOB_INVALID' $false ''
    }
    $script:versions = @{'App.One'='1';'App.Two'='1'}

    # W-02: a Windows Installer transaction, with the real mutex.
    $script:fail = @{}; $script:versions = @{'App.One'='1';'App.Two'='1'}
    if (Test-InstallerTransaction) { throw 'This test needs a computer without a running Windows Installer transaction.' }
    $mutex = [Threading.Mutex]::new($false,'Global\_MSIExecute')
    try {
        Assert-Result 'MSI busy' (Invoke-Worker 'winget' @('App.One')) 'action' 'PACKAGE_MANAGER_BUSY' $true 'guard'
        Assert-Result 'MSI busy, Windows Update' (Invoke-Worker 'windows-update' @()) 'action' 'PACKAGE_MANAGER_BUSY' $true 'guard,isbusy'
    } finally { $mutex.Dispose() }
    # W-06, W-04: one of two programs changed; and an installer that fails with "in progress" after its start.
    $script:fail = @{'App.Two'='InstallError'}
    $r = Invoke-Worker 'winget' @()
    Assert-Result 'partial WinGet' $r 'action' '' $false 'guard,winget App.One,winget App.Two'
    if ($r.installed -cne 'App.One 1 -> 2') { throw 'The partial result was lost.' }
    Assert-Result 'WinGet: the installer ended with an error and changed nothing' (Invoke-Worker 'winget' @('App.Two')) 'failed' '' $false 'guard,winget App.Two'
    $script:fail = @{'App.Two'='DownloadError'}
    Assert-Result 'WinGet: no installer started' (Invoke-Worker 'winget' @('App.Two')) 'failed' '' $false 'guard,winget App.Two'
    $script:versions = @{'App.One'='1';'App.Two'='1'}; $script:fail = @{'App.One'='done, restart'}
    $r = Invoke-Worker 'winget' @()
    Assert-Result 'WinGet: a restart comes first' $r 'action' '' $false 'guard,winget App.One'
    if ($r.installed -cne 'App.One 1 -> 2' -or $r.reboot -ne $true) { throw 'The result before the restart was lost.' }
    # M04, W-06: everything else after the call is unknown, and the next program is not started.
    foreach ($how in 'throw','nothing','unchanged','other version','two entries','error, two entries','half','restart','InternalError','SomethingNew') {
        $script:versions = @{'App.One'='1';'App.Two'='1';'App.Zed'='1'}; $script:fail = @{'App.Two'=$how}
        $r = Invoke-Worker 'winget' @(); $script:twice = $false
        Assert-Result "WinGet: $how" $r 'unknown' 'OUTCOME_UNKNOWN' $false 'guard,winget App.One,winget App.Two'
        if ($r.installed -cne 'App.One 1 -> 2') { throw 'The partial result was lost.' }
    }
    $script:versions = @{'App.One'='1';'App.Two'='1'}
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

    # X-01, X-02: the inventory reports what the worker compares.
    . (Join-Path (Split-Path -Parent $source) 'Inventory.ps1')
    function Get-ItemProperty { }
    $script:offers = @((New-Update 'KB5000001'),(New-Update 'KB5000002')); $script:offers[1].Identity.RevisionNumber = $null; $script:present = @(New-Update 'KB5000003')
    foreach ($u in @($script:offers)+@($script:present)) {
        $u | Add-Member -NotePropertyMembers @{SupersededUpdateIDs=@();Categories=@()}
        $u.InstallationBehavior | Add-Member -NotePropertyName RebootBehavior -NotePropertyValue 0
    }
    $snapshot = @{notes=@();updates=@();repos=@();total=0;updateState='error'}
    Get-WindowsUpdateInventory $snapshot
    if ($snapshot.updateState -cne 'ok' -or -not $snapshot.updateIdentities -or $snapshot.updates[0].identity -cne (Get-Id 'KB5000001') -or $snapshot.updates[1].identity -cne '' -or
        $snapshot.installedPackages.rows[0].identity -cne (Get-Id 'KB5000003')) { throw ($snapshot | ConvertTo-Json -Depth 5) }

    # W-10, S-11: what goes to the server and what goes to the log.
    $script:runnerStage = ''; $script:pendingDiagnostic = $null; $script:PatchplanSuccessfulTls = ''; $tls = 'SystemDefault'; $allowHttp = $false; $GoWorker = 'report'
    function Invoke-PatchplanRequest([uri]$Server,$Operation,$Payload,$Token,$TlsPolicy,$CertPath,[bool]$AllowHttp,[switch]$UseDotNet) { $script:sent = $Payload; return [pscustomobject]@{ok=$true} }
    $report = '{"id":"12345678-1234-1234-1234-123456789012","state":"action","message":"\u00e5\u00e4\u00f6 \u2192 busy","code":"PACKAGE_MANAGER_BUSY","packageOutput":"C:\\secret","retryDisposition":"SAFE_PRE_MUTATION_BUSY","reservation":"' + ('b'*32) + '","mutationStarted":false}'
    $null = Invoke-GoOperation 'report' (ConvertFrom-Json -InputObject $report)
    if ($script:sent.reservation -cne ('b'*32) -or $script:sent.retryDisposition -cne 'SAFE_PRE_MUTATION_BUSY' -or $script:sent.mutationStarted -isnot [bool] -or $script:sent.mutationStarted -or
        $script:sent.packageOutput -cne '' -or $script:sent.message -match 'busy') { throw ($script:sent | ConvertTo-Json) }
    if (($script:log -join "`n") -match 'b{32}') { throw 'The reservation was logged.' }
    Write-Output 'PASS: Windows busy worker: confirmed, unreadable and free hosts, unknown outcomes, the last look, ordered versions, partial batches, both channel locks, one-channel hosts and the report.'
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
