#Requires -Version 5.1
# Native facts and evidence for the Windows cases of 3.4.1 that no simulation can show (W-01 to W-11, X-01 to X-08).
#   Probe        reads only. What Windows Update, Windows Installer and Microsoft.WinGet.Client really answer.
#   OtherUpdate  installs one offered KB as another program would, so that Windows Update is busy. Lab machines only.
#   Evidence     collects task definitions, histories and events. Tokens and reservations are masked.
#   -AsSystem    runs the operation as SYSTEM, the account of the agent, through a task that is removed again.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('Probe','OtherUpdate','Evidence')][string]$Operation,
    [ValidatePattern('^KB[0-9]{4,10}$')][string]$Kb,[Parameter(Mandatory)][string]$OutFile,[switch]$AsSystem,[switch]$NoWinGet)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
$OutFile=[IO.Path]::GetFullPath($OutFile)
$marker='C:\ProgramData\patchplan-lab.txt'
if ($Operation -ne 'Probe' -and -not (Test-Path -LiteralPath $marker)) {throw "This is no lab machine: $marker is missing (lab/windows/prepare.ps1)."}
if ($Operation -eq 'OtherUpdate' -and -not $Kb) {throw 'Name the update: -Kb KB1234567'}

if ($AsSystem) {
    $name='Patchplan lab check'; $shell=(Get-Process -Id $PID).Path
    $line="-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Operation $Operation -OutFile `"$OutFile`""
    if ($Kb) {$line+=" -Kb $Kb"}; if ($NoWinGet) {$line+=' -NoWinGet'}
    if (Test-Path -LiteralPath $OutFile) {throw 'The output file exists.'}
    $null=Register-ScheduledTask -TaskName $name -Action (New-ScheduledTaskAction -Execute $shell -Argument $line) -Principal (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest) -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero))
    try {
        Start-ScheduledTask -TaskName $name
        do {Start-Sleep -Seconds 2} while ((Get-ScheduledTask -TaskName $name).State -ne 'Ready')
        if (-not (Test-Path -LiteralPath $OutFile)) {throw ('No result. Task result {0}.' -f (Get-ScheduledTaskInfo -TaskName $name).LastTaskResult)}
        Get-Content -LiteralPath $OutFile -Raw -Encoding UTF8
    } finally {Unregister-ScheduledTask -TaskName $name -Confirm:$false}
    return
}

$result=[ordered]@{operation=$Operation;started=[DateTime]::UtcNow.ToString('o');powershell=[string]$PSVersionTable.PSVersion;account=[Environment]::UserName}
# One failing question never hides the others.
function Add-Fact([string]$Name,[scriptblock]$Ask) {try {$result[$Name]=& $Ask} catch {$result[$Name]='ERROR '+$_.Exception.GetType().FullName+': '+$_.Exception.Message}}
function Get-TypeName($Value) {if ($null -eq $Value) {'null'} else {$Value.GetType().FullName}}
function Hide-Secrets([string]$Text) {return ($Text -replace '(?i)\b(?:[0-9a-f]{64}|[0-9a-f]{32})\b','[masked]' -replace 'home-[0-9a-f]+','[masked]')}
function Get-Updates([string]$Query,[bool]$Online) {
    $searcher=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); $searcher.Online=$Online
    $found=$searcher.Search($Query)
    @{resultCode=[int]$found.ResultCode;total=$found.Updates.Count;updates=@(for ($i=0;$i -lt [Math]::Min(20,$found.Updates.Count);$i++) {
        $u=$found.Updates.Item($i)
        @{kb=@(foreach ($n in $u.KBArticleIDs) {'KB'+$n});title=[string]$u.Title;updateId=[string]$u.Identity.UpdateID;revision=$u.Identity.RevisionNumber
          idType=(Get-TypeName $u.Identity.UpdateID);revisionType=(Get-TypeName $u.Identity.RevisionNumber);eula=$u.EulaAccepted;downloaded=$u.IsDownloaded;input=$u.InstallationBehavior.CanRequestUserInput}
    })}
}

Add-Fact 'system' {$k=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion';@($k.ProductName,$k.DisplayVersion,$k.CurrentBuildNumber,$k.UBR,$env:PROCESSOR_ARCHITECTURE) -join ' | '}
Add-Fact 'isSystem' {[Security.Principal.WindowsIdentity]::GetCurrent().IsSystem}
switch ($Operation) {
    'Probe' {
        Add-Fact 'updateAgentBusy' {$b=(New-Object -ComObject Microsoft.Update.Installer).IsBusy;@{value=$b;type=(Get-TypeName $b)}}
        Add-Fact 'restartRequired' {$b=(New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired;@{value=$b;type=(Get-TypeName $b)}}
        Add-Fact 'installerTransaction' {$m=$null;$a=[Threading.Mutex]::TryOpenExisting('Global\_MSIExecute',[ref]$m);if ($m) {$m.Dispose()};$a}
        Add-Fact 'offered' {Get-Updates "IsInstalled=0 and IsHidden=0 and Type='Software'" $true}
        Add-Fact 'installed' {Get-Updates "IsInstalled=1 and Type='Software'" $false}
        if (-not $NoWinGet) {
            Add-Fact 'winget' {
                $file=Get-ChildItem -LiteralPath (Join-Path $env:ProgramFiles 'PowerShell\Modules\Microsoft.WinGet.Client') -Filter 'Microsoft.WinGet.Client.psd1' -Recurse -File |
                    Sort-Object -Property {[version]$_.Directory.Name} -Descending | Select-Object -First 1
                Import-Module -Name $file.FullName -ErrorAction Stop
                $sets=@((Get-Command Update-WinGetPackage).ParameterSets | ForEach-Object {$n=@($_.Parameters | ForEach-Object {$_.Name});@{name=$_.Name;object=$n -ccontains 'PSCatalogPackage';version=$n -ccontains 'Version'}})
                $all=@(Get-WinGetPackage -AcceptSourceAgreements)
                @{module=$file.Directory.Name;updateParameterSets=$sets;total=$all.Count;offered=@($all | Where-Object {$_.IsUpdateAvailable} | Select-Object -First 20 | ForEach-Object {
                    $newest=[string](@($_.AvailableVersions) | Select-Object -First 1)
                    @{id=[string]$_.Id;source=[string]$_.Source;installed=[string]$_.InstalledVersion;newest=$newest;entries=@($all | Where-Object Id -eq $_.Id).Count
                      comparedWithItself=[string]$_.CompareToVersion([string]$_.InstalledVersion);comparedWithNewest=[string]$_.CompareToVersion($newest)}})}
            }
        }
    }
    'OtherUpdate' {
        $session=New-Object -ComObject Microsoft.Update.Session; $session.ClientApplicationID='Lab, another program'
        $found=$session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'"); $some=New-Object -ComObject Microsoft.Update.UpdateColl
        for ($i=0;$i -lt $found.Updates.Count;$i++) {$u=$found.Updates.Item($i);if ($Kb.Substring(2) -in @($u.KBArticleIDs)) {if (-not $u.EulaAccepted) {$u.AcceptEula()};$null=$some.Add($u)}}
        if (-not $some.Count) {throw "$Kb is not offered here."}
        $down=$session.CreateUpdateDownloader();$down.Updates=$some;$result.downloadStarted=[DateTime]::UtcNow.ToString('o');$result.download=[int]$down.Download().ResultCode
        $install=$session.CreateUpdateInstaller();$install.Updates=$some;$result.installStarted=[DateTime]::UtcNow.ToString('o');$done=$install.Install()
        $result.installEnded=[DateTime]::UtcNow.ToString('o');$result.install=[int]$done.ResultCode;$result.restartRequired=$done.RebootRequired
    }
    'Evidence' {
        Add-Fact 'updateHistory' {$s=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher();$n=[Math]::Min(30,$s.GetTotalHistoryCount());if ($n) {@(foreach ($h in $s.QueryHistory(0,$n)) {
            @{date=$h.Date.ToString('o');operation=$h.Operation;result=$h.ResultCode;hresult=('0x{0:X8}' -f $h.HResult);client=[string]$h.ClientApplicationID;title=[string]$h.Title;updateId=[string]$h.UpdateIdentity.UpdateID;revision=$h.UpdateIdentity.RevisionNumber}})}}
        Add-Fact 'installerEvents' {@(Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='MsiInstaller'} -MaxEvents 40 | ForEach-Object {$_.TimeCreated.ToUniversalTime().ToString('o')+' '+$_.Id+' '+(Hide-Secrets ($_.Message -split "`n")[0])})}
        Add-Fact 'taskEvents' {@(Get-WinEvent -LogName 'Microsoft-Windows-TaskScheduler/Operational' -MaxEvents 400 | Where-Object {$_.Message -match 'Patchplan'} | ForEach-Object {$_.TimeCreated.ToUniversalTime().ToString('o')+' '+$_.Id+' '+($_.Message -split "`n")[0]})}
        Add-Fact 'tasks' {@(Get-ScheduledTask -TaskName 'Patchplan Home Agent*' | ForEach-Object {@{name=$_.TaskName;user=$_.Principal.UserId;instances=[string]$_.Settings.MultipleInstances;limit=$_.Settings.ExecutionTimeLimit;xml=(Hide-Secrets (Export-ScheduledTask -TaskName $_.TaskName))}})}
        foreach ($channel in 'Windows Update','WinGet System') {
            $folder='C:\Program Files\PatchplanHomeAgent - '+$channel
            if (-not (Test-Path -LiteralPath $folder)) {continue}
            Add-Fact ('agent '+$channel) {@{files=@(Get-ChildItem -LiteralPath $folder -File | ForEach-Object {$_.Name+' '+$_.LastWriteTimeUtc.ToString('o')});settingsHash=(Get-FileHash -LiteralPath (Join-Path $folder 'runner.json')).Hash
                hold=$(if (Test-Path -LiteralPath (Join-Path $folder 'hold.json')) {Hide-Secrets (Get-Content -LiteralPath (Join-Path $folder 'hold.json') -Raw)});lastResult=$(if (Test-Path -LiteralPath (Join-Path $folder 'last-result-go.json')) {Hide-Secrets (Get-Content -LiteralPath (Join-Path $folder 'last-result-go.json') -Raw)})
                log=@(Get-Content -LiteralPath (Join-Path $folder 'runner.log') -Tail 200 | ForEach-Object {Hide-Secrets $_})}}
        }
        Add-Fact 'guard' {@(Get-ChildItem -LiteralPath 'C:\Program Files\Patchplan Home Guard' -Recurse -File | ForEach-Object {$_.FullName+' '+$_.LastWriteTimeUtc.ToString('o')+$(if ($_.Extension -in '.json','.exe') {' '+(Get-FileHash -LiteralPath $_.FullName).Hash})})}
    }
}
$result.ended=[DateTime]::UtcNow.ToString('o')
[IO.File]::WriteAllText($OutFile,($result | ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
$result | ConvertTo-Json -Depth 8
