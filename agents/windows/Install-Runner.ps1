# Fresh enrollment of one Home channel. Called by the verified Setup.ps1; upgrades, repair and
# removal have their own tools and never run through this script.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('windows-update','winget')][string]$Channel,
    [Parameter(Mandatory)][uri]$Server,
    [switch]$AcceptWindowsUpdateEulas,
    [switch]$WinGetSystem,
    [switch]$UseSystemExecutionPolicy,
    [switch]$DeferStart,
    [switch]$AcceptWinGetAgreements,
    [SecureString]$EnrollmentSecret,
    [ValidateSet('Tls12','Tls13','SystemDefault')][string]$TlsPolicy = 'SystemDefault',
    [Alias('Profile')][ValidateSet('Inventory','Managed','Restricted')][string]$AgentProfile='Inventory',
    [switch]$AllowPatchAll,
    [switch]$AllowReboot
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
. (Join-Path $PSScriptRoot 'Transport.ps1')
. (Join-Path $PSScriptRoot 'Windows-Deployment.ps1')
$deployment=Enter-HomeDeployment
try {

$helper = Join-Path $PSScriptRoot 'patchplan-windows-inventory.exe'
if (-not (Test-Path -LiteralPath $helper -PathType Leaf)) { throw 'Verified local helper missing.' }
$runnerText = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Runner.ps1') -Raw
$expected = [regex]::Match($runnerText,'(?m)^\$script:inventoryHash = ''([a-f0-9]{64})''')
if (-not $expected.Success -or (Get-FileHash -LiteralPath $helper -Algorithm SHA256).Hash -ne $expected.Groups[1].Value) { throw 'Local Windows helper is not bound to the verified runner.' }

function Get-AgentExecutionPolicyArgument([string]$AgentChannel, [bool]$UseExistingPolicy) {
    if ($AgentChannel -eq 'windows-update' -and -not $UseExistingPolicy -and
        (Get-ExecutionPolicy -Scope MachinePolicy) -eq 'Undefined' -and
        (Get-ExecutionPolicy -Scope UserPolicy) -eq 'Undefined' -and
        (Get-ExecutionPolicy -Scope LocalMachine) -in 'Undefined','RemoteSigned' -and
        (Get-ExecutionPolicy -Scope CurrentUser) -notin 'AllSigned','Restricted') {
        return ' -ExecutionPolicy RemoteSigned'
    }
    return ''
}

if ($Server.Scheme -ne 'https' -or $Server.AbsolutePath -ne '/' -or $Server.Query -or $Server.Fragment -or $Server.UserInfo) {
    throw 'Enter an HTTPS origin without a path.'
}

if (($Channel -eq 'winget') -ne [bool]$WinGetSystem -or ($WinGetSystem -and -not $AcceptWinGetAgreements)) {
    throw 'The winget channel runs as SYSTEM and requires WinGetSystem and local agreement acceptance via AcceptWinGetAgreements.'
}
$current = [Security.Principal.WindowsIdentity]::GetCurrent()
$settingsName = 'Windows Update'
$powerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if (($AllowPatchAll -or $AllowReboot) -and $AgentProfile -eq 'Inventory') { throw 'Select Managed or Restricted before granting maintenance.' }
if ($AllowReboot -and $Channel -ne 'windows-update') { throw 'Only the Windows Update channel can restart the machine.' }
if (-not [Security.Principal.WindowsPrincipal]::new($current).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Install the system agent from an elevated PowerShell session.'
}
if ($WinGetSystem) {
    $settingsName = 'WinGet System'
    $powerShell = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
    $modulesRoot = Join-Path $env:ProgramFiles 'PowerShell\Modules\Microsoft.WinGet.Client'
    if (-not (Test-Path -LiteralPath $powerShell) -or -not (Test-Path -LiteralPath $modulesRoot)) {
        throw 'PowerShell 7 and Microsoft.WinGet.Client installed for AllUsers are required.'
    }
}
$directory = Join-Path $env:ProgramFiles ('PatchplanHomeAgent - ' + $settingsName)
$taskName = 'Patchplan Home Agent - ' + $settingsName
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$initialTrigger = New-ScheduledTaskTrigger -AtStartup

# An older or unfinished installation is never replaced or changed by an enrollment.
if ((Get-HomeTask $taskName) -or (Get-HomeTask $taskName.Replace('Patchplan Home Agent - ', 'Patchplan Home Legacy - ')) -or (Test-Path -LiteralPath (Join-Path $directory 'runner.json'))) {
    throw 'Agent already installed. Use the local repair, upgrade or removal tool before enrolling again.'
}
if ((Test-Path -LiteralPath $directory) -and ((Get-Item -LiteralPath $directory).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'The agent directory cannot be a reparse point.'
}
foreach ($file in 'Runner.ps1','Runner.ps1.new','Transport.ps1','Transport.ps1.new','Inventory.ps1','Inventory.ps1.new','runner.json','runner.json.new','runner.lock','patchplan-windows-inventory.exe','patchplan-windows-inventory.exe.new') {
    $target = Join-Path $directory $file
    if ((Test-Path -LiteralPath $target) -and ((Get-Item -LiteralPath $target).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Agent files cannot be reparse points.'
    }
}
$script = Join-Path $directory 'Runner.ps1'
$config = Join-Path $directory 'runner.json'
function New-HomeEnrollmentSettings {
    $secret = if ($EnrollmentSecret) { $EnrollmentSecret } else { Read-Host 'One-time enrollment code' -AsSecureString }
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
    try { $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
    if ($token -cnotmatch '^(home-)[a-f0-9]{64}$') { throw 'Invalid agent token.' }

    Write-Host "Enrollment starting with TLS policy: $TlsPolicy"
    try {
        $credentials = Invoke-PatchplanRequest -Server $Server -Operation enroll -Payload @{channel=$Channel} `
            -Token $token -TlsPolicy $TlsPolicy -UseDotNet
    } catch {
        if ($_.Exception -is [Net.WebException] -and $_.Exception.Status -in 'ReceiveFailure','ConnectionClosed','KeepAliveFailure','Timeout') {
            throw "PPH_ENROLL_UNCONFIRMED: No enrollment confirmation received with $TlsPolicy. Check registration in Home before issuing a fresh code."
        }
        throw
    }
    if ($credentials.channel -ne $Channel -or $credentials.token -cnotmatch '^[a-f0-9]{64}$') {
        throw 'Enrollment returned incompatible credentials.'
    }
    if ($script:PatchplanSuccessfulTls -cnotin 'SystemDefault','Tls13','Tls12') {throw 'Invalid enrollment TLS setting'}
    $TlsPolicy=$script:PatchplanSuccessfulTls
    Write-Host "Enrollment TLS policy: $script:PatchplanSuccessfulTls"
    $token = $credentials.token
    $settings = @{profile=$AgentProfile.ToLowerInvariant();allowPatch=($AgentProfile -ne 'Inventory');allowPatchAll=[bool]$AllowPatchAll;allowReboot=[bool]$AllowReboot;url=$Server.GetLeftPart([UriPartial]::Authority);token=$token;channel=$Channel;acceptEulas=[bool]$AcceptWindowsUpdateEulas
        wingetSystem=[bool]$WinGetSystem;acceptWinget=[bool]$AcceptWinGetAgreements;allowHttp=$false;certPath='';tlsPolicy=$TlsPolicy;tlsTransport='dotnet'}
    Remove-Variable token
    return $settings
}

$newDirectory=!(Test-Path -LiteralPath $directory)
$createdTask=$false
try {
$null = New-Item -ItemType Directory -Path $directory -Force
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
    $identity = [Security.Principal.SecurityIdentifier]::new($sid)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
}
Set-Acl -LiteralPath $directory -AclObject $acl

$policy = Get-AgentExecutionPolicyArgument $Channel ([bool]$UseSystemExecutionPolicy)
$taskArguments = '-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden{0} -File "{1}" -Config "{2}"' -f $policy,$script,$config
$action = New-ScheduledTaskAction -Execute $powerShell -WorkingDirectory $directory -Argument $taskArguments

$lock = $null
try {
    $lock = [IO.File]::Open((Join-Path $directory 'runner.lock'),[IO.FileMode]::OpenOrCreate,
        [IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    foreach ($file in 'Transport.ps1','Inventory.ps1','Runner.ps1') {
        $target = Join-Path $directory $file
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination ($target + '.new') -Force
        Move-Item -LiteralPath ($target + '.new') -Destination $target -Force
    }
    if (Test-Path -LiteralPath $helper -PathType Leaf) {
        $target = Join-Path $directory 'patchplan-windows-inventory.exe'
        Copy-Item -LiteralPath $helper -Destination ($target + '.new') -Force
        Move-Item -LiteralPath ($target + '.new') -Destination $target -Force
    }
    $repetition = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
    $taskSettings = New-HomeTaskSettings
    $taskSettings.Enabled = $false
    Register-ScheduledTask -TaskName $taskName -TaskPath '\' -Action $action -Trigger @($initialTrigger,$repetition) -Settings $taskSettings -Principal $principal -Force | Out-Null
    $createdTask=$true
} finally {
    if ($lock) { $lock.Dispose() }
}
& icacls.exe $directory /setowner '*S-1-5-32-544' /T
if ($LASTEXITCODE) {throw 'Cannot secure Home runtime ownership.'}
Assert-HomeProtected $directory
foreach ($artifact in 'Runner.ps1','Transport.ps1','Inventory.ps1','patchplan-windows-inventory.exe','runner.lock') {Assert-HomeProtected (Join-Path $directory $artifact)}
Assert-HomeTask (Get-HomeTask $taskName -Required) $directory $Channel
# Precreate a private credential file before redemption so local ACL errors do
# not consume a one-time code. Persist the response before the task is enabled.
[IO.File]::Open(($config+'.new'),'CreateNew','Write','None').Dispose()
& icacls.exe ($config + '.new') /setowner '*S-1-5-32-544' | Out-Null
if ($LASTEXITCODE) {throw 'Cannot secure enrollment credentials.'}
$settings=New-HomeEnrollmentSettings
$settings | ConvertTo-Json | Set-Content -LiteralPath ($config + '.new') -Encoding UTF8
Move-Item -LiteralPath ($config + '.new') -Destination $config -Force
if (-not $DeferStart) {
    Enable-ScheduledTask -TaskName $taskName -TaskPath '\' | Out-Null
    Start-ScheduledTask -TaskName $taskName -TaskPath '\'
}
} catch {
    # Never discard persisted credentials or jobs. A registered runtime is repairable.
    if (!(Test-Path -LiteralPath $config) -and (Test-Path -LiteralPath ($config+'.new')) -and (Get-Item -LiteralPath ($config+'.new')).Length -gt 0) {
        throw 'PPH_ENROLL_PERSIST: Protected runner.json.new exists. Use local Repair; do not issue another registration code.'
    }
    if (!(Test-Path -LiteralPath $config) -and $newDirectory) {
        if ($createdTask) {Unregister-ScheduledTask -TaskName $taskName -TaskPath '\' -Confirm:$false -ErrorAction Stop}
        if (Test-Path -LiteralPath $directory) {Remove-Item -LiteralPath $directory -Recurse -Force}
    }
    throw
}
Write-Output ("Agent task: {0}" -f $taskName)
Write-Output ("Local diagnostic log: {0}" -f (Join-Path $directory 'runner.log'))
Write-Output 'Check Last contact in Patchplan to confirm registration and agent connectivity.'

} finally {Exit-HomeDeployment $deployment}
