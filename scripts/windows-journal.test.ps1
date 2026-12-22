$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

$root = Split-Path -Parent $PSScriptRoot
$windows = Join-Path $root 'agents\windows'
foreach ($name in 'Runner.ps1','Install-Runner.ps1','Transport.ps1','Inventory.ps1') {
    $fileTokens = $null
    $fileErrors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $windows $name),
        [ref]$fileTokens,[ref]$fileErrors)
    if ($fileErrors.Count) { throw ($fileErrors | Out-String) }
}
. (Join-Path $windows 'Transport.ps1')
$encoded = ConvertTo-PatchplanCurlValue '{"message":"a\b"}'
if ($encoded -cne '"{\"message\":\"a\\b\"}"') { throw 'Windows curl config escaping failed.' }

if ((Get-PatchplanForbiddenHint '{"code":"network_boundary"}') -notmatch 'PATCHPLAN_TRUSTED_PROXIES') { throw 'Network boundary diagnostic missing.' }
if ((Get-PatchplanForbiddenHint '{"code":"transport_not_secure"}') -notmatch 'without TLS') { throw 'Transport diagnostic missing.' }
if ((Get-PatchplanForbiddenHint '<html>arbitrary proxy response</html>') -match 'arbitrary') { throw 'Raw proxy response leaked into diagnostic.' }

$runnerPath = Join-Path $root 'agents\windows\Runner.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($runnerPath, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
foreach ($name in 'Write-RunnerLog','Write-RunnerFailure') {
    $decl = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $false)
    if (-not $decl) { throw "Missing $name." }
    . ([scriptblock]::Create($decl.Extent.Text))
}

$directory = Join-Path ([IO.Path]::GetTempPath()) ('patchplan-test-' + [guid]::NewGuid().ToString())
$null = New-Item -ItemType Directory -Path $directory
try {
    $script:runnerLog = Join-Path $directory 'runner.log'
    # Runner.ps1 declares this parameter; initialize it when testing extracted functions.
    $script:GoWorker = ''
    [IO.File]::WriteAllText($script:runnerLog, ('x' * 65536))
    $script:runnerStage = 'api-poll'
    Write-RunnerLog 'started' @{system=$true;tls='Tls13';channel='windows-update'}
    try { throw 'Deliberately private exception text.' } catch { Write-RunnerFailure $_ }
    $entries = @(Get-Content -LiteralPath $script:runnerLog | ForEach-Object { $_ | ConvertFrom-Json })
    if ($entries.Count -ne 2 -or $entries[0].event -ne 'started' -or
        $entries[1].event -ne 'error' -or $entries[1].stage -ne 'api-poll') {
        throw 'Runner logging did not preserve the stage and event.'
    }
    if ((Get-Content -LiteralPath $script:runnerLog -Raw) -match 'Deliberately private') {
        throw 'Raw exception text appeared in the runner log.'
    }
    if (-not (Test-Path -LiteralPath ($script:runnerLog + '.1'))) { throw 'Runner log did not rotate.' }
    Write-Output 'Windows runner log rotation and redaction passed.'
} finally {
    Remove-Item -LiteralPath $directory -Recurse -Force
}

$installerPath = Join-Path (Split-Path -Parent $runnerPath) 'Install-Runner.ps1'
$installer = [System.Management.Automation.Language.Parser]::ParseFile($installerPath, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
$parameters = (Get-Command -Name $installerPath).Parameters
if ($parameters.ContainsKey('Update') -or $parameters.ContainsKey('CertificateThumbprint') -or -not $parameters.ContainsKey('EnrollmentSecret')) {
    throw 'The Windows installer performs fresh enrollments only.'
}
$policyFunction = $installer.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-AgentExecutionPolicyArgument'
}, $false)
if (-not $policyFunction) { throw 'Task policy selection was not found.' }
. ([scriptblock]::Create($policyFunction.Extent.Text))
$policies = @{MachinePolicy='Undefined';UserPolicy='Undefined';LocalMachine='Undefined';CurrentUser='RemoteSigned'}
function Get-ExecutionPolicy($Scope) { $policies[$Scope] }
try {
    if ((Get-AgentExecutionPolicyArgument 'windows-update' $false) -ne ' -ExecutionPolicy RemoteSigned') { throw 'A compatible Windows Update task needs its own RemoteSigned option.' }
    if ((Get-AgentExecutionPolicyArgument 'windows-update' $true) -or (Get-AgentExecutionPolicyArgument 'winget' $false)) { throw 'The policy override must be limited to opted-in Windows Update tasks.' }
    foreach ($scope in 'MachinePolicy','UserPolicy','LocalMachine','CurrentUser') {
        $earlier=$policies[$scope]
        $policies[$scope]='AllSigned'
        if ((Get-AgentExecutionPolicyArgument 'windows-update' $false)) { throw "The task must respect stricter policy in $scope." }
        $policies[$scope]=$earlier
    }
} finally {
    Remove-Item -LiteralPath 'Function:\Get-ExecutionPolicy'
}
Write-Output 'Windows installer parameters and policy selection passed.'

$hiddenProcess = $ast.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-HiddenProcess'
}, $false)
. ([scriptblock]::Create($hiddenProcess.Extent.Text))
$command = '[Console]::Write("inventory"); [Console]::Error.Write("diagnostic"); exit 7'
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
$shellName = if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' }
$result = Invoke-HiddenProcess (Join-Path $PSHOME $shellName) @('-NoProfile','-NonInteractive','-EncodedCommand',$encoded) 15000
if ($result.code -ne 7 -or $result.out -ne 'inventory' -or $result.err -ne 'diagnostic') {
    throw 'Hidden agent process did not capture the expected output and exit status.'
}
Write-Output 'PASS: Windows runner sources, logging, installer parameters and hidden process capture.'
