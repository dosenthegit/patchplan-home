param([Parameter(Mandatory)][string]$Executable)

$ErrorActionPreference = 'Stop'
if (!(Test-Path -LiteralPath $Executable -PathType Leaf)) { throw 'Required native Go bridge executable missing.' }
$Executable = (Resolve-Path -LiteralPath $Executable).Path
# Execute only the synthetic adapter, never the installed runner. Capture expected native
# exit codes explicitly in both PowerShell editions, independent of native stderr handling.
function Invoke-BridgeFixture([string]$InputJson) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $Executable
    $start.Arguments = ('--run-job "{0}" "{1}" "{2}" windows-update' -f $powershell,$adapter,$config)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($start)
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        $diagnostic = $process.StandardError.ReadToEndAsync()
        $inputBytes = [Text.UTF8Encoding]::new($false).GetBytes($InputJson)
        $process.StandardInput.BaseStream.Write($inputBytes,0,$inputBytes.Length)
        $process.StandardInput.BaseStream.Dispose()
        $process.WaitForExit()
        return @{code=$process.ExitCode;out=$output.GetAwaiter().GetResult();err=$diagnostic.GetAwaiter().GetResult()}
    } finally { $process.Dispose() }
}
$root = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $root
try {
    $adapter = Join-Path $root 'Adapter.ps1'
    $config = Join-Path $root 'runner.json'
    Set-Content -LiteralPath $adapter -Encoding UTF8 -Value @'
param($Config,$GoWorker)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$request = [Console]::In.ReadToEnd() | ConvertFrom-Json
Add-Content -LiteralPath "$Config.events" -Value $GoWorker -Encoding UTF8
switch ($GoWorker) {
    'claim' {
        if ($request.reservation -cne '0123456789abcdef0123456789abcdef') { exit 3 }
        '{"accepted":true}'
    }
    'execute' { '{"state":"installed","message":"Installed"}' }
    'report' {
        if ($request.state -cne 'installed') { exit 4 }
        if (-not (Test-Path -LiteralPath "$Config.reconnect")) {
            # Authentication rejection intentionally retains the journal without transient retries.
            '{"ok":false,"httpStatus":401}'
            exit 0
        }
        '{"ok":true}'
    }
}
'@
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $offer = @{
        id='12345678-1234-1234-1234-123456789012'
        reservation='0123456789abcdef0123456789abcdef'
        action='windows-update'
        packages=@()
        deadline=[DateTimeOffset]::UtcNow.AddMinutes(5).ToUnixTimeMilliseconds()
    } | ConvertTo-Json -Compress
    $first = Invoke-BridgeFixture $offer
    $pending = Join-Path $root 'pending-go.json'
    if ($first.code -ne 12 -or -not (Test-Path -LiteralPath $pending)) {
        throw "Expected undelivered result (exit 12), got $($first.code): $($first.err)"
    }
    $saved = Get-Content -LiteralPath $pending -Raw | ConvertFrom-Json
    if ($saved.schema -ne 2 -or $saved.phase -cne 'result' -or $saved.result.state -cne 'installed') {
        throw 'The fixture result was not retained as a schema-2 journal.'
    }
    New-Item -ItemType File -Path "$config.reconnect" | Out-Null
    $second = Invoke-BridgeFixture 'null'
    if ($second.code -ne 0 -or (Test-Path -LiteralPath $pending) -or -not (Test-Path -LiteralPath (Join-Path $root 'last-result-go.json'))) {
        throw "The journal must be archived after acknowledgement: $($second.err)"
    }
    if (((Get-Content -LiteralPath "$config.events") -join ',') -ne 'claim,execute,report,report') {
        throw 'Unexpected Windows adapter operation sequence.'
    }
    Write-Output 'PASS: native Windows Go bridge, journal retention and report-only recovery.'
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
