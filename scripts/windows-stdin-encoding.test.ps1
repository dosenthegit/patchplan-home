#Requires -Version 5.1
# K-26: inspect raw redirected stdin in a harmless local child process.
# No network, installed agent, credentials, or package operations.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../agents/windows/Transport.ps1')
$original = [Console]::InputEncoding
$utf8 = [Text.UTF8Encoding]::new($false,$true)
$child = @'
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$buffer = [IO.MemoryStream]::new()
try {
    [Console]::OpenStandardInput().CopyTo($buffer)
    [Console]::Write([Convert]::ToBase64String($buffer.ToArray()))
} finally { $buffer.Dispose() }
'@
$fixtureDir = Join-Path ([IO.Path]::GetTempPath()) ('patchplan-stdin-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $fixtureDir
$childPath = Join-Path $fixtureDir 'Read-RawInput.ps1'
$shellName = if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' }

try {
    Set-Content -LiteralPath $childPath -Value $child -Encoding ASCII
    # Exercise the legacy default which triggered the original CI failure.
    [Console]::InputEncoding = [Text.UTF8Encoding]::new($true)
    $legacy = [Console]::InputEncoding
    $legacyPreamble = [Convert]::ToBase64String($legacy.GetPreamble())
    $unicode = ([string][char]0x00e5) + [char]0x6f22
    $payloads = @('null',('{"message":"' + $unicode + '"}'),("url = `"https://fixture.invalid/`"`nheader = `"x-test: $unicode`"`n"))
    foreach ($payload in $payloads) {
        $start = [Diagnostics.ProcessStartInfo]::new()
        $start.FileName = Join-Path $PSHOME $shellName
        $start.Arguments = '-NoProfile -NonInteractive -File "{0}"' -f $childPath
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardInput = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $process = Start-HomeUtf8InputProcess $start
        try {
            if ([Console]::InputEncoding.CodePage -ne $legacy.CodePage -or
                [Convert]::ToBase64String([Console]::InputEncoding.GetPreamble()) -cne $legacyPreamble) {
                throw 'Parent console encoding was not restored.'
            }
            if ($process.StandardInput.Encoding.GetPreamble().Length -ne 0) { throw 'Child input writer has a BOM.' }
            $output = $process.StandardOutput.ReadToEndAsync()
            $diagnostic = $process.StandardError.ReadToEndAsync()
            Send-HomeUtf8ProcessInput $process $payload
            if (-not $process.WaitForExit(15000)) { throw 'Raw input fixture did not receive EOF.' }
            $expected = [Convert]::ToBase64String($utf8.GetBytes($payload))
            if ($process.ExitCode -ne 0 -or $output.GetAwaiter().GetResult().Trim() -cne $expected) {
                throw "Raw input differed from the exact UTF-8 bytes: $($diagnostic.GetAwaiter().GetResult())"
            }
        } finally {
            # This child only reads synthetic bytes; close its pipe on assertion failure.
            try { $process.StandardInput.BaseStream.Dispose() } finally { $process.Dispose() }
        }
    }
} finally {
    try { [Console]::InputEncoding = $original } finally { Remove-Item -LiteralPath $fixtureDir -Recurse -Force }
}
Write-Output 'PASS: BOM-free exact UTF-8 and EOF for JSON, null and curl configuration; console encoding restored.'
