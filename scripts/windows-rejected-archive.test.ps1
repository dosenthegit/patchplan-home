$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
# K38: a server that rejects every result cannot fill the disk; unknown outcomes are always kept.
$runnerPath = Join-Path (Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'agents') 'windows') 'Runner.ps1'
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($runnerPath, [ref]$null, [ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
$publish = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Publish-Result' }, $false)
if (-not $publish) { throw 'Publish-Result was not found.' }
. ([scriptblock]::Create($publish.Extent.Text))
function Invoke-JobApi { throw 'Synthetic rejection' }
function Get-HttpStatus { return 400 }
function Write-RunnerFailure { }
function Write-RunnerLog { }
function Write-StateFile { }
function Set-LocalHold { }
$directory = Join-Path ([IO.Path]::GetTempPath()) ('patchplan-test-' + [guid]::NewGuid().ToString())
$null = New-Item -ItemType Directory -Path $directory
try {
    $journal = Join-Path $directory 'pending.json'
    $unknown = Join-Path $directory 'rejected-unknown.json'
    Set-Content -LiteralPath $unknown -Value '{"result":{"state":  "unknown"}}'
    (Get-Item -LiteralPath $unknown).LastWriteTimeUtc = [DateTime]::UtcNow.AddDays(-30)
    for ($i = 0; $i -lt 60; $i++) {
        $path = Join-Path $directory ('rejected-{0:D2}.json' -f $i)
        Set-Content -LiteralPath $path -Value '{"result":{"state":"action"}}'
        (Get-Item -LiteralPath $path).LastWriteTimeUtc = [DateTime]::UtcNow.AddHours(-1 - $i)
    }
    $id = [guid]::NewGuid().ToString()
    Set-Content -LiteralPath $journal -Value '{"result":{"state":"action"}}'
    if (-not (Publish-Result @{id=$id;result=@{state='action';message='Synthetic'}})) { throw 'Rejected result was not archived.' }
    $left = @(Get-ChildItem -LiteralPath $directory -Filter 'rejected-*.json')
    if ($left.Count -ne 51) { throw "Expected 50 results and one unknown outcome, found $($left.Count)." }
    if (-not (Test-Path -LiteralPath $unknown)) { throw 'Unknown outcome was removed.' }
    if (-not @($left | Where-Object { $_.Name -like "rejected-$id-*" }).Count) { throw 'Newest result was removed.' }
    Write-Output 'PASS: rejected result archive is bounded and keeps unknown outcomes.'
} finally { Remove-Item -LiteralPath $directory -Recurse -Force }
