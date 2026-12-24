$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$source = Join-Path $PSScriptRoot '..\agents\windows\Runner.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
foreach ($name in 'Test-LocalJob','Test-PackageName','Test-JobPackages','Test-LocalAction') {
    $fn = $ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
    if (-not $fn) { throw "Missing runner function: $name" }
    . ([scriptblock]::Create($fn.Extent.Text))
}
$settings = [pscustomobject]@{channel='winget';allowReboot=$false}
$uri = [uri]'https://example.test'
if (Test-LocalAction 'winget') { throw 'Missing permission allowed.' }
$settings | Add-Member -NotePropertyName allowPatch -NotePropertyValue $true
if (Test-LocalAction 'winget') { throw 'Missing profile allowed.' }
$settings | Add-Member -NotePropertyName profile -NotePropertyValue 'managed'
if (-not (Test-LocalAction 'winget') -or (Test-LocalAction 'reboot') -or (Test-LocalAction 'execute-script')) { throw 'Local action policy failed.' }
$uri = [uri]'http://example.test'
if (Test-LocalAction 'winget') { throw 'HTTP permitted a maintenance job.' }
$uri = [uri]'https://example.test'
foreach ($id in '--override','a;cmd','a/b','a b','') {
    if (Test-JobPackages ([pscustomobject]@{action='winget';packages=@($id)})) { throw "Accepted malformed identifier." }
}
if (-not (Test-JobPackages ([pscustomobject]@{action='winget';packages=@()}))) { throw 'Explicit all-upgrades offer rejected.' }
if (Test-JobPackages ([pscustomobject]@{action='winget'})) { throw 'Missing package list became all upgrades.' }
if (Test-JobPackages ([pscustomobject]@{action='windows-update';packages=@('KB1234567')})) { throw 'Cross-channel action accepted.' }
if (Test-JobPackages ([pscustomobject]@{action='winget';packages=@('Vendor.App');excluded=@('--force')})) { throw 'Malformed exclusion accepted.' }
$settings | Add-Member -NotePropertyName allowPatchAll -NotePropertyValue $false
if (Test-LocalJob ([pscustomobject]@{action='winget';packages=@()})) { throw 'Bulk patch allowed.' }
if (-not (Test-LocalJob ([pscustomobject]@{action='winget';packages=@('Vendor.App')}))) { throw 'Targeted patch denied.' }
if (Test-JobPackages ([pscustomobject]@{action='reboot';packages=@()})) { throw 'WinGet reboot accepted.' }
if (Test-JobPackages ([pscustomobject]@{action='winget';packages=@("Vendor.App`n")})) { throw 'Trailing newline accepted.' }
Write-Output 'PASS: exact WinGet identifiers, exclusions, bulk, reboot and trailing characters follow the local policy.'
