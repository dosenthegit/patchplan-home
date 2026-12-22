# Every command that the shipped PowerShell files call exists: in the files, in PowerShell or in the
# WinGet module. A call to a removed function otherwise shows up only when that line runs.
$ErrorActionPreference='Stop'
$files=@(Get-ChildItem (Join-Path $PSScriptRoot '..\agents\windows') -Filter *.ps1)+@(Get-ChildItem (Join-Path $PSScriptRoot '..\packaging') -Filter *.ps1)
$known=@('Get-WinGetPackage','Get-WinGetSource','Update-WinGetPackage')
if ($PSVersionTable.PSEdition -eq 'Core' -and !$IsWindows) {
 $known+='Get-Acl','Set-Acl','Get-CimInstance','Get-ScheduledTask','Set-ScheduledTask','Enable-ScheduledTask','Disable-ScheduledTask','Start-ScheduledTask','Register-ScheduledTask','Unregister-ScheduledTask',
  'New-ScheduledTaskAction','New-ScheduledTaskPrincipal','New-ScheduledTaskSettingsSet','New-ScheduledTaskTrigger'
}
$trees=@(foreach ($file in $files) {
 $tokens=$null;$errors=$null
 # The launcher is a template: whole-line placeholders are filled in by packaging/build.py.
 $text=[regex]::Replace([IO.File]::ReadAllText($file.FullName),'(?m)^@@[A-Z_]+@@\r?$','')
 $tree=[System.Management.Automation.Language.Parser]::ParseInput($text,[ref]$tokens,[ref]$errors)
 if ($errors.Count) {throw ('Parse error in '+$file.Name)}
 $tree
})
$defined=@($trees | ForEach-Object {$_.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst]},$true)} | ForEach-Object {$_.Name})
$missing=@($trees | ForEach-Object {$_.FindAll({param($n) $n -is [System.Management.Automation.Language.CommandAst]},$true)} | ForEach-Object {$_.GetCommandName()} |
 Where-Object {$_ -cmatch '^[A-Z][A-Za-z]+-[A-Za-z]+$'} | Sort-Object -Unique |
 Where-Object {$_ -notin $defined -and $_ -notin $known -and !(Get-Command $_ -ErrorAction SilentlyContinue)})
if ($files.Count -lt 10 -or $defined.Count -lt 50) {throw 'The shipped files were not found.'}
if ($missing.Count) {throw ('Undefined commands: '+($missing -join ', '))}
Write-Output "PASS: $($files.Count) shipped PowerShell files call only commands that exist."
