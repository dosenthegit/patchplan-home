#Requires -Version 5.1
#Requires -RunAsAdministrator
# Prepare a disposable Windows lab guest before its clean snapshot is taken:
#   .\prepare.ps1 -Lab pph-lab-1 -PublicKey (Get-Content id.pub) -LabCa ca.crt -ServerName patchplan-lab.example -ServerAddress 10.99.0.1
# Leave at least two Windows updates pending in the snapshot: the cases need real updates to install.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('^pph-lab-[a-z0-9.-]+$')][string]$Lab,[Parameter(Mandatory)][string]$PublicKey,[Parameter(Mandatory)][string]$LabCa,[Parameter(Mandatory)][string]$ServerName,[Parameter(Mandatory)][ipaddress]$ServerAddress)
$ErrorActionPreference='Stop'
if (Get-ScheduledTask -TaskName 'Patchplan Home Agent -*' -ErrorAction SilentlyContinue) {throw 'A Patchplan agent is installed here. This is not a clean lab guest.'}
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Out-Null
Set-Service sshd -StartupType Automatic; Start-Service sshd
New-ItemProperty -Path HKLM:\SOFTWARE\OpenSSH -Name DefaultShell -Value 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -PropertyType String -Force | Out-Null
$keys='C:\ProgramData\ssh\administrators_authorized_keys'
Set-Content -LiteralPath $keys -Value $PublicKey -Encoding ascii
& icacls.exe $keys /inheritance:r /grant '*S-1-5-32-544:F' '*S-1-5-18:F' | Out-Null
Import-Certificate -FilePath $LabCa -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
Add-Content -LiteralPath C:\Windows\System32\drivers\etc\hosts -Value "$ServerAddress $ServerName"
# Nothing but the tested agent may install updates or restart during a case.
$au='HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
New-Item -Path $au -Force | Out-Null
New-ItemProperty -Path $au -Name NoAutoUpdate -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path $au -Name NoAutoRebootWithLoggedOnUsers -Value 1 -PropertyType DWord -Force | Out-Null
Set-Content -LiteralPath C:\ProgramData\patchplan-lab.txt -Value $Lab -Encoding ascii
Write-Host "Prepared as $Lab. Install PowerShell 7 (and WinGet where supported), shut down, then take the snapshot."
