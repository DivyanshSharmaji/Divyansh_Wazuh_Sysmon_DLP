#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$ManagerAddress,

    [string]$AgentName = $env:COMPUTERNAME
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$version = '4.14.12'
$msiName = "wazuh-agent-$version-1.msi"
$downloadUrl = "https://packages.wazuh.com/4.x/windows/$msiName"
$msiPath = Join-Path $env:TEMP $msiName
$installLog = Join-Path $env:TEMP 'wazuh-agent-install.log'

if (Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue) {
    throw 'Wazuh agent service already exists. Do not run an installer over an existing agent without reviewing its version and configuration.'
}

Write-Host "Downloading Wazuh Agent $version from the official Wazuh package site..." -ForegroundColor Cyan
Invoke-WebRequest -Uri $downloadUrl -OutFile $msiPath -UseBasicParsing

$signature = Get-AuthenticodeSignature -FilePath $msiPath
if ($signature.Status -ne 'Valid') {
    throw "Wazuh MSI signature is not valid (status: $($signature.Status)). The installer will not run."
}
if ($signature.SignerCertificate.Subject -notmatch 'Wazuh') {
    throw "Unexpected MSI signer: $($signature.SignerCertificate.Subject). The installer will not run."
}

$arguments = @(
    '/i', ('"' + $msiPath + '"'), '/qn',
    '/l*v', ('"' + $installLog + '"'),
    ('WAZUH_MANAGER="' + $ManagerAddress + '"'),
    ('WAZUH_AGENT_NAME="' + $AgentName + '"')
) -join ' '

$process = Start-Process -FilePath 'msiexec.exe' -ArgumentList $arguments -Wait -PassThru
if ($process.ExitCode -ne 0) {
    throw "Wazuh Agent MSI failed with exit code $($process.ExitCode). Review $installLog."
}

Start-Service -Name 'WazuhSvc'
Get-Service -Name 'WazuhSvc' | Format-Table Name, Status, StartType -AutoSize
Write-Host "Installed Wazuh Agent $version. Confirm '$AgentName' becomes Active in Wazuh Dashboard." -ForegroundColor Green
Write-Host "Installer log: $installLog"
