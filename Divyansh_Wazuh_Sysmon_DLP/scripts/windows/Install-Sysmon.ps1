#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [switch]$ApplyToExisting
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$projectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$configSource = Join-Path $projectRoot 'configs\sysmon\sysmonconfig.xml'
$installDir = Join-Path $env:ProgramData 'DLP-Lab\Sysmon'
$zipPath = Join-Path $env:TEMP 'Sysmon.zip'

if (-not (Test-Path -LiteralPath $configSource)) {
    throw "Project Sysmon configuration not found: $configSource"
}

$existing = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
if (-not $existing) { $existing = Get-Service -Name 'Sysmon' -ErrorAction SilentlyContinue }
if ($existing -and -not $ApplyToExisting) {
    throw 'Sysmon is already installed. Review it first, then rerun with -ApplyToExisting if you intentionally want this lab configuration applied.'
}

New-Item -ItemType Directory -Path $installDir -Force | Out-Null
Write-Host 'Downloading Sysmon from Microsoft Sysinternals...' -ForegroundColor Cyan
Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zipPath -UseBasicParsing
Expand-Archive -LiteralPath $zipPath -DestinationPath $installDir -Force
Copy-Item -LiteralPath $configSource -Destination (Join-Path $installDir 'sysmonconfig.xml') -Force

$sysmonExe = Join-Path $installDir 'Sysmon64.exe'
if (-not (Test-Path -LiteralPath $sysmonExe)) { throw "Sysmon64.exe not found at $sysmonExe" }
$sysmonSignature = Get-AuthenticodeSignature -FilePath $sysmonExe
if ($sysmonSignature.Status -ne 'Valid' -or $sysmonSignature.SignerCertificate.Subject -notmatch 'Microsoft') {
    throw "Sysmon executable signature validation failed (status: $($sysmonSignature.Status), signer: $($sysmonSignature.SignerCertificate.Subject))."
}
$configPath = Join-Path $installDir 'sysmonconfig.xml'

if ($existing) {
    & $sysmonExe -c $configPath
} else {
    & $sysmonExe -accepteula -i $configPath
}
if ($LASTEXITCODE -ne 0) { throw "Sysmon exited with code $LASTEXITCODE." }

Write-Host 'Sysmon installed/configured. Current configuration:' -ForegroundColor Green
& $sysmonExe -c
Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue | Format-Table Name, Status, StartType -AutoSize
Get-Service -Name 'Sysmon' -ErrorAction SilentlyContinue | Format-Table Name, Status, StartType -AutoSize
