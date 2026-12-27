#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$DeploymentPath = ''
)

$ErrorActionPreference = 'Stop'

$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
if ([string]::IsNullOrWhiteSpace($DeploymentPath)) {
    $DeploymentPath = Join-Path $projectRoot 'deployment\wazuh-docker-4.14.12'
}
$DeploymentPath = [System.IO.Path]::GetFullPath($DeploymentPath)

function Require-Command([string]$Name) {
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "Required command '$Name' was not found. Install it and reopen PowerShell."
    }
}

Require-Command 'git'
Require-Command 'docker'

Write-Host 'Checking Docker Engine...' -ForegroundColor Cyan
& docker info *> $null
if ($LASTEXITCODE -ne 0) {
    throw 'Docker Engine is not running. Start Docker Desktop, wait until it says Engine running, then rerun this script.'
}
& docker compose version
if ($LASTEXITCODE -ne 0) { throw 'Docker Compose plugin is unavailable. Update Docker Desktop.' }

$computer = Get-CimInstance Win32_ComputerSystem
$totalRamGb = [math]::Round($computer.TotalPhysicalMemory / 1GB, 1)
$systemDrive = (Get-Item -LiteralPath $projectRoot).PSDrive.Name
$freeGb = [math]::Round((Get-PSDrive -Name $systemDrive).Free / 1GB, 1)
Write-Host "Detected RAM: $totalRamGb GB; free space on $systemDrive`: $freeGb GB" -ForegroundColor Cyan
if ($freeGb -lt 50) {
    throw "Wazuh's single-node Docker deployment needs about 50 GB of storage. Only $freeGb GB is free on $systemDrive`:. Free space before continuing."
}
if ($totalRamGb -lt 12) {
    Write-Warning "This computer has $totalRamGb GB RAM. Wazuh's official single-node Docker sizing is at least 8 GB for the stack, before Windows and VS Code use memory. The stack may become very slow or the indexer may fail because Windows and other applications also need memory. The script will continue, but successful operation is not guaranteed."
}

if (-not (Test-Path -LiteralPath $DeploymentPath)) {
    $parent = Split-Path -Parent $DeploymentPath
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
    Write-Host 'Cloning the official Wazuh Docker repository at v4.14.12...' -ForegroundColor Cyan
    & git clone --depth 1 --branch v4.14.12 https://github.com/wazuh/wazuh-docker.git $DeploymentPath
    if ($LASTEXITCODE -ne 0) { throw 'Git clone failed. Check your Internet connection and try again.' }
} else {
    $tag = (& git -C $DeploymentPath describe --tags --exact-match 2>$null).Trim()
    if ($tag -ne 'v4.14.12') {
        throw "Deployment folder already exists but is not the v4.14.12 tag (detected '$tag'). Rename/delete that folder after checking it, or pass a new -DeploymentPath."
    }
}

$stackPath = Join-Path $DeploymentPath 'single-node'
$composeFile = Join-Path $stackPath 'docker-compose.yml'
$generatorFile = Join-Path $stackPath 'generate-indexer-certs.yml'
if (-not (Test-Path $composeFile) -or -not (Test-Path $generatorFile)) {
    throw "The v4.14.12 single-node Compose files were not found under $stackPath."
}

# This is a local-only lab. Bind host-published ports to loopback so the
# manager, dashboard and indexer are not exposed to the local network.
$composeText = Get-Content -LiteralPath $composeFile -Raw
$portReplacements = @(
    @('"1514:1514"', '"127.0.0.1:1514:1514"'),
    @('"1515:1515"', '"127.0.0.1:1515:1515"'),
    @('"514:514/udp"', '"127.0.0.1:514:514/udp"'),
    @('"55000:55000"', '"127.0.0.1:55000:55000"'),
    @('"9200:9200"', '"127.0.0.1:9200:9200"'),
    @('- 443:5601', '- 127.0.0.1:443:5601')
)
foreach ($pair in $portReplacements) {
    $composeText = $composeText.Replace($pair[0], $pair[1])
}
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
[System.IO.File]::WriteAllText($composeFile, $composeText, $utf8NoBom)

Push-Location $stackPath
try {
    Write-Host 'Validating the Compose configuration...' -ForegroundColor Cyan
    & docker compose config --quiet
    if ($LASTEXITCODE -ne 0) { throw 'Compose configuration validation failed.' }

    Write-Host 'Generating Wazuh 4.14.12 certificates...' -ForegroundColor Cyan
    & docker compose -f generate-indexer-certs.yml run --rm generator
    if ($LASTEXITCODE -ne 0) { throw 'Certificate generation failed. Review the output above.' }

    Write-Host 'Starting Wazuh Manager, Indexer and Dashboard...' -ForegroundColor Cyan
    & docker compose up -d
    if ($LASTEXITCODE -ne 0) { throw 'Wazuh Docker deployment did not start successfully.' }

    Write-Host ''
    Write-Host 'Container status:' -ForegroundColor Green
    & docker compose ps
    Write-Host ''
    Write-Host 'Dashboard: https://localhost' -ForegroundColor Green
    Write-Host 'Lab default login for this tagged Compose file: admin / SecretPassword' -ForegroundColor Yellow
    Write-Host 'The browser certificate warning is expected for the self-signed lab certificate.' -ForegroundColor Yellow
    Write-Host "Deployment folder: $stackPath"
    Write-Host 'Keep Docker Desktop running while you use Wazuh.'
} finally {
    Pop-Location
}
