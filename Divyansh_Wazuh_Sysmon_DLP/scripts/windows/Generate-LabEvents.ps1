#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [ValidatePattern('^[A-Za-z]$')]
    [string]$UsbDriveLetter,
    [switch]$KeepRunKeyMarkerForSCA
)

$ErrorActionPreference = 'Stop'
$labRoot = Join-Path $env:ProgramData 'DLP-Lab'
$sensitiveDir = Join-Path $labRoot 'Sensitive'
$appDataLab = Join-Path $env:APPDATA 'DLP-Lab'
$syntheticFile = Join-Path $sensitiveDir 'synthetic-customer-records.xlsx'
$roamingMarker = Join-Path $appDataLab 'keylogger-detection-simulation.ps1'
$runPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$runName = 'DLP_LAB_KEYLOGGER_SIMULATION'
$runValue = 'C:\DLP-Lab\NO-EXECUTABLE-LAB-MARKER.exe'
$taskName = 'DLP-LAB-100108-' + (Get-Date -Format 'yyyyMMddHHmmssfff')
$taskExe = Join-Path $env:SystemRoot 'System32\schtasks.exe'
$curlExe = Join-Path $env:SystemRoot 'System32\curl.exe'

if (Test-Path -LiteralPath $syntheticFile) { throw "Test file already exists: $syntheticFile. Inspect it before rerunning." }
if (Test-Path -LiteralPath $roamingMarker) { throw "AppData marker already exists: $roamingMarker. Inspect it before rerunning." }
$existingRun = Get-ItemProperty -Path $runPath -Name $runName -ErrorAction SilentlyContinue
if ($existingRun) { throw "Run-key marker already exists: $runName. Inspect it before rerunning." }
New-Item -ItemType Directory -Path $sensitiveDir -Force | Out-Null
New-Item -ItemType Directory -Path $appDataLab -Force | Out-Null

$usbVolume = $null
if ($UsbDriveLetter) {
    $driveId = $UsbDriveLetter.ToUpperInvariant() + ':'
    $usbVolume = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='$driveId'"
    if (-not $usbVolume) { throw "Drive $driveId was not found." }
    if ($usbVolume.DriveType -ne 2) { throw "Drive $driveId is not removable (DriveType=2). No USB copy will be made." }
}

try {
    Write-Host '1/6 - Creating a synthetic sensitive-file marker for FIM.' -ForegroundColor Cyan
@'
DLP LAB SYNTHETIC TEST FILE - NOT A REAL WORKBOOK OR CUSTOMER RECORD
LAB_RECORD_ID=TEST-0001
NAME=Example Person
EMAIL=person@example.invalid
CLASSIFICATION=CONFIDENTIAL-TEST
'@ | Set-Content -LiteralPath $syntheticFile -Encoding UTF8
    Start-Sleep -Seconds 5
    Add-Content -LiteralPath $syntheticFile -Value "FIM_MODIFICATION_TEST=$(Get-Date -Format o)"
    Start-Sleep -Seconds 5

    Write-Host '2/6 - Creating a harmless AppData script marker. The file is never executed.' -ForegroundColor Cyan
@'
# DLP LAB DETECTION MARKER ONLY.
# This is not a keylogger. It does not collect keystrokes, passwords, clipboard text or screenshots.
'@ | Set-Content -LiteralPath $roamingMarker -Encoding UTF8
    Start-Sleep -Seconds 3

    Write-Host '3/6 - Creating a temporary Run-key indicator.' -ForegroundColor Cyan
    New-Item -Path $runPath -Force | Out-Null
    New-ItemProperty -Path $runPath -Name $runName -Value $runValue -PropertyType String -Force | Out-Null
    Start-Sleep -Seconds 3
    if (-not $KeepRunKeyMarkerForSCA) {
        Remove-ItemProperty -Path $runPath -Name $runName -ErrorAction SilentlyContinue
    } else {
        Write-Warning "Run-key marker retained for SCA. Remove it after the assessment: Remove-ItemProperty -Path '$runPath' -Name '$runName'"
    }

    Write-Host '4/6 - Generating process/network events. One curl process requests three HTTPS endpoints.' -ForegroundColor Cyan
    if (Test-Path -LiteralPath $curlExe) {
        & $curlExe -I --max-time 15 'https://example.com' 'https://www.microsoft.com' 'https://www.iana.org' | Out-Host
        Write-Host "curl exit code: $LASTEXITCODE. Verify Event ID 1 and at least two Event ID 3 events with one ProcessGuid." -ForegroundColor Yellow
    } else {
        Write-Warning "curl.exe was not found at $curlExe; rules 100102 and 100103 cannot be tested on this run."
    }

    Write-Host '5/6 - Creating then deleting a harmless temporary scheduled task.' -ForegroundColor Cyan
    try {
        & $taskExe /Create /TN $taskName /SC ONLOGON /TR 'cmd.exe /c exit 0' /F | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "schtasks /Create failed with exit code $LASTEXITCODE." }
        Start-Sleep -Seconds 3
    } finally {
        & $taskExe /Delete /TN $taskName /F 2>$null | Out-Null
    }
    Write-Host 'Temporary task deleted. Its action was only cmd.exe /c exit 0.' -ForegroundColor Green

    Write-Host '6/6 - Generating harmless Defender-pattern text and optional USB evidence.' -ForegroundColor Cyan
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $simulation = "Write-Output 'SIMULATION ONLY: Add-MpPreference -ExclusionPath C:\DLP-Lab\NeverCreated'"
    $child = Start-Process -FilePath $psExe -ArgumentList @('-NoProfile','-NonInteractive','-Command',$simulation) -Wait -PassThru -NoNewWindow
    if ($child.ExitCode -ne 0) { throw "Defender-pattern simulation failed with exit code $($child.ExitCode)." }

    if ($UsbDriveLetter) {
        $usbTarget = Join-Path ($UsbDriveLetter.ToUpperInvariant() + ':\') 'synthetic-customer-records.xlsx'
        if (Test-Path -LiteralPath $usbTarget) { throw "USB destination already exists: $usbTarget" }
        Copy-Item -LiteralPath $syntheticFile -Destination $usbTarget
        Start-Sleep -Seconds 3
        Write-Host "Copied only synthetic lab data to $usbTarget (DriveType=$($usbVolume.DriveType))." -ForegroundColor Green
    }

    Start-Sleep -Seconds 5
    Remove-Item -LiteralPath $syntheticFile -Force
    Write-Host 'Synthetic sensitive-folder file deleted after FIM create/modify evidence was generated.' -ForegroundColor Green
}
catch {
    Write-Warning "Lab event generation stopped: $($_.Exception.Message)"
    throw
}

Write-Host ''
Write-Host 'Expected custom Dashboard alerts include 100101, 100102, 100103 and 100108.' -ForegroundColor Yellow
Write-Host 'Rule 100103 requires at least two network-connect records from the same curl ProcessGuid.' -ForegroundColor Yellow
Write-Host 'The AppData marker is retained for SCA. Remove it after screenshots/evidence are collected.' -ForegroundColor Yellow
Write-Host 'No keylogger, keyboard hook, password collector, clipboard-content reader or upload is used.' -ForegroundColor Green
