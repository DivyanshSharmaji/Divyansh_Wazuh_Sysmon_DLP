#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess=$true)]
param()
$ErrorActionPreference = 'Stop'
$runPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$runName = 'DLP_LAB_KEYLOGGER_SIMULATION'
$runExpected = 'C:\DLP-Lab\NO-EXECUTABLE-LAB-MARKER.exe'
$roamingMarker = Join-Path $env:APPDATA 'DLP-Lab\keylogger-detection-simulation.ps1'
$sensitiveFile = Join-Path $env:ProgramData 'DLP-Lab\Sensitive\synthetic-customer-records.xlsx'
if (Test-Path -LiteralPath $roamingMarker) {
    $text = Get-Content -LiteralPath $roamingMarker -Raw
    if ($text -match 'DLP LAB DETECTION MARKER ONLY') {
        if ($PSCmdlet.ShouldProcess($roamingMarker,'Remove lab marker')) { Remove-Item -LiteralPath $roamingMarker -Force }
    } else { Write-Warning "Not removing unexpected file: $roamingMarker" }
}
$runProps = Get-ItemProperty -Path $runPath -Name $runName -ErrorAction SilentlyContinue
if ($runProps) {
    $prop = $runProps.PSObject.Properties[$runName]
    if ($prop -and [string]$prop.Value -ceq $runExpected) {
        if ($PSCmdlet.ShouldProcess("$runPath\$runName",'Remove lab Run-key marker')) { Remove-ItemProperty -Path $runPath -Name $runName -ErrorAction SilentlyContinue }
    } else { Write-Warning 'Run-key marker exists but has a different value; leaving it untouched.' }
}
if (Test-Path -LiteralPath $sensitiveFile) {
    $text = Get-Content -LiteralPath $sensitiveFile -Raw
    if ($text -match 'DLP LAB SYNTHETIC TEST FILE') {
        if ($PSCmdlet.ShouldProcess($sensitiveFile,'Remove lab test file')) { Remove-Item -LiteralPath $sensitiveFile -Force }
    } else { Write-Warning "Not removing unexpected file: $sensitiveFile" }
}
Write-Host 'Cleanup finished. Only exact, recognized DLP-Lab marker artifacts were considered.' -ForegroundColor Green
