#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [ValidateRange(30,300)]
    [int]$EventWaitSeconds = 60
)

$ErrorActionPreference = 'Stop'
$sysmonLog = 'Microsoft-Windows-Sysmon/Operational'
$curlExe = Join-Path $env:SystemRoot 'System32\curl.exe'
$taskExe = Join-Path $env:SystemRoot 'System32\schtasks.exe'
if (-not (Test-Path -LiteralPath $curlExe)) { throw "curl.exe not found: $curlExe" }
if (-not (Test-Path -LiteralPath $taskExe)) { throw "schtasks.exe not found: $taskExe" }
$sysmonService = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
if (-not $sysmonService) { $sysmonService = Get-Service -Name 'Sysmon' -ErrorAction SilentlyContinue }
if (-not $sysmonService -or $sysmonService.Status -ne 'Running') { throw 'Sysmon service is not running.' }
if ((Get-Service -Name 'WazuhSvc' -ErrorAction Stop).Status -ne 'Running') { throw 'Wazuh Agent service WazuhSvc is not running.' }

$start = Get-Date
$taskName = 'DLP-LAB-VERIFY-100108-' + (Get-Date -Format 'yyyyMMddHHmmssfff')
Write-Host 'Generating three HTTPS HEAD requests in a SINGLE curl.exe process...' -ForegroundColor Cyan
& $curlExe -I --max-time 15 'https://example.com' 'https://www.microsoft.com' 'https://www.iana.org' | Out-Host
$curlExit = $LASTEXITCODE
Write-Host "curl exit code: $curlExit" -ForegroundColor Yellow

Write-Host 'Generating one scheduled-task creation process event...' -ForegroundColor Cyan
try {
    & $taskExe /Create /TN $taskName /SC ONLOGON /TR 'cmd.exe /c exit 0' /F | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "schtasks /Create failed with exit code $LASTEXITCODE." }
    Start-Sleep -Seconds 3
}
finally {
    & $taskExe /Delete /TN $taskName /F 2>$null | Out-Null
}

function Get-EventDataMap {
    param([System.Diagnostics.Eventing.Reader.EventRecord]$Record)
    $eventXml = [xml]$Record.ToXml()
    $map = @{}
    # Use local-name() so the parser is not affected by the Event XML default namespace.
    foreach ($item in $eventXml.SelectNodes("//*[local-name()='Data']")) {
        $fieldName = $item.GetAttribute('Name')
        if (-not [string]::IsNullOrWhiteSpace($fieldName)) {
            $map[$fieldName] = [string]$item.InnerText
        }
    }
    $eventIdNode = $eventXml.SelectSingleNode("//*[local-name()='EventID']")
    if (-not $eventIdNode) { throw 'Could not read EventID from Sysmon event XML.' }
    return [pscustomobject]@{
        EventId = [int]$eventIdNode.InnerText
        TimeCreated = $Record.TimeCreated
        Image = [string]$map['Image']
        ProcessGuid = [string]$map['ProcessGuid']
        CommandLine = [string]$map['CommandLine']
        DestinationIp = [string]$map['DestinationIp']
        DestinationPort = [string]$map['DestinationPort']
    }
}

$deadline = (Get-Date).AddSeconds($EventWaitSeconds)
$rows = @()
do {
    $records = @(Get-WinEvent -FilterHashtable @{LogName=$sysmonLog; Id=1,3; StartTime=$start} -MaxEvents 2000 -ErrorAction SilentlyContinue)
    $rows = @($records | ForEach-Object { Get-EventDataMap -Record $_ })
    $curlRows = @($rows | Where-Object { $_.Image -match '(?i)\\curl\.exe$' })
    $networkRows = @($curlRows | Where-Object { $_.EventId -eq 3 -and -not [string]::IsNullOrWhiteSpace($_.ProcessGuid) })
    if ($networkRows.Count -lt 2 -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 }
} while ($networkRows.Count -lt 2 -and (Get-Date) -lt $deadline)

$processRows = @($curlRows | Where-Object { $_.EventId -eq 1 })
$networkGuids = @($networkRows | Select-Object -ExpandProperty ProcessGuid -Unique)
$sameGuidFound = $false
foreach ($guid in $networkGuids) {
    if (@($processRows | Where-Object { $_.ProcessGuid -eq $guid }).Count -gt 0 -and @($networkRows | Where-Object { $_.ProcessGuid -eq $guid }).Count -ge 2) {
        $sameGuidFound = $true
        $selectedGuid = $guid
        break
    }
}
$taskRows = @($rows | Where-Object { $_.EventId -eq 1 -and $_.Image -match '(?i)\\schtasks\.exe$' -and $_.CommandLine -match [regex]::Escape($taskName) -and $_.CommandLine -match '(?i)/create')

Write-Host ''
Write-Host '===== LOCAL SYSMON SOURCE CHECK =====' -ForegroundColor Cyan
[pscustomobject]@{
    SysmonServiceRunning = ($sysmonService.Status -eq 'Running')
    CurlProcessCreateEvent1 = ($processRows.Count -gt 0)
    CurlNetworkConnectEvent3Count = $networkRows.Count
    AtLeastTwoNetworkEventsWithSameProcessGuid = $sameGuidFound
    MatchedCurlProcessGuid = $selectedGuid
    ScheduledTaskCreateEvent1 = ($taskRows.Count -gt 0)
    TemporaryTaskName = $taskName
    CurlExitCode = $curlExit
} | Format-List

$rows | Where-Object { ($_.Image -match '(?i)\\curl\.exe$') -or ($_.CommandLine -match [regex]::Escape($taskName)) } | Sort-Object TimeCreated | Format-Table TimeCreated,EventId,Image,ProcessGuid,DestinationIp,DestinationPort,CommandLine -AutoSize

if (-not $sameGuidFound) {
    throw 'Local Sysmon did not record at least two curl Event ID 3 records for the same ProcessGuid as the curl Event ID 1. Check active Sysmon NetworkConnect config, outbound connectivity, and Sysmon Operational log before checking Wazuh rule 100103.'
}
if ($taskRows.Count -eq 0) {
    throw 'Local Sysmon did not record the schtasks.exe /Create Event ID 1. Check Sysmon ProcessCreate and the exact task command in Sysmon Operational before checking Wazuh rule 100108.'
}

Write-Host 'Local sensor events are present. This proves Sysmon generated the source events; it does NOT yet prove Wazuh indexed the custom alerts.' -ForegroundColor Green
Write-Host 'Now search Wazuh Dashboard (wazuh-alerts-*) for rule.id:100102, rule.id:100103 and rule.id:100108.' -ForegroundColor Yellow
