#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [ValidateRange(30,900)]
    [int]$WaitSeconds = 240
)

$ErrorActionPreference = 'Stop'
$agentDir = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
$configPath = Join-Path $agentDir 'ossec.conf'
$logPath = Join-Path $agentDir 'ossec.log'
$sensitiveDir = Join-Path $env:ProgramData 'DLP-Lab\Sensitive'
$serviceName = 'WazuhSvc'

if (-not (Test-Path -LiteralPath $configPath)) { throw "Wazuh Agent configuration not found: $configPath" }
$service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if (-not $service) { throw "Windows service $serviceName was not found." }

# Realtime FIM requires the directory to exist before the agent starts.
New-Item -ItemType Directory -Path $sensitiveDir -Force | Out-Null

$xml = New-Object System.Xml.XmlDocument
$xml.PreserveWhitespace = $false
$xml.XmlResolver = $null
$xml.Load($configPath)
$root = $xml.DocumentElement
if (-not $root -or $root.Name -ne 'ossec_config') { throw 'Unexpected ossec.conf root; expected <ossec_config>.' }
$syscheck = $root.SelectSingleNode('syscheck')
if (-not $syscheck) { throw 'The current ossec.conf has no <syscheck> section.' }

$disabled = $syscheck.SelectSingleNode('disabled')
if (-not $disabled) { $disabled = $xml.CreateElement('disabled'); [void]$syscheck.PrependChild($disabled) }
$disabled.InnerText = 'no'

$alertNewFiles = $syscheck.SelectSingleNode('alert_new_files')
if (-not $alertNewFiles) { $alertNewFiles = $xml.CreateElement('alert_new_files'); [void]$syscheck.AppendChild($alertNewFiles) }
$alertNewFiles.InnerText = 'yes'

$scanOnStart = $syscheck.SelectSingleNode('scan_on_start')
if (-not $scanOnStart) { $scanOnStart = $xml.CreateElement('scan_on_start'); [void]$syscheck.AppendChild($scanOnStart) }
$scanOnStart.InnerText = 'yes'

$normalizedPath = $sensitiveDir.TrimEnd('\')
$matchingDirectories = @($syscheck.SelectNodes('directories') | Where-Object { $_.InnerText.Trim().TrimEnd('\') -ieq $normalizedPath })
if ($matchingDirectories.Count -eq 0) {
    $directoryNode = $xml.CreateElement('directories')
    $directoryNode.InnerText = $sensitiveDir
    $syncNode = $syscheck.SelectSingleNode('synchronization')
    if ($syncNode) { [void]$syscheck.InsertBefore($directoryNode, $syncNode) }
    else { [void]$syscheck.AppendChild($directoryNode) }
} else {
    $directoryNode = $matchingDirectories[0]
    foreach ($duplicate in $matchingDirectories | Select-Object -Skip 1) { [void]$syscheck.RemoveChild($duplicate) }
}
$directoryNode.SetAttribute('realtime', 'yes')
$directoryNode.SetAttribute('check_all', 'yes')
$directoryNode.InnerText = $sensitiveDir

# Write a UTF-8 no-BOM candidate without an XML declaration. This matches the
# known-good Wazuh Windows ossec.conf format used on this endpoint.
$stamp = Get-Date -Format 'yyyyMMdd-HHmmssfff'
$tempPath = Join-Path $agentDir "ossec.conf.fim-repair-$stamp.tmp"
$backupPath = "$configPath.before-fim-repair-$stamp.bak"
$settings = New-Object System.Xml.XmlWriterSettings
$settings.Indent = $true
$settings.IndentChars = '  '
$settings.Encoding = New-Object System.Text.UTF8Encoding($false)
$settings.OmitXmlDeclaration = $true
$settings.NewLineChars = "`r`n"
$settings.NewLineHandling = [System.Xml.NewLineHandling]::Replace
$writer = [System.Xml.XmlWriter]::Create($tempPath, $settings)
try { $xml.Save($writer) } finally { $writer.Dispose() }

$candidateText = [System.IO.File]::ReadAllText($tempPath)
if ($candidateText -match '^\s*<\?xml') { Remove-Item -LiteralPath $tempPath -Force; throw 'Candidate unexpectedly contains an XML declaration.' }
$verify = New-Object System.Xml.XmlDocument
$verify.XmlResolver = $null
$verify.Load($tempPath)
$verifiedNode = $verify.SelectSingleNode("/ossec_config/syscheck/directories[normalize-space(.)='$normalizedPath' and @realtime='yes']")
if (-not $verifiedNode) { Remove-Item -LiteralPath $tempPath -Force; throw 'Candidate failed the exact sensitive-directory realtime check.' }

Copy-Item -LiteralPath $configPath -Destination $backupPath -Force
$oldLogLength = 0
if (Test-Path -LiteralPath $logPath) { $oldLogLength = [System.IO.File]::ReadAllText($logPath).Length }
$configApplied = $false
try {
    $beforeStop = Get-Service -Name $serviceName -ErrorAction Stop
    if ($beforeStop.Status -ne 'Stopped') {
        Stop-Service -Name $serviceName -ErrorAction Stop
        (Get-Service -Name $serviceName).WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(30))
    }
    $configApplied = $true
    Copy-Item -LiteralPath $tempPath -Destination $configPath -Force
    Start-Service -Name $serviceName -ErrorAction Stop
    (Get-Service -Name $serviceName).WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(45))
} catch {
    $failure = $_.Exception.Message
    try {
        $current = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($current -and $current.Status -ne 'Stopped') { Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue; (Get-Service -Name $serviceName).WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(30)) }
        if ($configApplied) { Copy-Item -LiteralPath $backupPath -Destination $configPath -Force }
        Start-Service -Name $serviceName -ErrorAction Stop
        (Get-Service -Name $serviceName).WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(45))
    } catch { throw "FIM repair failed: $failure. Rollback/start also failed: $($_.Exception.Message). Backup: $backupPath" }
    throw "FIM repair failed; previous ossec.conf restored and WazuhSvc restarted. Error: $failure. Backup: $backupPath"
} finally {
    if (Test-Path -LiteralPath $tempPath) { Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue }
}

Write-Host "FIM configuration applied. Backup: $backupPath" -ForegroundColor Green
Write-Host "Sensitive directory: $sensitiveDir (realtime=yes, check_all=yes)" -ForegroundColor Cyan
Write-Host "WazuhSvc: $((Get-Service -Name $serviceName).Status)" -ForegroundColor Green

# Wait for fresh registration and initial-scan messages. A timeout is a warning,
# not a rollback: the service/config remain running and the log can be checked again.
$deadline = (Get-Date).AddSeconds($WaitSeconds)
$registered = $false
$scanEnded = $false
$realtimeStarted = $false
while ((Get-Date) -lt $deadline -and -not ($registered -and $scanEnded -and $realtimeStarted)) {
    if (Test-Path -LiteralPath $logPath) {
        $allText = [System.IO.File]::ReadAllText($logPath)
        $freshText = if ($allText.Length -ge $oldLogLength) { $allText.Substring($oldLogLength) } else { $allText }
        $registration6003 = @($freshText -split "`r?`n" | Where-Object { $_ -match '(?i)\(6003\): Monitoring path:' -and $_ -match '(?i)c:\\programdata\\dlp-lab\\sensitive' -and $_ -match '(?i)\brealtime\b' }).Count -gt 0
        $registration6016 = $freshText -match '(?is)\(6016\).*Directory set for real time monitoring:.*DLP-Lab\\Sensitive'
        $registered = $registration6003 -or $registration6016
        $scanEnded = $freshText -match '(?is)\(6009\): File integrity monitoring scan ended'
        $realtimeStarted = $freshText -match '(?is)\(6012\): Real-time file integrity monitoring started'
    }
    if (-not ($registered -and $scanEnded -and $realtimeStarted)) { Start-Sleep -Seconds 5 }
}
[pscustomobject]@{ DirectoryRegistered=$registered;InitialScanEnded=$scanEnded;RealtimeMonitoringStarted=$realtimeStarted;Service=(Get-Service -Name $serviceName).Status;Backup=$backupPath } | Format-List
if (-not ($registered -and $scanEnded -and $realtimeStarted)) {
    Write-Warning 'FIM configuration is applied and WazuhSvc is running, but one or more fresh FIM runtime messages were not observed in the wait window. Do not run the FIM test yet; inspect ossec.log for a 6003 Monitoring path entry containing the exact sensitive path and realtime option (or a 6016 registration entry), plus 6009 and 6012.'
} else {
    Write-Host 'FIM runtime registration and initial scan are confirmed. It is now safe to run the FIM test.' -ForegroundColor Green
}
