#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [switch]$IncludeSCA,
    [ValidateRange(20,120)]
    [int]$StartupTimeoutSeconds = 60
)

$ErrorActionPreference = 'Stop'

function Wait-WazuhStable {
    param(
        [int]$TimeoutSeconds = 60,
        [int]$StableSeconds = 8
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $stableSince = $null
    while ((Get-Date) -lt $deadline) {
        $svc = Get-Service -Name 'WazuhSvc' -ErrorAction Stop
        if ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running) {
            if ($null -eq $stableSince) { $stableSince = Get-Date }
            if (((Get-Date) - $stableSince).TotalSeconds -ge $StableSeconds) { return $true }
        }
        else {
            $stableSince = $null
        }
        Start-Sleep -Seconds 1
    }
    return $false
}

function Get-LogTextAfterOffset {
    param(
        [string]$Path,
        [long]$Offset
    )
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    $stream = $null
    $reader = $null
    try {
        $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        if ($stream.Length -ge $Offset) {
            $stream.Position = $Offset
        }
        else {
            # The log was truncated/rotated. Read the current log instead.
            $stream.Position = 0
        }
        $reader = [System.IO.StreamReader]::new($stream, [System.Text.Encoding]::UTF8, $true)
        return $reader.ReadToEnd()
    }
    finally {
        if ($reader) { $reader.Dispose() }
        elseif ($stream) { $stream.Dispose() }
    }
}

function Start-And-VerifyWazuh {
    param(
        [int]$TimeoutSeconds,
        [string]$LogPath,
        [long]$LogOffset
    )
    Start-Service -Name 'WazuhSvc' -ErrorAction Stop
    if (-not (Wait-WazuhStable -TimeoutSeconds $TimeoutSeconds -StableSeconds 8)) {
        throw "WazuhSvc did not remain Running for 8 continuous seconds within $TimeoutSeconds seconds."
    }
    Start-Sleep -Seconds 3
    $newLog = Get-LogTextAfterOffset -Path $LogPath -Offset $LogOffset
    if ($newLog -match 'ERROR:\s*\(1226\)|CRITICAL:\s*\(1226\)|Invalid element in the configuration') {
        throw "Wazuh logged a configuration parse error after restart:`r`n$($newLog -split "`r?`n" | Where-Object { $_ -match '1226|Invalid element' } | Select-Object -Last 5 | Out-String)"
    }
    if ($newLog -notmatch 'Agent is now online|Connected to the server|Started \(pid:') {
        throw "WazuhSvc is Running, but the new agent log does not show a successful agent startup/connection yet. New log:`r`n$newLog"
    }
}

# Use the same interactive Windows account for AppData/HKCU-based SCA checks.
$tokenSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$interactiveUser = (Get-CimInstance -ClassName Win32_ComputerSystem).UserName
if ($interactiveUser) {
    try {
        $interactiveSid = (New-Object System.Security.Principal.NTAccount($interactiveUser)).Translate([System.Security.Principal.SecurityIdentifier]).Value
        if ($interactiveSid -ne $tokenSid) {
            throw "Run elevated PowerShell as the same signed-in Windows user ($interactiveUser), not with alternate administrator credentials."
        }
    }
    catch {
        if ($_.Exception.Message -like 'Run elevated PowerShell*') { throw }
        throw "Could not verify the interactive Windows user. Details: $($_.Exception.Message)"
    }
}

$agentDir = Join-Path ${env:ProgramFiles(x86)} 'ossec-agent'
$configPath = Join-Path $agentDir 'ossec.conf'
$logPath = Join-Path $agentDir 'ossec.log'
$service = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
if (-not $service) { throw 'WazuhSvc was not found. No changes were made.' }
if ($service.Status -ne 'Running') { throw "WazuhSvc is currently $($service.Status). Start and verify the unmodified baseline first. No configuration was changed." }
if (-not (Test-Path -LiteralPath $configPath)) { throw "Agent configuration not found: $configPath" }
if (-not $env:APPDATA) { throw 'APPDATA is not defined for this Windows user.' }

$projectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$scaSource = Join-Path $projectRoot 'configs\wazuh\sca\dlp_lab_keylogger_indicators.yml'
if ($IncludeSCA -and -not (Test-Path -LiteralPath $scaSource)) { throw "SCA policy not found: $scaSource" }

$labRoot = Join-Path $env:ProgramData 'DLP-Lab'
$sensitiveDir = Join-Path $labRoot 'Sensitive'
New-Item -ItemType Directory -Path $sensitiveDir -Force | Out-Null

$scaDir = Join-Path $agentDir 'custom-sca-files'
$scaDestination = Join-Path $scaDir 'dlp_lab_keylogger_indicators.yml'
if ($IncludeSCA) {
    New-Item -ItemType Directory -Path $scaDir -Force | Out-Null
    $scaText = [System.IO.File]::ReadAllText($scaSource)
    # YAML single-quoted scalars escape a literal apostrophe by doubling it.
    $appDataForYaml = $env:APPDATA.Replace("'", "''")
    $scaText = $scaText.Replace('__CURRENT_APPDATA__', $appDataForYaml)
    $scaText = $scaText.Replace('__CURRENT_USER_SID__', $tokenSid)
    if ($scaText -match '__CURRENT_APPDATA__|__CURRENT_USER_SID__') { throw 'SCA placeholders were not fully replaced. No ossec.conf changes were made.' }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($scaDestination, $scaText, $utf8NoBom)
}

# Load the current known-good file and modify its XML tree.
$xml = New-Object System.Xml.XmlDocument
$xml.PreserveWhitespace = $false
$xml.XmlResolver = $null
$xml.Load($configPath)
$root = $xml.DocumentElement
if (-not $root -or $root.Name -ne 'ossec_config') { throw "Unexpected ossec.conf root. Expected <ossec_config>. No changes were made." }

# A. Add the Sysmon Event Channel once at the root level.
$hasSysmon = $false
foreach ($node in $root.SelectNodes('localfile')) {
    $location = $node.SelectSingleNode('location')
    $format = $node.SelectSingleNode('log_format')
    if ($location -and $format -and $location.InnerText.Trim() -eq 'Microsoft-Windows-Sysmon/Operational' -and $format.InnerText.Trim() -eq 'eventchannel') {
        $hasSysmon = $true
        break
    }
}
if (-not $hasSysmon) {
    $localfile = $xml.CreateElement('localfile')
    $location = $xml.CreateElement('location')
    $location.InnerText = 'Microsoft-Windows-Sysmon/Operational'
    $format = $xml.CreateElement('log_format')
    $format.InnerText = 'eventchannel'
    [void]$localfile.AppendChild($location)
    [void]$localfile.AppendChild($format)
    [void]$root.AppendChild($localfile)
}

# B. Add the sensitive directory inside the existing syscheck section.
$syscheck = $root.SelectSingleNode('syscheck')
if (-not $syscheck) { throw 'The baseline ossec.conf has no <syscheck> section. No changes were made.' }
$disabled = $syscheck.SelectSingleNode('disabled')
if (-not $disabled) {
    $disabled = $xml.CreateElement('disabled')
    [void]$syscheck.PrependChild($disabled)
}
$disabled.InnerText = 'no'
$alertNewFiles = $syscheck.SelectSingleNode('alert_new_files')
if (-not $alertNewFiles) { $alertNewFiles = $xml.CreateElement('alert_new_files'); [void]$syscheck.AppendChild($alertNewFiles) }
$alertNewFiles.InnerText = 'yes'
$scanOnStart = $syscheck.SelectSingleNode('scan_on_start')
if (-not $scanOnStart) { $scanOnStart = $xml.CreateElement('scan_on_start'); [void]$syscheck.AppendChild($scanOnStart) }
$scanOnStart.InnerText = 'yes'
$normalizedSensitiveDir = $sensitiveDir.TrimEnd('\')
$matchingSensitiveDirs = @($syscheck.SelectNodes('directories') | Where-Object { $_.InnerText.Trim().TrimEnd('\') -ieq $normalizedSensitiveDir })
if ($matchingSensitiveDirs.Count -eq 0) {
    $directory = $xml.CreateElement('directories')
    $directory.InnerText = $sensitiveDir
    # Match the order used by the official Windows config: directories before synchronization.
    $synchronization = $syscheck.SelectSingleNode('synchronization')
    if ($synchronization) { [void]$syscheck.InsertBefore($directory, $synchronization) }
    else { [void]$syscheck.AppendChild($directory) }
} else {
    $directory = $matchingSensitiveDirs[0]
    foreach ($duplicate in @($matchingSensitiveDirs | Select-Object -Skip 1)) { [void]$syscheck.RemoveChild($duplicate) }
}
# Correct the attributes even when this path already existed in ossec.conf.
$directory.SetAttribute('realtime', 'yes')
$directory.SetAttribute('check_all', 'yes')
$directory.InnerText = $sensitiveDir

# C. Add the custom SCA policy only in the separate second stage.
if ($IncludeSCA) {
    $sca = $root.SelectSingleNode('sca')
    if (-not $sca) { throw 'The baseline ossec.conf has no <sca> section. No changes were made.' }
    $scaEnabled = $sca.SelectSingleNode('enabled')
    if (-not $scaEnabled) {
        $scaEnabled = $xml.CreateElement('enabled')
        [void]$sca.PrependChild($scaEnabled)
    }
    $scaEnabled.InnerText = 'yes'
    $scanOnStart = $sca.SelectSingleNode('scan_on_start')
    if (-not $scanOnStart) {
        $scanOnStart = $xml.CreateElement('scan_on_start')
        [void]$sca.AppendChild($scanOnStart)
    }
    $scanOnStart.InnerText = 'yes'
    $policies = $sca.SelectSingleNode('policies')
    if (-not $policies) {
        $policies = $xml.CreateElement('policies')
        [void]$sca.AppendChild($policies)
    }
    $policyFullPath = [System.IO.Path]::GetFullPath($scaDestination)
    $policyNode = $null
    foreach ($candidate in $policies.SelectNodes('policy')) {
        if ($candidate.InnerText.Trim() -ieq $policyFullPath) { $policyNode = $candidate; break }
    }
    if (-not $policyNode) {
        $policyNode = $xml.CreateElement('policy')
        [void]$policies.AppendChild($policyNode)
    }
    # No enabled="yes" attribute is needed; policies are enabled by default.
    $policyNode.RemoveAttribute('enabled')
    $policyNode.InnerText = $policyFullPath
}

$stageName = if ($IncludeSCA) { 'Sysmon-FIM-SCA' } else { 'Sysmon-FIM' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$tempPath = Join-Path $agentDir "ossec.conf.step4-$stageName-$stamp.tmp"
$backupPath = "$configPath.pre-step4-$stageName-$stamp.bak"
$failedCandidatePath = "$configPath.failed-step4-$stageName-$stamp.xml"

# CRITICAL: Wazuh's shipped Windows ossec.conf has no XML declaration.
# Keep that exact file convention. The previous script's XmlWriter emitted <?xml ...?>.
$settings = New-Object System.Xml.XmlWriterSettings
$settings.Indent = $true
$settings.IndentChars = '  '
$settings.Encoding = [System.Text.UTF8Encoding]::new($false)
$settings.OmitXmlDeclaration = $true
$settings.NewLineChars = "`r`n"
$settings.NewLineHandling = [System.Xml.NewLineHandling]::Replace
$writer = [System.Xml.XmlWriter]::Create($tempPath, $settings)
try { $xml.Save($writer) }
finally { $writer.Dispose() }

# Verify the candidate using .NET XML parsing and enforce no XML declaration.
$candidateText = [System.IO.File]::ReadAllText($tempPath)
if ($candidateText -match '^\s*<\?xml') {
    Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
    throw 'Candidate unexpectedly contains an XML declaration. The live configuration was not changed.'
}
$verify = New-Object System.Xml.XmlDocument
$verify.XmlResolver = $null
$verify.Load($tempPath)
if (-not $verify.DocumentElement -or $verify.DocumentElement.Name -ne 'ossec_config') {
    Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
    throw 'Candidate failed XML validation. The live configuration was not changed.'
}

# Preserve the current working config before service stop / candidate application.
Copy-Item -LiteralPath $configPath -Destination $backupPath -Force
$configReplaced = $false
$logOffset = 0L
if (Test-Path -LiteralPath $logPath) { $logOffset = (Get-Item -LiteralPath $logPath).Length }

try {
    Stop-Service -Name 'WazuhSvc' -ErrorAction Stop
    (Get-Service -Name 'WazuhSvc').WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(30))

    # File.Replace is atomic on the same local volume. Fallback runs only while the service is stopped.
    try { [System.IO.File]::Replace($tempPath, $configPath, $null) }
    catch { Copy-Item -LiteralPath $tempPath -Destination $configPath -Force }
    $configReplaced = $true

    Start-And-VerifyWazuh -TimeoutSeconds $StartupTimeoutSeconds -LogPath $logPath -LogOffset $logOffset
}
catch {
    $failureMessage = $_.Exception.Message
    if ($configReplaced -and (Test-Path -LiteralPath $configPath)) {
        # Keep the exact rejected candidate for inspection instead of deleting it.
        Copy-Item -LiteralPath $configPath -Destination $failedCandidatePath -Force
    }
    try {
        $svcNow = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
        if ($svcNow -and $svcNow.Status -ne 'Stopped') {
            Stop-Service -Name 'WazuhSvc' -Force -ErrorAction SilentlyContinue
            (Get-Service -Name 'WazuhSvc').WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(30))
        }
        if ($configReplaced) { Copy-Item -LiteralPath $backupPath -Destination $configPath -Force }
        $restoreOffset = 0L
        if (Test-Path -LiteralPath $logPath) { $restoreOffset = (Get-Item -LiteralPath $logPath).Length }
        Start-And-VerifyWazuh -TimeoutSeconds $StartupTimeoutSeconds -LogPath $logPath -LogOffset $restoreOffset
    }
    catch {
        throw "Step 4 failed: $failureMessage`r`nRollback/recovery also needs attention: $($_.Exception.Message)`r`nBackup: $backupPath`r`nFailed candidate (if created): $failedCandidatePath"
    }
    if ($configReplaced) {
        throw "Step 4 '$stageName' failed and the previous configuration was restored. WazuhSvc is running on the restored config. Original error: $failureMessage`r`nBackup: $backupPath`r`nRejected candidate retained at: $failedCandidatePath"
    }
    throw "Step 4 '$stageName' failed before the candidate was applied; the original configuration was not replaced. Error: $failureMessage"
}
finally {
    if (Test-Path -LiteralPath $tempPath) { Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue }
}

Write-Host "Step 4 stage succeeded: $stageName" -ForegroundColor Green
Write-Host "Backup: $backupPath" -ForegroundColor Cyan
Write-Host "Agent service: $((Get-Service -Name 'WazuhSvc').Status)" -ForegroundColor Green
if ($IncludeSCA) {
    Write-Host "Custom SCA policy installed: $scaDestination" -ForegroundColor Green
}
else {
    Write-Host 'Stage 1 complete: Sysmon event forwarding + Sensitive-folder FIM.' -ForegroundColor Green
    Write-Host 'After verifying Sysmon/FIM and agent status, run this script with -IncludeSCA for Stage 2.' -ForegroundColor Yellow
}
Write-Host 'Confirm the agent is Active in Wazuh Dashboard and review the latest ossec.log entries.' -ForegroundColor Yellow
