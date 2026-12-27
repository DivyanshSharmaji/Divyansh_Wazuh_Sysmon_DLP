#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$DeploymentPath = ''
)

$ErrorActionPreference = 'Stop'
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
if ([string]::IsNullOrWhiteSpace($DeploymentPath)) {
    $DeploymentPath = Join-Path $projectRoot 'deployment\wazuh-docker-4.14.12'
}
$stackPath = Join-Path ([System.IO.Path]::GetFullPath($DeploymentPath)) 'single-node'
$rulesPath = Join-Path $projectRoot 'configs\wazuh\local_rules.xml'
if (-not (Test-Path -LiteralPath $rulesPath)) { throw "Rules file not found: $rulesPath" }
if (-not (Test-Path -LiteralPath (Join-Path $stackPath 'docker-compose.yml'))) {
    throw "Wazuh Docker stack not found: $stackPath. Run Deploy-WazuhDocker-Local.ps1 first."
}

# Validate the project XML and all expected IDs before changing the Manager.
$projectXml = New-Object System.Xml.XmlDocument
$projectXml.XmlResolver = $null
$projectXml.Load($rulesPath)
$projectRules = @($projectXml.SelectNodes('/group/rule'))
$projectIds = @($projectRules | ForEach-Object { $_.GetAttribute('id') })
$expectedIds = @('100100','100101','100102','100103','100104','100105','100106','100107','100108','100109','100110')
foreach ($id in $expectedIds) {
    if ($projectIds -notcontains $id) { throw "Required rule $id is missing from $rulesPath" }
}
if (@($projectIds | Select-Object -Unique).Count -ne $projectIds.Count) { throw 'Duplicate project rule IDs detected.' }

$backupDir = Join-Path $env:ProgramData 'DLP-Lab\backups'
New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
$backupPath = Join-Path $backupDir ("manager-local_rules.before-{0}.xml" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
$mergedPath = Join-Path $backupDir 'manager-local_rules.merged.xml'

Push-Location $stackPath
try {
    $managerIdOutput = & docker compose ps -q wazuh.manager 2>&1
    $managerId = (($managerIdOutput | Out-String).Trim())
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($managerId)) {
        throw 'Wazuh Manager container is not running. Start Docker Desktop and run docker compose up -d in the single-node folder.'
    }
    $image = (& docker inspect --format '{{.Config.Image}}' $managerId 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $image -ne 'wazuh/wazuh-manager:4.14.12') {
        throw "Expected wazuh/wazuh-manager:4.14.12 but found '$image'. This ruleset targets Wazuh 4.14.x; do not install it on a different major/minor version."
    }

    & docker cp "${managerId}:/var/ossec/etc/rules/local_rules.xml" $backupPath
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $backupPath)) {
        throw 'Could not back up the current Manager local_rules.xml. No changes were made.'
    }

    # Merge only this project's IDs into the active local_rules.xml so other local rules survive.
    $managerXml = New-Object System.Xml.XmlDocument
    $managerXml.XmlResolver = $null
    $managerXml.PreserveWhitespace = $false
    $managerXml.Load($backupPath)
    if (-not $managerXml.DocumentElement -or $managerXml.DocumentElement.Name -ne 'group') {
        throw 'The Manager local_rules.xml does not have the expected <group> root. Review the backup and merge the rules manually.'
    }
    foreach ($existingRule in @($managerXml.SelectNodes('/group/rule'))) {
        if ($expectedIds -contains $existingRule.GetAttribute('id')) {
            [void]$existingRule.ParentNode.RemoveChild($existingRule)
        }
    }
    foreach ($newRule in $projectXml.SelectNodes('/group/rule')) {
        $imported = $managerXml.ImportNode($newRule, $true)
        [void]$managerXml.DocumentElement.AppendChild($imported)
    }
    $managerXml.Save($mergedPath)

    $candidate = New-Object System.Xml.XmlDocument
    $candidate.XmlResolver = $null
    $candidate.Load($mergedPath)

    $installed = $false
    try {
        Write-Host 'Installing merged rules while preserving unrelated local rules...' -ForegroundColor Cyan
        & docker cp $mergedPath "${managerId}:/var/ossec/etc/rules/local_rules.xml"
        if ($LASTEXITCODE -ne 0) { throw 'Could not copy merged rules into the Wazuh Manager.' }
        $installed = $true

        Write-Host 'Validating Manager rule syntax...' -ForegroundColor Cyan
        & docker compose exec -T wazuh.manager /var/ossec/bin/wazuh-analysisd -t
        if ($LASTEXITCODE -ne 0) { throw 'wazuh-analysisd rejected the rules.' }

        # Use synthetic EventChannel records to test actual rule matching before restart.
        $guid = '{53f3225c-0000-0000-0000-000000000103}'
        $testEvents = @(
            [ordered]@{ win=[ordered]@{ system=([ordered]@{providerName='Microsoft-Windows-Sysmon';channel='Microsoft-Windows-Sysmon/Operational';severityValue='INFORMATION';eventID='1'}); eventdata=[ordered]@{image='C:\Windows\System32\curl.exe';commandLine='curl.exe -I https://example.invalid https://microsoft.com';processGuid=$guid;processId='4242'} } },
            [ordered]@{ win=[ordered]@{ system=([ordered]@{providerName='Microsoft-Windows-Sysmon';channel='Microsoft-Windows-Sysmon/Operational';severityValue='INFORMATION';eventID='3'}); eventdata=[ordered]@{image='C:\Windows\System32\curl.exe';destinationIp='192.0.2.10';destinationPort='443';protocol='tcp';processGuid=$guid;processId='4242'} } },
            [ordered]@{ win=[ordered]@{ system=([ordered]@{providerName='Microsoft-Windows-Sysmon';channel='Microsoft-Windows-Sysmon/Operational';severityValue='INFORMATION';eventID='3'}); eventdata=[ordered]@{image='C:\Windows\System32\curl.exe';destinationIp='192.0.2.11';destinationPort='443';protocol='tcp';processGuid=$guid;processId='4242'} } },
            [ordered]@{ win=[ordered]@{ system=([ordered]@{providerName='Microsoft-Windows-Sysmon';channel='Microsoft-Windows-Sysmon/Operational';severityValue='INFORMATION';eventID='1'}); eventdata=[ordered]@{image='C:\Windows\System32\schtasks.exe';commandLine='"C:\Windows\System32\schtasks.exe" /Create /TN DLP-LAB-100108-TEST /SC ONLOGON /TR "cmd.exe /c exit 0" /F';processGuid='{53f3225c-0000-0000-0000-000000000108}';processId='4343'} } }
        )
        $payload = ((@($testEvents | ForEach-Object { $_ | ConvertTo-Json -Compress -Depth 10 })) -join "`n") + "`n"
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($payload))
        $shellCommand = "printf '%s' '$encoded' | base64 -d | /var/ossec/bin/wazuh-logtest"
        $savedPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $logtestOutput = @(& docker compose exec -T wazuh.manager sh -lc $shellCommand 2>&1 | ForEach-Object { $_.ToString() })
            $logtestExit = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $savedPreference
        }
        $logtestText = $logtestOutput -join "`n"
        foreach ($required in @('100102','100103','100108')) {
            if ($logtestText -notmatch ("id:\s*'" + [regex]::Escape($required) + "'")) {
                throw "wazuh-logtest did not match required rule $required. Output:`r`n$logtestText"
            }
        }
        if ($logtestExit -ne 0) { throw "wazuh-logtest exited with code $logtestExit. Output:`r`n$logtestText" }
        Write-Host 'Manager logtest passed for 100102, 100103 and 100108.' -ForegroundColor Green

        Write-Host 'Restarting the Wazuh Manager to load the rules...' -ForegroundColor Cyan
        & docker compose restart wazuh.manager
        if ($LASTEXITCODE -ne 0) { throw 'Wazuh Manager restart failed.' }
        Start-Sleep -Seconds 10
        $status = (& docker compose ps --status running --services 2>&1)
        if ($LASTEXITCODE -ne 0 -or $status -notcontains 'wazuh.manager') { throw 'Wazuh Manager did not return to Running state.' }
    }
    catch {
        $failure = $_.Exception.Message
        if ($installed) {
            Write-Warning 'Installation failed. Restoring the original local_rules.xml.'
            & docker cp $backupPath "${managerId}:/var/ossec/etc/rules/local_rules.xml"
            if ($LASTEXITCODE -ne 0) { throw "Install failed ($failure), and rollback copy failed. Original backup: $backupPath" }
            & docker compose restart wazuh.manager
            if ($LASTEXITCODE -ne 0) { throw "Install failed ($failure), original rules copied back, but Manager restart failed. Backup: $backupPath" }
        }
        throw "Rules installation was rolled back. Reason: $failure. Original rules backup: $backupPath"
    }
}
finally {
    Pop-Location
}

Write-Host 'Custom DLP rules are installed, syntax-checked, logtest-checked and loaded.' -ForegroundColor Green
Write-Host "Original Manager rules backup: $backupPath" -ForegroundColor Cyan
Write-Host 'Next: run Verify-RequiredRules.ps1 and confirm the three rules in Wazuh Dashboard.' -ForegroundColor Yellow
