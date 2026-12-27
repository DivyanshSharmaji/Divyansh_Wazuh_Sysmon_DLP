#requires -Version 5.1
#requires -RunAsAdministrator
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$checks = [ordered]@{}
$sysmon = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
if (-not $sysmon) { $sysmon = Get-Service -Name 'Sysmon' -ErrorAction SilentlyContinue }
$agent = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
$checks.SysmonService = if ($sysmon) { $sysmon.Status.ToString() } else { 'Not installed' }
$checks.WazuhAgentService = if ($agent) { $agent.Status.ToString() } else { 'Not installed' }
$checks.SysmonLogReadable = [bool](Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue)
$checks.SensitiveFolderExists = Test-Path -LiteralPath (Join-Path $env:ProgramData 'DLP-Lab\Sensitive')
$checks.AgentConfigExists = Test-Path -LiteralPath (Join-Path ${env:ProgramFiles(x86)} 'ossec-agent\ossec.conf')
[pscustomobject]$checks | Format-List
if (-not $checks.SysmonLogReadable) { Write-Warning 'Sysmon Operational channel was not found/readable.' }
if ($sysmon -and $sysmon.Status -ne 'Running') { Write-Warning 'Sysmon service is not running.' }
if ($agent -and $agent.Status -ne 'Running') { Write-Warning 'Wazuh Agent service is not running.' }
