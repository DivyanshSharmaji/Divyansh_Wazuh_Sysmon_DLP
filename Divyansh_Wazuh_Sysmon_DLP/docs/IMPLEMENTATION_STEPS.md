# Implementation steps

This guide uses Windows PowerShell 5.1 or later. Run installation commands from an elevated PowerShell session unless stated otherwise. Use a lab machine you own or are authorised to administer.

## 1. Prepare the machine

Install and start Docker Desktop, WSL2 and Git for Windows. Make sure Docker Desktop reports that its engine is running. Keep at least 50 GB free. A single-node Wazuh stack officially needs at least 4 CPU cores, 8 GB RAM and 50 GB storage for its containers and data. Windows itself needs additional resources.

Open Administrator PowerShell in the project root:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
```

This affects only the current PowerShell process.

## 2. Deploy Wazuh locally

```powershell
.\scripts\windows\Deploy-WazuhDocker-Local.ps1
```

The script clones the official Wazuh Docker repository at `v4.14.12` into the ignored `deployment/` folder, binds host ports to `127.0.0.1`, validates Compose, generates certificates if they are missing, and starts Manager, Indexer and Dashboard.

Check the containers:

```powershell
Set-Location .\deployment\wazuh-docker-4.14.12\single-node
docker compose ps
```

Open `https://localhost`. The official lab Compose file has default credentials; use them only for initial local setup, then change the dashboard/indexer credentials before exposing or reusing the stack. The self-signed certificate warning is expected in a local lab.

## 3. Install the Wazuh Windows Agent

Return to the project root and run:

```powershell
.\scripts\windows\Install-WazuhAgent.ps1 -ManagerAddress 127.0.0.1
```

The script downloads Wazuh Agent 4.14.12 from the official package host, checks the MSI Authenticode signature and starts `WazuhSvc`. The Agent must become **Active** in the Dashboard. If the Agent is already installed, do not reinstall blindly; verify its version and manager address first.

## 4. Install or update Sysmon

```powershell
.\scripts\windows\Install-Sysmon.ps1
```

If Sysmon is already installed, the script stops and asks you to make the change explicit. After checking the current configuration and preserving any custom filters, apply this lab config with:

```powershell
.\scripts\windows\Install-Sysmon.ps1 -ApplyToExisting
```

Verify Sysmon is running and the configuration is loaded:

```powershell
Get-Service Sysmon64 -ErrorAction SilentlyContinue
& "$env:ProgramData\DLP-Lab\Sysmon\Sysmon64.exe" -c
```

The Sysmon configuration enables Event ID 1 process creation, selected Event ID 3 network connections, Event ID 11 file creation, and Events 12–14 for selected registry paths. Microsoft documents that an empty `<ProcessCreate onmatch="exclude" />` filter includes all process creation events: [Microsoft Sysmon setup](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon).

## 5. Configure the Agent

From the same signed-in Windows user account, open Administrator PowerShell and run:

```powershell
.\scripts\windows\Configure-WazuhAgent.ps1
```

This adds the Sysmon Operational event channel and enables realtime FIM for `C:\ProgramData\DLP-Lab\Sensitive`. It backs up the existing `ossec.conf`, validates the XML candidate, restarts the Agent and checks its startup log. It does not replace the whole configuration.

For the optional SCA marker policy, run the script again with:

```powershell
.\scripts\windows\Configure-WazuhAgent.ps1 -IncludeSCA
```

Run it as the same interactive user because the policy checks that user's AppData folder and Run key.

## 6. Install the Wazuh custom rules

```powershell
.\scripts\windows\Install-LocalRulesToDocker.ps1
```

The installer backs up the Manager's active `local_rules.xml`, merges only rules 100100–100110 (preserving unrelated existing rules), validates the file using `wazuh-analysisd -t`, and tests rules `100102`, `100103`, and `100108` using `wazuh-logtest`. It restarts the Manager only if all checks pass. If installation fails, it restores the original file and restarts the Manager.

Do not run `docker compose down -v`. That deletes persistent Docker volumes, including Wazuh's stored data and configuration.

## 7. Verify endpoint services

```powershell
.\scripts\windows\Verify-Lab.ps1
Get-Service WazuhSvc
```

Check Windows Event Viewer at:

`Applications and Services Logs > Microsoft > Windows > Sysmon > Operational`

You should see recent Event IDs 1, 3, 11, and (when triggered) 12–14. If Event ID 3 is absent, do not troubleshoot the Wazuh custom rule yet. First confirm Sysmon is running with the intended config and the selected process has working outbound connectivity.

## 8. Generate safe test events

```powershell
.\scripts\windows\Generate-LabEvents.ps1
```

The script creates synthetic data, a harmless AppData marker, a temporary Run-key indicator, a temporary scheduled task whose action is `cmd.exe /c exit 0`, and a PowerShell command line that only prints a Defender-like string. It makes three HTTPS HEAD requests inside one `curl.exe` process. It does not upload files or change Defender settings.

For an optional USB file-creation test, specify a real removable drive letter (DriveType 2):

```powershell
.\scripts\windows\Generate-LabEvents.ps1 -UsbDriveLetter E
```

Replace `E` with the actual removable drive letter. The test copies only the synthetic text file.

## 9. Verify the three missing rules at the source

```powershell
.\scripts\windows\Verify-RequiredRules.ps1
```

This creates three HTTPS HEAD requests in one process and a temporary scheduled task, then parses local Sysmon Event XML. It checks that at least two Event ID 3 records share the same ProcessGuid as the curl Event ID 1, and that Sysmon recorded the `schtasks.exe /Create` process event.

Interpret the result:

- If the local Event ID 3 check fails, inspect the active Sysmon config and Internet connectivity. Wazuh cannot alert on an event that Sysmon never created.
- If local Event ID 3 events exist but rule 100102 is missing, check the Agent channel, Manager rule install, parser, and Dashboard index/time range.
- If fewer than two Event ID 3 events share one GUID, rule 100103 has not received enough correlation evidence. Re-run after checking connectivity.
- If the local `schtasks.exe` Event ID 1 is missing, troubleshoot Sysmon process logging and scheduled-task creation before the Wazuh rule.
- If the local source event exists and the Manager `wazuh-logtest` passed but the Dashboard alert is missing, inspect Agent forwarding and Manager/Indexer health.

## 10. Search the Dashboard

Open the Wazuh Dashboard. Use the `wazuh-alerts-*` data view and a time range containing the test. Search separately:

```text
rule.id:100102
rule.id:100103
rule.id:100108
```

Capture screenshots for the README evidence set listed in `docs/screenshots/README.md`. Rule `100100` is a `no_log` helper and should not be visible in the alert list.

## 11. Optional clipboard metadata test

Run:

```powershell
.\scripts\windows\Watch-ClipboardMetadata.ps1 -DurationSeconds 60
```

While it runs, copy a synthetic string such as `DLP-LAB-CLIPBOARD-TEST`. The watcher reads only the Windows clipboard sequence number and writes Application Event ID 4201. It never reads clipboard text or contents. Search `rule.id:100110` in the Dashboard.

## 12. Optional FIM repair and confirmation

If FIM registration is not shown in `ossec.log`, run:

```powershell
.\scripts\windows\Repair-WazuhAgentFIM.ps1
```

Wait for the script to confirm directory registration, the initial scan and realtime monitoring. In the Dashboard, use **Endpoint security → File Integrity Monitoring → Findings**. The classic syscheck alert IDs often seen for file changes are 554 (added), 550 (modified), and 553 (deleted); the Findings page is the main place to review this integration.

## 13. Cleanup

Preview removal:

```powershell
.\scripts\windows\Cleanup-LabArtifacts.ps1 -WhatIf
```

Then remove the known lab markers:

```powershell
.\scripts\windows\Cleanup-LabArtifacts.ps1
```

Do not manually delete unrelated AppData files or registry entries. The generated USB test copy, if used, should be deleted manually from the same test drive after confirming it is the synthetic file.

## 14. GitHub upload

The repository URL is:

`https://github.com/DivyanshSharmaji/Divyansh_Wazuh_Sysmon_DLP`

The repository was checked during preparation and was empty. After extracting this clean project, open PowerShell in its root. Confirm `.gitignore` is present and that `deployment/`, `*.pem`, `*.key`, backups, logs, and runtime data are not staged.

```powershell
git init
git branch -M main
git add .
git status --short
```

Review the staged files. Do not continue if private keys, certificates, the Docker vendor checkout, event logs, or local test data appear. Then:

```powershell
git commit -m "Initial Wazuh Sysmon DLP lab"
git remote add origin https://github.com/DivyanshSharmaji/Divyansh_Wazuh_Sysmon_DLP.git
git push -u origin main
```

When GitHub prompts you to authenticate, use your configured Git Credential Manager/browser sign-in or a Personal Access Token with repository contents write permission. Do not paste a token into this README or commit it.

If the remote repository is no longer empty by the time you push, first clone it and copy these project files into the clone, or pull/rebase the existing branch before pushing. Do not force-push over another person's work.
