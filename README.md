# DLPDS – Wazuh + Sysmon Behavioural Data Loss Prevention Lab

A Windows endpoint monitoring project that combines **Microsoft Sysmon** and **Wazuh** to collect security-relevant activity and raise alerts for selected behaviours that may be associated with data movement, removable-media use, suspicious file creation, persistence, or security-tool tampering.

This repository contains the configuration, deployment and test scripts, documentation, and **15 implementation screenshots**. The screenshots are embedded below, so they appear directly on the GitHub repository homepage rather than requiring visitors to open the evidence folder.

> **Scope:** This is a behavioural monitoring and alerting lab. It is not an inline DLP gateway: it does not inspect encrypted HTTPS content, prove that a file was uploaded, or automatically block network traffic.

## Project at a glance

| Item | Description |
|---|---|
| Project | DLPDS – Wazuh + Sysmon Behavioural DLP Lab |
| Endpoint | Windows 10/11 |
| Endpoint telemetry | Microsoft Sysmon |
| Event collection | Wazuh Windows Agent |
| Detection | Wazuh Manager with custom XML rules |
| Storage and dashboard | Wazuh Indexer and Dashboard |
| File monitoring | Wazuh File Integrity Monitoring (FIM) |
| Policy checks | Wazuh Security Configuration Assessment (SCA) |
| Main objective | Detect and investigate selected endpoint behaviours that may indicate data-loss risk |

## How it works

1. **Sysmon records endpoint activity**, such as selected process starts, network connections, file creation, and registry changes.
2. **The Wazuh Agent collects the Sysmon event channel** and monitors the configured lab folder for file changes.
3. **The Wazuh Manager evaluates incoming events** against the custom rules in `configs/wazuh/local_rules.xml`.
4. **The Wazuh Indexer stores the resulting alerts**, which can be searched in the Wazuh Dashboard.
5. **The lab scripts generate safe test activity** using synthetic files and harmless commands to validate the monitoring path.

```mermaid
flowchart LR
    A[Windows endpoint activity] --> B[Sysmon]
    B --> C[Sysmon Operational event log]
    C --> D[Wazuh Windows Agent]
    E[Lab folder / FIM] --> D
    D --> F[Wazuh Manager]
    F --> G[Custom DLP rules and SCA]
    F --> H[Wazuh Indexer]
    H --> I[Wazuh Dashboard]
```

# Implementation screenshots

The following images are the **actual files** in `ScreenShots-Project-Evidence/`. Each image is embedded using its exact repository-relative path. Commit this folder along with `README.md` to keep the screenshots visible on GitHub.

## 1. Endpoint test and telemetry collection

### USB removable-drive test in PowerShell

This terminal capture documents the PowerShell-side removable-drive/Sysmon test activity.

![PowerShell USB removable-drive Sysmon proof](./ScreenShots-Project-Evidence/01-PowerShell/USB-Removable-Drive-Sysmon-Proof.png)

### Wazuh Agent status

The Wazuh Dashboard view showing the registered endpoint agent and its status.

![Wazuh Agent status in the Dashboard](./ScreenShots-Project-Evidence/02-Wazuh-Dashboard/01-Wazuh-Agent-Don-Active.png)

### Sysmon events received by Wazuh

The event view demonstrates Sysmon telemetry appearing in Wazuh Threat Hunting.

![Sysmon events visible in Wazuh](./ScreenShots-Project-Evidence/02-Wazuh-Dashboard/02-Sysmon-Events-In-Wazuh.png)

## 2. File Integrity Monitoring evidence

These three Dashboard captures show the file lifecycle events represented by Wazuh FIM.

### File added – FIM event 554

![FIM event 554 file added](./ScreenShots-Project-Evidence/02-Wazuh-Dashboard/03-FIM-554-File-Added.png)

### File modified – FIM event 550

![FIM event 550 file modified](./ScreenShots-Project-Evidence/02-Wazuh-Dashboard/04-FIM-550-File-Modified.png)

### File deleted – FIM event 553

![FIM event 553 file deleted](./ScreenShots-Project-Evidence/02-Wazuh-Dashboard/05-FIM-553-File-Deleted.png)

## 3. Custom DLP and behavioural detection rules

### Rule 100101 – selected process execution

Shows the process-execution detection for selected utilities such as `curl.exe`, `rclone.exe`, or PowerShell.

![Wazuh rule 100101 process execution](./ScreenShots-Project-Evidence/02-Wazuh-Dashboard/06-Rule-100101-Process.png)

### Rule 100102 – selected process network connection

Shows a network-connection alert for a selected utility. Sysmon Event ID 3 provides connection metadata; it does not prove that a file was uploaded.

![Wazuh rule 100102 network connection](./ScreenShots-Project-Evidence/02-Wazuh-Dashboard/07-Rule-100102-Network.png)

### Rule 100104 – sensitive-type file created on another drive

Shows the rule view for selected file types created on a non-system drive-letter path. Confirm separately that the drive is removable.

![Wazuh rule 100104 USB file activity](./ScreenShots-Project-Evidence/02-Wazuh-Dashboard/09-Rule-100104-USB-File.png)

### Rule 100105 – USBSTOR registry activity

Shows USBSTOR-related registry activity. This is device-related registry evidence, not proof that data was copied.

![Wazuh rule 100105 USBSTOR registry activity](./ScreenShots-Project-Evidence/02-Wazuh-Dashboard/10-Rule-100105-USBSTOR.png)

### Rule 100106 – file created under AppData\Roaming

Shows the rule view for a script- or executable-like file created in a user-writable AppData location.

![Wazuh rule 100106 AppData file activity](./ScreenShots-Project-Evidence/02-Wazuh-Dashboard/11-Rule-100106-AppData.png)

### Rule 100107 – Windows Run-key activity

Shows a Run-key value change, which may indicate an application configured to start automatically.

![Wazuh rule 100107 Run key activity](./ScreenShots-Project-Evidence/02-Wazuh-Dashboard/12-Rule-100107-RunKey.png)

### Rule 100109 – Defender exclusion command-line pattern

Shows a PowerShell command-line pattern associated with modifying Microsoft Defender exclusions. The alert alone does not prove that Defender settings changed.

![Wazuh rule 100109 Defender exclusion pattern](./ScreenShots-Project-Evidence/02-Wazuh-Dashboard/14-Rule-100109-Defender.png)

### Rule 100110 – clipboard metadata change

Shows clipboard sequence metadata activity. The project records metadata only and does not collect clipboard text or contents.

![Wazuh rule 100110 clipboard metadata](./ScreenShots-Project-Evidence/02-Wazuh-Dashboard/15-Rule-100110-Clipboard.png)

## 4. Security Configuration Assessment

### SCA checks 100001 and 100002 passed

The Dashboard capture shows the result of the lab-specific SCA checks.

![Wazuh SCA checks 100001 and 100002 passed](./ScreenShots-Project-Evidence/02-Wazuh-Dashboard/16-SCA-100001-100002-Passed.png)

## Screenshot evidence coverage

There are **15 screenshots** in the supplied evidence archive. The current screenshot set includes evidence for rules `100101`, `100102`, `100104`, `100105`, `100106`, `100107`, `100109`, and `100110`, along with agent status, Sysmon event collection, FIM, the PowerShell USB test, and SCA.

**Screenshots for rules `100103` and `100108` were not present in the uploaded evidence archive.** Those rules are defined in the custom rules file and have validation instructions in the project documentation, but this README does not claim screenshot proof for them. Add the corresponding Dashboard screenshots to the evidence folder when those alerts have been observed in the live lab.

Rule `100100` is an internal correlation helper configured with `no_log`; it is not expected to appear as a normal Dashboard alert.

## Detection rule summary

| Rule ID | Detection | Event source | Interpretation |
|---|---|---|---|
| `100100` | Internal correlation helper | Sysmon Events 1 and 3 | Hidden helper used by the correlation logic |
| `100101` | Selected process execution | Sysmon Event ID 1 | A selected utility started |
| `100102` | Selected process network connection | Sysmon Event ID 3 | A selected utility opened a network connection |
| `100103` | Correlated repeated network activity | Sysmon Events 1 and 3 | Multiple events are associated with the same `ProcessGuid` within the configured time window |
| `100104` | Sensitive-type file on another drive-letter path | Sysmon Event ID 11 | A selected file extension was created on a D:–Z: path |
| `100105` | USBSTOR registry activity | Sysmon Events 12–14 | USB-related registry activity was observed |
| `100106` | AppData Roaming file creation | Sysmon Event ID 11 | A script- or executable-like file was created in a common user-writable location |
| `100107` | Run-key value set | Sysmon Event ID 13 | A Windows autorun registry value was set |
| `100108` | Scheduled-task creation command | Sysmon Event ID 1 | `schtasks.exe` was invoked with `/Create` |
| `100109` | Defender exclusion command-line pattern | Sysmon Event ID 1 | A PowerShell command line matched an exclusion-modification pattern |
| `100110` | Clipboard sequence change | Windows Application Event ID 4201 | Clipboard metadata changed; contents are not collected |

These are behavioural indicators for investigation. They do not independently prove malicious activity or successful data exfiltration.

## Repository layout

```text
Divyansh_Wazuh_Sysmon_DLP/
├── README.md
├── .gitignore
├── CHANGELOG.md
├── ScreenShots-Project-Evidence/
│   ├── 01-PowerShell/
│   │   └── USB-Removable-Drive-Sysmon-Proof.png
│   └── 02-Wazuh-Dashboard/
│       └── (14 Dashboard screenshots)
├── configs/
│   ├── sysmon/
│   │   └── sysmonconfig.xml
│   └── wazuh/
│       ├── local_rules.xml
│       ├── windows-agent-additions.xml
│       └── sca/
│           └── dlp_lab_keylogger_indicators.yml
├── docs/
│   ├── AUDIT_FINDINGS.md
│   ├── DETECTION_MATRIX.md
│   ├── IMPLEMENTATION_STEPS.md
│   ├── LIMITATIONS_AND_SAFETY.md
│   └── screenshots/
│       └── README.md
├── scripts/
│   └── windows/
│       ├── Cleanup-LabArtifacts.ps1
│       ├── Configure-WazuhAgent.ps1
│       ├── Deploy-WazuhDocker-Local.ps1
│       ├── Generate-LabEvents.ps1
│       ├── Install-LocalRulesToDocker.ps1
│       ├── Install-Sysmon.ps1
│       ├── Install-WazuhAgent.ps1
│       ├── Repair-WazuhAgentFIM.ps1
│       ├── Verify-Lab.ps1
│       ├── Verify-RequiredRules.ps1
│       └── Watch-ClipboardMetadata.ps1
└── tests/
    └── ACCEPTANCE_TESTS.md
```

The `deployment/` directory is generated locally by the deployment script and is intentionally excluded from Git. Do not commit deployment runtime data, certificates, private keys, event logs, or local backups.

## Installation and implementation

See [`docs/IMPLEMENTATION_STEPS.md`](./docs/IMPLEMENTATION_STEPS.md) for the complete command-by-command setup. At a high level:

1. Prepare Windows, Docker Desktop, WSL2, and Git.
2. Deploy the local Wazuh Manager, Indexer, and Dashboard stack.
3. Install and register the Wazuh Windows Agent.
4. Install Sysmon and apply the project's Sysmon configuration.
5. Configure the Agent to collect `Microsoft-Windows-Sysmon/Operational` and monitor the designated lab folder with FIM.
6. Install the custom Wazuh rules and validate the Manager configuration.
7. Generate benign test events and verify that the source events exist on the endpoint.
8. Search for the resulting alerts in the Wazuh Dashboard.

The implementation scripts pin Wazuh components to **4.14.12** and the custom rules target the Wazuh 4.14.x Sysmon rule hierarchy. Revalidate the rules before using a different major Wazuh version.

## Verify the three required alerts

Run the following commands from an elevated PowerShell session in the repository root:

```powershell
.\scripts\windows\Verify-Lab.ps1
.\scripts\windows\Generate-LabEvents.ps1
.\scripts\windows\Verify-RequiredRules.ps1
```

The test generator creates benign events, including multiple HTTPS HEAD requests from one `curl.exe` process and a temporary scheduled task with a harmless action. It does not upload files or deploy a keylogger.

In the Wazuh Dashboard, select the `wazuh-alerts-*` data view, choose a time range containing the test, and search each rule separately:

```text
rule.id:100102
rule.id:100103
rule.id:100108
```

A source event must exist before Wazuh can create an alert from it. See [`docs/AUDIT_FINDINGS.md`](./docs/AUDIT_FINDINGS.md) and [`docs/IMPLEMENTATION_STEPS.md`](./docs/IMPLEMENTATION_STEPS.md) for troubleshooting.

## Privacy, safety, and limitations

- **No keylogger is installed or included.** This project does not capture keystrokes, passwords, typed text, or screenshots of user activity.
- **Clipboard metadata only.** The optional clipboard watcher records a sequence number; it does not read or store clipboard text or contents.
- **No inline blocking.** The lab raises alerts; it does not kill processes, disable USB ports, or modify Defender settings.
- **Network telemetry is metadata.** Sysmon Event ID 3 records connection details, not HTTPS request bodies, file contents, or proof of a successful upload.
- **File creation is not proof of copying.** Sysmon Event ID 11 records a file-creation path, not where the file came from or where it went.
- **USB registry activity is not proof of exfiltration.** Correlate device and file activity before concluding that data was copied to removable media.
- **Indicators require context.** AppData file creation, Run-key changes, scheduled tasks, and Defender exclusion command lines can be legitimate; investigate before drawing conclusions.
- **Use synthetic data.** Run the tests only on systems you own or are authorised to administer.

See [`docs/LIMITATIONS_AND_SAFETY.md`](./docs/LIMITATIONS_AND_SAFETY.md) for further details and [`tests/ACCEPTANCE_TESTS.md`](./tests/ACCEPTANCE_TESTS.md) for the validation checklist.

## Cleanup

Preview cleanup actions first:

```powershell
.\scripts\windows\Cleanup-LabArtifacts.ps1 -WhatIf
```

If the preview is correct, remove only the lab-owned test markers:

```powershell
.\scripts\windows\Cleanup-LabArtifacts.ps1
```

Do not remove unrelated user files, registry values, or existing Wazuh data. Do not run `docker compose down -v` unless you intentionally want to remove the persistent Wazuh volumes and stored data.

## References

- [Wazuh documentation](https://documentation.wazuh.com/)
- [Wazuh Docker deployment](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html)
- [Microsoft Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Microsoft guidance for enabling Sysmon](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon)

## Author

**Divyansh Sharma**  
Repository: [Divyansh_Wazuh_Sysmon_DLP](https://github.com/DivyanshSharmaji/Divyansh_Wazuh_Sysmon_DLP)
