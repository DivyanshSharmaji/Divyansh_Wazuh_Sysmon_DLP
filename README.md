# DLPDS – Wazuh + Sysmon Behavioural DLP Lab

A Windows endpoint monitoring project built with **Microsoft Sysmon** and **Wazuh** to identify activity that may indicate data movement, sensitive-file handling, removable-media use, suspicious persistence, or other potentially risky behaviour.

The project was revised to align with the updated requirements and focuses on collecting endpoint telemetry, forwarding it to Wazuh, applying custom detection rules, and validating the resulting alerts in the Wazuh Dashboard.

> **Important scope note:** This is a behavioural monitoring and alerting lab, not a traditional inline DLP gateway. It records security-relevant activity and raises alerts; it does not inspect encrypted HTTPS content or automatically block transfers.

---

## Project at a glance

| Item | Description |
|---|---|
| Project | DLPDS – Wazuh + Sysmon Behavioural DLP Lab |
| Endpoint | Windows 10/11 |
| Endpoint telemetry | Microsoft Sysmon |
| Log collection | Wazuh Windows Agent |
| SIEM and detection | Wazuh Manager with custom XML rules |
| Search and visualisation | Wazuh Indexer and Dashboard |
| Main objective | Monitor selected endpoint activity and raise useful DLP-oriented alerts |
| Rule version target | Wazuh 4.14.x; deployment scripts pin 4.14.12 |

## Why this project was built

Traditional Data Loss Prevention products can inspect and control data leaving an organisation. This project demonstrates a lightweight, open-source alternative for **endpoint visibility and behavioural detection**.

Sysmon records selected Windows activity. The Wazuh Agent forwards those events and monitors a designated test directory. The Wazuh Manager evaluates the incoming data using custom rules, and matching alerts become searchable in the Dashboard.

The goal is to help an analyst answer questions such as:

- Which selected utilities started and opened network connections?
- Was a sensitive file created on another drive?
- Was USB-related registry activity observed?
- Was a script or executable created in a suspicious location?
- Was a Run key or scheduled-task creation command observed?
- Did the clipboard sequence change, without collecting its contents?

## Architecture

```mermaid
flowchart LR
    A[Windows endpoint activity] --> B[Sysmon]
    B --> C[Windows Sysmon Operational log]
    C --> D[Wazuh Windows Agent]
    E[Lab sensitive folder] --> D
    D --> F[Wazuh Manager]
    F --> G[Custom DLP detection rules]
    F --> H[Wazuh Indexer]
    H --> I[Wazuh Dashboard]
```

### How the data flows

1. **Sysmon collects endpoint events.** The supplied configuration enables process creation, selected network connections, file creation, and selected registry activity.
2. **The Wazuh Agent collects the events.** It reads `Microsoft-Windows-Sysmon/Operational` and monitors the lab's sensitive test directory using File Integrity Monitoring (FIM).
3. **The Wazuh Manager evaluates the events.** Custom XML rules identify selected behaviours and correlate related process/network events.
4. **The Indexer stores the alerts.** The Dashboard lets an analyst search, filter, and inspect the results.
5. **Test scripts generate safe activity.** The scripts create synthetic files and harmless indicators so the detection path can be tested without deploying malware or capturing private user data.

## Main detection rules

| Rule ID | Detection | Event source | What it indicates |
|---|---|---|---|
| `100100` | Internal correlation helper | Sysmon Event IDs 1 and 3 | Helper used by the correlation logic; intentionally hidden from normal alert output |
| `100101` | Selected process execution | Sysmon Event ID 1 | `rclone.exe`, `curl.exe`, or `powershell.exe` started |
| `100102` | Selected process network connection | Sysmon Event ID 3 | A selected utility opened a network connection |
| `100103` | Correlated repeated network activity | Sysmon Event IDs 1 and 3 | Repeated selected-process activity associated with the same `ProcessGuid` within the configured time window |
| `100104` | Sensitive file created on another drive letter | Sysmon Event ID 11 | A `.xlsx`, `.pdf`, or `.zip` file was created on a candidate D:–Z: path |
| `100105` | USBSTOR registry activity | Sysmon Event IDs 12–14 | USB-related registry activity was observed |
| `100106` | Executable or script file created in AppData Roaming | Sysmon Event ID 11 | A potentially suspicious file was created in a common user-writable location |
| `100107` | Run-key value set | Sysmon Event ID 13 | A Windows autorun registry value was set |
| `100108` | Scheduled-task creation command | Sysmon Event ID 1 | `schtasks.exe` was invoked with `/Create` |
| `100109` | Defender exclusion command-line pattern | Sysmon Event ID 1 | A PowerShell command line contains a Defender exclusion-modification pattern |
| `100110` | Clipboard sequence change | Windows Application Event ID 4201 | Clipboard metadata changed; clipboard content is not collected |

**Important:** These rules identify behaviours that may need investigation. They do not, by themselves, prove that data was exfiltrated or that a process is malicious. Rule `100100` is an internal `no_log` helper and is not expected to appear as a Dashboard alert.

## Repository structure

```text
Divyansh_Wazuh_Sysmon_DLP/
│
├── README.md
├── .gitignore
├── CHANGELOG.md
│
├── ScreenShots-Project-Evidence/
│   ├── 01-docker-services.png
│   ├── 02-wazuh-agent-active.png
│   ├── 03-sysmon-events.png
│   ├── 04-rule-100102.png
│   ├── 05-rule-100103.png
│   ├── 06-rule-100108.png
│   ├── 07-fim-findings.png
│   └── 08-sca-policy.png
│
├── configs/
│   ├── sysmon/
│   │   └── sysmonconfig.xml
│   └── wazuh/
│       ├── local_rules.xml
│       ├── windows-agent-additions.xml
│       └── sca/
│           └── dlp_lab_keylogger_indicators.yml
│
├── docs/
│   ├── AUDIT_FINDINGS.md
│   ├── DETECTION_MATRIX.md
│   ├── IMPLEMENTATION_STEPS.md
│   ├── LIMITATIONS_AND_SAFETY.md
│   └── screenshots/
│       └── README.md
│
├── scripts/
│   └── windows/
│       ├── Deploy-WazuhDocker-Local.ps1
│       ├── Install-WazuhAgent.ps1
│       ├── Install-Sysmon.ps1
│       ├── Configure-WazuhAgent.ps1
│       ├── Install-LocalRulesToDocker.ps1
│       ├── Generate-LabEvents.ps1
│       ├── Verify-RequiredRules.ps1
│       ├── Verify-Lab.ps1
│       ├── Repair-WazuhAgentFIM.ps1
│       ├── Watch-ClipboardMetadata.ps1
│       └── Cleanup-LabArtifacts.ps1
│
└── tests/
    └── ACCEPTANCE_TESTS.md
```

The `deployment/` directory is created locally by the deployment script and is intentionally excluded from Git. It contains the upstream Wazuh Docker checkout and runtime-generated files. Do not commit deployment data, certificates, private keys, logs, or local backups.

## Screenshot evidence

The project evidence is stored in [`ScreenShots-Project-Evidence/`](./ScreenShots-Project-Evidence/). The following gallery uses the standard filenames listed in the project's screenshot checklist. Keep the filenames and capitalisation the same, or update the image paths below to match the files in the folder.

### 1. Wazuh Docker services

![Wazuh Docker services](./ScreenShots-Project-Evidence/01-docker-services.png)

### 2. Wazuh Windows Agent active

![Wazuh Windows Agent active](./ScreenShots-Project-Evidence/02-wazuh-agent-active.png)

### 3. Sysmon event collection

![Sysmon Event Viewer evidence](./ScreenShots-Project-Evidence/03-sysmon-events.png)

### 4. Custom alert – Rule 100102

![Wazuh alert for rule 100102](./ScreenShots-Project-Evidence/04-rule-100102.png)

### 5. Correlated alert – Rule 100103

![Wazuh alert for rule 100103](./ScreenShots-Project-Evidence/05-rule-100103.png)

### 6. Scheduled-task alert – Rule 100108

![Wazuh alert for rule 100108](./ScreenShots-Project-Evidence/06-rule-100108.png)

### 7. File Integrity Monitoring findings

![Wazuh File Integrity Monitoring findings](./ScreenShots-Project-Evidence/07-fim-findings.png)

### 8. Security Configuration Assessment policy

![Wazuh SCA policy evidence](./ScreenShots-Project-Evidence/08-sca-policy.png)

> Before publishing, make sure these filenames match the actual image files in `ScreenShots-Project-Evidence/`. GitHub resolves image paths relative to the repository root, and filenames are case-sensitive. Redact usernames, hostnames, public IP addresses, tokens, passwords, and other sensitive details from screenshots.

## Requirements

- Windows 10/11 with Windows PowerShell 5.1 or later.
- Administrator permissions for endpoint installation and configuration.
- Docker Desktop with the Docker Compose plugin and WSL2.
- Git for Windows.
- At least 4 CPU cores, 8 GB RAM, and 50 GB free storage for the local Wazuh single-node stack; Windows needs additional resources.
- Working network access to download the official Wazuh Agent package, Sysmon, and the Wazuh Docker deployment files.
- Outbound HTTPS access for the controlled network-event tests.

The deployment scripts pin Wazuh components to **4.14.12**. The custom XML rules target the Wazuh 4.14.x Sysmon rule hierarchy. Do not move this configuration to another major Wazuh version without porting and revalidating the rules.

## Installation and implementation

The full command-by-command guide is in [`docs/IMPLEMENTATION_STEPS.md`](./docs/IMPLEMENTATION_STEPS.md). The intended order is:

1. Prepare Docker Desktop, WSL2, Git, and the Windows lab machine.
2. Deploy the local Wazuh Manager, Indexer, and Dashboard stack.
3. Install the Wazuh Windows Agent and confirm that it becomes Active.
4. Install Sysmon and load the project's XML configuration.
5. Configure the Agent to collect the Sysmon Operational channel and monitor the lab's sensitive test folder.
6. Install the custom Wazuh rules and validate the Manager configuration.
7. Generate the benign test events.
8. Verify that the expected source events exist in Windows Event Viewer.
9. Search for the resulting alerts in the Wazuh Dashboard and capture evidence.

For the original-code review and the reasons the three required alerts could be missing, see [`docs/AUDIT_FINDINGS.md`](./docs/AUDIT_FINDINGS.md). For a detailed rule-to-event mapping, see [`docs/DETECTION_MATRIX.md`](./docs/DETECTION_MATRIX.md).

## Verifying the three required alerts

After completing the setup, run these commands from an elevated PowerShell window in the project root:

```powershell
.\scripts\windows\Verify-Lab.ps1
.\scripts\windows\Generate-LabEvents.ps1
.\scripts\windows\Verify-RequiredRules.ps1
```

The verification script checks the local Sysmon source events, including multiple network connections from one `curl.exe` process and the scheduled-task creation process event. A source event must exist before Wazuh can create an alert from it.

In the Wazuh Dashboard, select the `wazuh-alerts-*` data view, choose a time range that includes the test, and search each rule separately:

```text
rule.id:100102
rule.id:100103
rule.id:100108
```

Do not expect rule `100100` to appear in the alert list; it is an internal hidden helper. If a required alert is missing, use the source-event checks and troubleshooting flow in [`docs/IMPLEMENTATION_STEPS.md`](./docs/IMPLEMENTATION_STEPS.md).

> **Validation status:** The repository includes scripts and acceptance tests for these detections. Mark a detection as verified only after its matching alert is observed in the live Wazuh Dashboard and the corresponding evidence screenshot has been captured.

## Privacy, safety, and limitations

- **No keylogger is installed or included.** This project does not capture keystrokes, typed text, passwords, or screenshots of user activity.
- **Clipboard metadata only.** The optional clipboard monitor reads a sequence number. It does not read or store clipboard text or contents.
- **No inline blocking.** The lab raises alerts; it does not kill processes, disable USB ports, or modify Microsoft Defender settings.
- **Network telemetry is metadata.** Sysmon Event ID 3 records connection details, not HTTPS request bodies, file contents, or proof of a successful upload.
- **File creation is not proof of copying.** Sysmon Event ID 11 records a file creation path, not where the file came from or where it went.
- **USB registry activity is not proof of exfiltration.** Confirm the drive type and correlate file activity before concluding that data was copied to removable media.
- **Behaviour-based indicators can be legitimate.** AppData file creation, Run-key changes, scheduled tasks, and Defender exclusion command lines require investigation and context.
- **Use synthetic data.** Run the tests only on systems you own or are authorised to administer.

See [`docs/LIMITATIONS_AND_SAFETY.md`](./docs/LIMITATIONS_AND_SAFETY.md) for the detailed safety notes and [`tests/ACCEPTANCE_TESTS.md`](./tests/ACCEPTANCE_TESTS.md) for the validation checklist.

## Cleanup

Preview the cleanup actions first:

```powershell
.\scripts\windows\Cleanup-LabArtifacts.ps1 -WhatIf
```

If the preview is correct, remove only the lab-owned test markers:

```powershell
.\scripts\windows\Cleanup-LabArtifacts.ps1
```

Do not manually remove unrelated user files, registry values, or existing Wazuh data. Do not run `docker compose down -v` unless you intentionally want to remove the persistent Wazuh volumes and stored data.

## References

- [Wazuh documentation](https://documentation.wazuh.com/)
- [Wazuh Docker deployment](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html)
- [Microsoft Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Microsoft guidance for enabling Sysmon](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/how-to-enable-sysmon)

## Author

**Divyansh Sharma**

Repository: [Divyansh_Wazuh_Sysmon_DLP](https://github.com/DivyanshSharmaji/Divyansh_Wazuh_Sysmon_DLP)
