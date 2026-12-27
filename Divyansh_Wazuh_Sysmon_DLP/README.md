# Wazuh + Sysmon Behavioral DLP Lab

A small Windows security lab that uses **Sysmon** and **Wazuh** to record activity that can be relevant to data loss prevention (DLP). It helps you spot selected network connections, sensitive-file activity, removable-media indicators, persistence behaviour, and suspicious script or executable drops.

This project is a **behavioural monitoring and alerting lab**. It is not a network DLP gateway. It does not inspect HTTPS content, prove that a file was uploaded, or block a transfer automatically.

> **Safety:** This project does not install or run a keylogger. It does not capture keystrokes, passwords, screenshots, or clipboard text. The keylogger part is defensive: it creates harmless detection markers and alerts on behaviours that may deserve investigation.

## What the system does

Sysmon runs on Windows and writes detailed events into the Windows Event Log. The Wazuh Agent reads the Sysmon Operational channel and watches a test folder for file changes. The Wazuh Manager applies custom XML detection rules. The Indexer stores alerts and the Dashboard displays them.

```mermaid
flowchart LR
  A[Windows activity] --> B[Sysmon]
  B --> C[Sysmon Operational log]
  C --> D[Wazuh Windows Agent]
  E[Sensitive test folder] --> D
  D --> F[Wazuh Manager]
  F --> G[Custom DLP rules]
  F --> H[Wazuh Indexer]
  H --> I[Wazuh Dashboard]
```

## Main detections

| Rule ID | What it detects | Source |
|---|---|---|
| 100101 | `rclone.exe`, `curl.exe`, or `powershell.exe` started | Sysmon Event ID 1 |
| 100102 | One of those selected tools opened a network connection | Sysmon Event ID 3 |
| 100103 | Repeated selected-process events correlated by the same `ProcessGuid` within five minutes | Sysmon Event IDs 1 and 3 |
| 100104 | A sensitive extension was created on a candidate non-system drive letter | Sysmon Event ID 11 |
| 100105 | USBSTOR registry activity | Sysmon Event IDs 12–14 |
| 100106 | An executable or script was created under AppData\Roaming | Sysmon Event ID 11 and the Wazuh 4.14.x stock ruleset |
| 100107 | A Run-key value was set | Sysmon Event ID 13 and the Wazuh 4.14.x stock ruleset |
| 100108 | `schtasks.exe` was started with `/Create` | Sysmon Event ID 1 |
| 100109 | A PowerShell command line contains a Defender exclusion modification pattern | Sysmon Event ID 1 |
| 100110 | Clipboard sequence number changed; content is never read | Windows Application Event ID 4201 |

Rule `100100` is an internal level-1 helper with `no_log`. It is not expected to appear in the Alerts list.

## Why 100102, 100103 and 100108 were not appearing

1. **Network telemetry may not have been enabled.** Rule 100102 cannot alert unless Sysmon writes Event ID 3. The supplied Sysmon XML must be loaded into the running Sysmon service, and its `NetworkConnect` filter must include the process image.
2. **The old test made only one request.** Rule 100103 uses `frequency=2`, `timeframe=300`, and the same `ProcessGuid`. The repaired test runs three HTTPS HEAD requests inside one `curl.exe` process so Sysmon can record multiple network events with the same GUID. Separate curl invocations have separate GUIDs and are not equivalent.
3. **The old scheduled-task command match was too strict.** The original regex required `\schtasks.exe` inside the command line, but Windows may record only `schtasks.exe /Create`. The revised rule matches the executable name with or without a full path, and the test starts the explicit `System32\schtasks.exe` path.
4. **The Sysmon EventChannel may not have reached Wazuh.** The Agent must collect `Microsoft-Windows-Sysmon/Operational`, be running, and be Active in the Dashboard.
5. **The Manager may not have loaded the latest rules.** The installer merges the project rules into the existing Manager `local_rules.xml`, performs `wazuh-analysisd -t`, then runs `wazuh-logtest` for all three required rule IDs before restarting the Manager.
6. **The Dashboard time range or index may be wrong.** Use the `wazuh-alerts-*` data view and a time range that includes the test. Search each `rule.id` separately.

## Requirements

- Windows 10/11 PowerShell 5.1 or later, Administrator rights for installation and test scripts.
- Docker Desktop with the Docker Compose plugin, Git for Windows, and WSL2 for the local Wazuh single-node stack.
- Wazuh Manager, Indexer, Dashboard and Windows Agent pinned to 4.14.12 for this project's XML rules.
- Sysmon from Microsoft Sysinternals.
- Internet access for downloading the official Wazuh Docker repository, Wazuh Agent MSI, and Sysmon. The rule tests also need working outbound HTTPS to the chosen test sites.

Wazuh 4.14.12 was released on 21 December 2026. Wazuh 5.0.0 is also available, but this project deliberately stays on 4.14.12 because its custom detection rules use the Wazuh 4.x XML ruleset structure. Do not point this project at a Wazuh 5.x Manager without porting and revalidating the rules.

The official single-node Docker requirements are at least 4 CPU cores, 8 GB RAM, and 50 GB storage for Docker images and data. These are stack requirements, not the total resources needed by Windows and other applications. A machine with 8 GB total RAM may struggle. [Wazuh Docker requirements](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html).

## Project layout

```text
Divyansh_Wazuh_Sysmon_DLP/
├── README.md
├── .gitignore
├── configs/
│   ├── sysmon/sysmonconfig.xml
│   └── wazuh/
│       ├── local_rules.xml
│       ├── windows-agent-additions.xml
│       └── sca/dlp_lab_keylogger_indicators.yml
├── scripts/windows/
│   ├── Deploy-WazuhDocker-Local.ps1
│   ├── Install-WazuhAgent.ps1
│   ├── Install-Sysmon.ps1
│   ├── Configure-WazuhAgent.ps1
│   ├── Install-LocalRulesToDocker.ps1
│   ├── Generate-LabEvents.ps1
│   ├── Verify-RequiredRules.ps1
│   ├── Repair-WazuhAgentFIM.ps1
│   ├── Watch-ClipboardMetadata.ps1
│   ├── Verify-Lab.ps1
│   └── Cleanup-LabArtifacts.ps1
├── docs/
│   ├── AUDIT_FINDINGS.md
│   ├── IMPLEMENTATION_STEPS.md
│   ├── DETECTION_MATRIX.md
│   ├── LIMITATIONS_AND_SAFETY.md
│   └── screenshots/   # Add your own real Dashboard screenshots here.
└── tests/ACCEPTANCE_TESTS.md
```

The `deployment/` directory is created locally by the deployment script and intentionally ignored by Git. It contains the upstream Wazuh Docker checkout, generated certificates and local runtime files. Do not commit it.

## Installation and first run

Read [`docs/AUDIT_FINDINGS.md`](docs/AUDIT_FINDINGS.md) for the original-code audit and missing-alert reasoning, then read [`docs/IMPLEMENTATION_STEPS.md`](docs/IMPLEMENTATION_STEPS.md) for the complete command-by-command workflow. The high-level order is:

1. Deploy the pinned local Wazuh Docker stack.
2. Install the signed Wazuh Windows Agent MSI.
3. Install Sysmon with the project's XML configuration.
4. Configure the Agent to collect Sysmon events and monitor `C:\ProgramData\DLP-Lab\Sensitive`.
5. Install the custom Manager rules and pass the Manager parser and `wazuh-logtest` checks.
6. Generate harmless lab events.
7. Verify the source events in Windows Event Viewer, then search the Wazuh Dashboard for rules `100102`, `100103`, and `100108`.

## Dashboard searches

Open Wazuh Dashboard, select the `wazuh-alerts-*` data view, choose a time range covering the test, and search:

```text
rule.id:100102
rule.id:100103
rule.id:100108
```

All three rules must be searched independently. The helper `100100` is intentionally hidden. If an alert is missing, run `Verify-RequiredRules.ps1` first. If local Sysmon evidence is missing, the fault is before Wazuh rule matching. If local evidence exists but the alert is absent, inspect Agent forwarding, Manager `ossec.log`, rule installation, and `wazuh-logtest` output.

## Screenshots

No screenshot image files were present in the three supplied uploads. I have not invented or inserted fake screenshots. After running the lab, put your genuine screenshots in `docs/screenshots/` and follow [`docs/screenshots/README.md`](docs/screenshots/README.md). The README checklist identifies the exact evidence to capture.

## Privacy and limits

- Sysmon Event ID 3 shows connection metadata, not HTTP contents or successful file exfiltration.
- Sysmon Event ID 11 shows file creation at a path, not necessarily a copy or transfer.
- A D:–Z: drive-letter path is only a candidate non-system volume. Confirm `DriveType=2` before calling it removable media.
- USBSTOR registry activity does not prove that files were copied to a USB device.
- AppData, Run-key, scheduled-task, and Defender-exclusion patterns are heuristics. They are not proof of a keylogger or malware.
- Clipboard detection records only a sequence-number change. It does not read clipboard contents.
- The lab uses alerting only. It does not kill processes, disable USB, or modify Defender settings.
- Use synthetic data and only systems you own or are authorised to test.

## Cleanup

After collecting your evidence, run:

```powershell
.\scripts\windows\Cleanup-LabArtifacts.ps1 -WhatIf
.\scripts\windows\Cleanup-LabArtifacts.ps1
```

The script removes only the lab marker file, the exact lab Run-key value with the expected marker string, and the synthetic sensitive test file. Review the `-WhatIf` output first.

## GitHub

The target repository is [Divyansh_Wazuh_Sysmon_DLP](https://github.com/DivyanshSharmaji/Divyansh_Wazuh_Sysmon_DLP). It was checked during preparation and is currently empty. See the upload steps near the end of `docs/IMPLEMENTATION_STEPS.md` or follow the commands in the final response.
