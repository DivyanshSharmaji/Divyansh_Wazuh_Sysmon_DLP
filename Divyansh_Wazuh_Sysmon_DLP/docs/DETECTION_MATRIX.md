# Detection matrix

| Requirement | Sensor / source | Rule or view | What the evidence means | What it does not prove |
|---|---|---|---|---|
| Selected process start | Sysmon Event ID 1 | 100101 | `rclone.exe`, `curl.exe`, or PowerShell started | That the process is malicious |
| Selected process network connection | Sysmon Event ID 3 | 100102 | A selected utility opened a network connection | File upload, destination content, or successful exfiltration |
| Process/network correlation | Sysmon Event IDs 1 and 3 | Hidden helper 100100 + visible 100103 | Multiple selected events are associated with one `ProcessGuid` within 300 seconds | That any particular file was transferred |
| Sensitive extension on another drive | Sysmon Event ID 11 | 100104 | A `.xlsx`, `.pdf`, or `.zip` file was created on a D:–Z: path | That the drive is removable or that a source file was copied |
| USBSTOR registry activity | Sysmon Events 12–14 | 100105 | A USBSTOR registry object was created, deleted, set or renamed | Successful USB insertion or file transfer |
| AppData file drop | Sysmon Event ID 11 | 100106 | A script/executable-like file was created under AppData\Roaming | That the file is a keylogger |
| Run-key value | Sysmon Event ID 13 | 100107 | A Run-key value was set | That it was executed or malicious |
| Scheduled task creation command | Sysmon Event ID 1 | 100108 | `schtasks.exe` was invoked with `/Create` | That the task ran or persisted successfully |
| Defender exclusion command-line pattern | Sysmon Event ID 1 | 100109 | A PowerShell command line contains an exclusion-modification pattern | That Defender settings actually changed |
| Clipboard metadata | Windows Application Event ID 4201 | 100110 | Clipboard sequence number changed | Clipboard text or data copied |
| Sensitive folder changes | Wazuh FIM | Endpoint security → File Integrity Monitoring → Findings; classic syscheck rules 554/550/553 when emitted | A monitored file was added, modified or deleted | Where the file went |
| Indicator policy | Wazuh SCA | Policy `dlp_lab_keylogger_indicators` | The lab-specific marker file/Run-key indicator is present | A full malware verdict or general keylogger scan |

## Key rule conditions

- Rule 100102 uses the stock Wazuh `sysmon_event3` group (Sysmon Event ID 3; stock parent 61605).
- Rule 100103 attaches to the stock `sysmon_event3` group and requires helper matches for Event ID 1 and Event ID 3, `frequency=2`, `timeframe=300`, and the same `win.eventdata.processGuid`. The test therefore makes multiple network requests from one curl process.
- Rule 100108 uses the stock `sysmon_event1` group (Sysmon Event ID 1; stock parent 61603). Its command-line expression accepts a bare `schtasks.exe /Create` or a fully qualified path.
- These parent IDs and their Event ID mapping belong to the Wazuh 4.x Sysmon ruleset. Keep the Manager on the pinned 4.14.12 version until the custom rules are ported and re-tested for another major version.
