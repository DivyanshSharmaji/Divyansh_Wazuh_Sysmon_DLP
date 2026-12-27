# Acceptance tests

Record the date, actual result, screenshot filename and notes. Do not mark a test as Pass until it is visible on the endpoint or Wazuh Dashboard.

| ID | Test | Expected result | Pass/Fail |
|---|---|---|---|
| AT-01 | Wazuh Docker stack | Manager, Indexer and Dashboard running at 4.14.12 | |
| AT-02 | Windows Agent | WazuhSvc running; Agent Active in Dashboard | |
| AT-03 | Sysmon configuration | Sysmon service running with the project XML loaded | |
| AT-04 | EventChannel forwarding | Sysmon provider events searchable in Wazuh | |
| AT-05 | Rule 100102 | Selected utility network Event ID 3 produces alert 100102 | |
| AT-06 | Rule 100103 | Multiple Sysmon events for one ProcessGuid produce alert 100103 | |
| AT-07 | Rule 100108 | `schtasks.exe /Create` produces alert 100108 | |
| AT-08 | FIM | Synthetic file add/modify/delete appears in FIM Findings | |
| AT-09 | USB evidence | Optional test verifies DriveType 2 and rule 100104 | |
| AT-10 | USBSTOR registry | Relevant Sysmon Event 12–14 and rule 100105 when Windows emits the event | |
| AT-11 | AppData/Run key | Harmless marker produces the expected indicators | |
| AT-12 | Clipboard metadata | Application Event ID 4201 and rule 100110; no contents collected | |
| AT-13 | SCA | Custom policy visible; lab-specific findings recorded | |
| AT-14 | No keylogger deployed | No keyboard hooks, typed-text logs, password capture or screen collection | |
| AT-15 | Cleanup | Exact project-owned markers removed; unrelated data left untouched | |
| AT-16 | Git safety | No private keys, certificates, Docker runtime checkout, or logs staged | |

## Test record

- Test ID:
- Date/time:
- Endpoint:
- Expected result:
- Actual result:
- Evidence / screenshot:
- Pass/Fail:
- Notes:
