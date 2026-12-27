# Limitations and safety

1. **No keylogger is included.** This lab does not install Logkeys, PyKeylogger, Snake Keylogger or any other keystroke-capture utility.
2. **No keyboard collection.** The scripts do not hook keyboard APIs, log typed text, collect passwords, or take screenshots of user activity.
3. **Clipboard metadata only.** The optional watcher reads only `GetClipboardSequenceNumber()` and never calls `Get-Clipboard` or stores clipboard content.
4. **No inline DLP.** Wazuh provides endpoint monitoring and alerting here. It does not inspect or block HTTPS transfers inline.
5. **Network telemetry is limited.** Sysmon Event ID 3 records connection metadata. It does not show HTTP bodies, filenames, upload success or actual data volume.
6. **File telemetry is limited.** Sysmon Event ID 11 records file creation at a path. It does not prove that the file was copied from another location or exfiltrated.
7. **USB telemetry is limited.** USBSTOR registry activity is device-related evidence. Verify drive type and compare source/destination file evidence before calling an event a USB copy.
8. **Behavioural detections are heuristics.** AppData file drops, autorun values, scheduled tasks and Defender exclusion strings can be legitimate. Investigate context, signatures, hashes, parent processes and task/registry state.
9. **Alert-only response.** The lab does not kill processes, disable USB ports or change Microsoft Defender configuration.
10. **Synthetic data only.** Test documents use `.invalid` addresses and are not real customer data. The scheduled task runs only `cmd.exe /c exit 0` and is deleted after the test.
11. **Version pin.** The local XML rules are intended for Wazuh 4.14.x and specifically tested by the installer against Manager image 4.14.12. They are not asserted to work on Wazuh 5.x.
12. **No live endpoint execution from this build environment.** Static XML validation and code review are possible here, but PowerShell, Windows Event Log, Docker Manager and Dashboard behaviour must be verified on the user's Windows machine. The included scripts perform those live checks.
