# Audit findings and rule visibility troubleshooting

## Audit conclusion

The original upload contains useful building blocks, but it was not a reproducible, verified end-to-end DLP project. Multiple versions and old repair packages were mixed with a complete Wazuh Docker checkout, generated certificates and duplicate Sysmon executables. The supplied archive did not contain screenshot image files.

This cleaned package keeps the project-owned configuration and scripts. It deliberately downloads signed Sysmon and Wazuh Agent installers at runtime rather than committing Windows binaries. The Docker checkout and generated certificates are created locally under `deployment/`, which is excluded from Git.

## Root causes identified in the uploaded version

### Rule 100102 — selected process network connection

The rule needs a Sysmon Event ID 3 (`NetworkConnect`) for `rclone.exe`, `curl.exe` or `powershell.exe`. The original XML did include a `NetworkConnect` filter, but that alone does not prove that the running Sysmon service was using that XML. If Sysmon was already installed, an install-only command would not update its current configuration unless the update mode was used.

The rule can also be absent when the selected executable makes no outbound TCP/UDP connection, the connection is blocked or fails before connecting, the `Image` field does not match the expected executable path, the Windows Agent is not collecting `Microsoft-Windows-Sysmon/Operational`, the Agent is disconnected, the Manager has not loaded the custom rules, or the alert is outside the Dashboard time range/data view.

The revised rule uses the Wazuh stock `sysmon_event3` group and a case-insensitive path-suffix match. The Sysmon XML retains a selected-image `NetworkConnect` filter. The install script explicitly applies the config to an already-installed Sysmon instance only when `-ApplyToExisting` is supplied.

### Rule 100103 — correlated process/network activity

The original lab event generator ran one curl network request. That is insufficient for a rule configured with `frequency="2"` and `timeframe="300"` when it correlates prior helper events by `ProcessGuid`. A separate curl process is not a substitute because it has a different `ProcessGuid`.

The revised test makes three HTTPS HEAD requests in one `curl.exe` process. This should give Sysmon one process-create event and multiple network-connect events sharing one ProcessGuid, assuming the network endpoints are reachable and Sysmon records each connection. The hidden helper is level 1 with `no_log`, which is the correct pattern for using a matched rule in a correlation while keeping it out of the visible alert list. The visible 100103 rule is attached to `sysmon_event3` and requires the same `win.eventdata.processGuid`.

If the test does not produce two network Event ID 3 records with the same ProcessGuid, 100103 cannot fire. Confirm the source events first using `Verify-RequiredRules.ps1`.

### Rule 100108 — scheduled task creation

The original rule's command-line expression was too strict: it expected a backslash before `schtasks.exe`. Windows may record the command line as a bare `schtasks.exe /Create`, even while the `Image` field contains a full path. The repaired expression accepts either bare or fully-qualified command lines and checks `/Create` case-insensitively. The lab test launches the explicit System32 `schtasks.exe` executable and creates then deletes a temporary task with the harmless action `cmd.exe /c exit 0`.

## Other reasons an alert may not appear

1. The wrong Manager was edited, or the container is using a different version than the local scripts expect.
2. `local_rules.xml` has invalid XML, duplicate rule IDs, or was copied to the wrong Manager path.
3. The Manager was not restarted after installing updated rules, or it failed to load them.
4. The Windows Agent config is invalid, lacks the Sysmon event-channel `<localfile>` entry, or the service was not restarted.
5. The Agent is running locally but is not **Active** on the Manager.
6. The Dashboard is displaying the wrong index/data view, an overly narrow time filter, or a filter that hides the event.
7. Wazuh alert-level settings or custom index/retention settings prevent the alert from being written or retained.
8. Sysmon events arrive in the Agent archives but no alert is generated because the custom rule does not match the actual decoded field names or rule group.
9. The hidden helper rule 100100 is not meant to appear as an alert. Search for the visible rules 100102 and 100103 instead.

## Validation added

`Install-LocalRulesToDocker.ps1` now:

- backs up the Manager's current `local_rules.xml`;
- replaces only this project's rule IDs and preserves unrelated local rules;
- validates the Manager rules with `wazuh-analysisd -t`;
- runs synthetic process-create, network-connect and scheduled-task events through `wazuh-logtest`;
- requires explicit matches for 100102, 100103 and 100108 before restarting the Manager;
- restores the previous rules file if validation or restart fails.

`Verify-RequiredRules.ps1` separately checks the Windows source evidence. It reads the Sysmon XML Data element's `Name` attribute and `InnerText`, then checks for one curl Event ID 1 plus at least two Event ID 3 records with the same ProcessGuid, and the `schtasks.exe /Create` Event ID 1.

## What has not been verified here

The XML files were parsed and the project rule IDs and key conditions were checked statically. This environment does not have Windows PowerShell, Docker Desktop, a running Windows Sysmon service, or your Wazuh Manager/Indexer. Therefore the PowerShell scripts have not been executed here, and no claim is made that alerts have already appeared on your Dashboard. The included Manager logtest and Windows source-event checks are the mandatory runtime proof steps on your lab computer.

The supplied project is pinned to Wazuh 4.14.12, the latest listed 4.x release as of 27 December 2026. Wazuh 5.0.0 is also listed as released, so do not move this project to 5.x without porting and re-testing the custom rules.
