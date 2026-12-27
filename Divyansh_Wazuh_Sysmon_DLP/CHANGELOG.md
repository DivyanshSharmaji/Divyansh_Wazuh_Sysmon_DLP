# Changelog

## Clean audit build

- Removed duplicate patch folders, dated backups, nested patch ZIPs, vendor Wazuh Docker checkout, generated certificates and duplicate Sysmon binaries from the repository package.
- Kept the defensive-only scope: no keylogger or keystroke collection.
- Fixed the network test to make multiple HTTPS HEAD requests in one curl process so the same ProcessGuid can satisfy rule 100103 correlation.
- Fixed rule 100108 command-line matching to accept both bare and full-path `schtasks.exe /Create` commands.
- Rebased the required rules on Wazuh stock `sysmon_event1` / `sysmon_event3` groups and added local Sysmon source-event verification plus Manager `wazuh-logtest` validation for rules 100102, 100103 and 100108.
- Made Manager rules installation preserve unrelated local rules and roll back on parser/logtest failures.
- Added a detailed audit and missing-alert troubleshooting report, plus explicit screenshot evidence instructions.
