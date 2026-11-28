\# LockBit 3.0 — Event Log Service DLL-Load Baseline



Detection support artifacts for T1562.002-adjacent pre-encryption behaviour: ransomware families, including LockBit 3.0, tamper with or replace the Windows Event Log service DLL (`wevtsvc.dll`) to blind logging before impact. This config establishes a signed-DLL baseline for the service host so unsigned or unexpected loads stand out in Wazuh.



| File | Purpose |

|---|---|

| `nb-config.xml` | Sysmon config — Event ID 7 (ImageLoad) scoped to the Event Log service host process |

| `wazuh-agent-sysmon-localfile.xml` | Wazuh agent snippet — ingests the Sysmon operational channel |



\## Validation



\- \*\*Test host:\*\* Windows Server 2022 (`NB-WIN-TEST01`), Sysmon 15.x with the config above

\- \*\*Baseline result:\*\* `wevtsvc.dll` — signed, `Microsoft Windows`, signature \*\*Valid\*\*

\- \*\*Baseline SHA256:\*\* `\[paste your actual hash from the run]`

\- Verified the config produced Event 7 records for the service host on startup and during a forced service restart



\## Detection Logic



Alert on any Event 7 for `svchost.exe` hosting EventLog where the loaded DLL is \*\*unsigned\*\*, or signed by a non-Microsoft publisher, or the path is not `C:\\Windows\\System32\\`. The baseline hash above is the known-good reference; anything deviating gets triaged against the LockBit pre-encryption playbooks.

