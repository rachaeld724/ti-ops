# LockBit 3.0 - Event Log service DLL baseline

Notes and config from a detection baseline exercise. The scenario comes from a training report: it describes ransomware injecting a replacement DLL into the Event Log service host (svchost.exe) to blind logging, which is why I baseline what normally loads into that service host. For real-world LockBit 3.0 behaviour, public reporting documents the family deleting log files on targeted systems (T1685.005, Clear Windows Event Logs) - that is a different technique from the injection in the training scenario, and my baseline does not detect it.

Sources I checked:
- MITRE ATT&CK LockBit 3.0 (S1202): https://attack.mitre.org/software/S1202/
- CISA/FBI advisory AA23-165A (LockBit 3.0): https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-165a

**What's in here**

- nb-config.xml - the Sysmon config I ran. Logs Event ID 7 (image loads). Fair warning: it matches every svchost.exe, not just the one hosting Event Log, so it's noisy (~3,000 events on the test box). Scoping it down is the next step.
- wazuh-agent-sysmon-localfile.xml - Wazuh agent snippet to collect the Sysmon operational channel.

**Test setup**

Windows Server 2022, test host NB-WIN-TEST01, Sysmon v15.3, config schema 4.91. I rebooted the host and checked the Event 7 records after it came back up.

**What I saw**

wevtsvc.dll being loaded by svchost.exe, Signed: true, Microsoft Windows, signature Valid. That's the known-good baseline.

SHA256: 55D6DBA23CF96DBBF128088604AB5F97DED2E212F1AFA5D62B554AA927ABD7A9

**Known limitation**

The config logs every svchost image load, not only the Event Log service host. Fine for a baseline, too noisy for production - the tuning step would be scoping the filter to the specific service host PID or command line.
