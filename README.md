# Custom Sigma Detection Rules

[![Validate Sigma Rules](https://github.com/hadhudu10-maker/sigma-detection-rules/actions/workflows/validate.yml/badge.svg)](https://github.com/hadhudu10-maker/sigma-detection-rules/actions/workflows/validate.yml)

10 custom [Sigma](https://github.com/SigmaHQ/sigma) detection rules targeting common attacker techniques across the MITRE ATT&CK kill chain. Each rule includes detection logic, false positive documentation, and pre-generated conversions to Splunk SPL and Elasticsearch Lucene.

## MITRE ATT&CK Coverage

| # | Rule | Technique | ID | Tactic | Log Source |
|---|------|-----------|-----|--------|------------|
| 1 | LSASS Memory Access | OS Credential Dumping: LSASS Memory | T1003.001 | Credential Access | Sysmon (ProcessAccess) |
| 2 | Registry SAM Hive Export | OS Credential Dumping: Security Account Manager | T1003.002 | Credential Access | Sysmon (ProcessCreation) |
| 3 | Suspicious PowerShell Execution | Command and Scripting Interpreter: PowerShell | T1059.001 | Execution | Sysmon (ProcessCreation) |
| 4 | PsExec Lateral Movement | Remote Services: SMB/Windows Admin Shares | T1021.002 | Lateral Movement | Sysmon (PipeCreated) |
| 5 | Scheduled Task Persistence | Scheduled Task/Job: Scheduled Task | T1053.005 | Persistence | Sysmon (ProcessCreation) |
| 6 | Registry Run Key Persistence | Boot or Logon Autostart: Registry Run Keys | T1547.001 | Persistence | Sysmon (RegistryEvent) |
| 7 | Security Log Clearing | Indicator Removal: Clear Windows Event Logs | T1070.001 | Defense Evasion | Sysmon (ProcessCreation) |
| 8 | Suspicious Outbound Connections | Application Layer Protocol: Web Protocols | T1071.001 | Command and Control | Sysmon (NetworkConnection) |
| 9 | Windows Defender Tampering | Impair Defenses: Disable or Modify Tools | T1562.001 | Defense Evasion | Sysmon (ProcessCreation) |
| 10 | DLL Side-Loading from Unusual Dir | Hijack Execution Flow: DLL Side-Loading | T1574.002 | Defense Evasion / Privilege Escalation | Sysmon (ProcessCreation) |

### Tactics Covered (6 of 14 ATT&CK Tactics)

```
Credential Access --> Execution --> Lateral Movement --> Persistence --> Defense Evasion --> Command & Control
     T1003               T1059.001      T1021.002         T1053.005       T1070.001          T1071.001
     T1003.002                                            T1547.001       T1562.001
                                                                          T1574.002
```

## Repository Structure

```
sigma-detection-rules/
├── .github/workflows/     # CI: validates rules and tests SIEM conversion on every push
├── rules/
│   ├── credential_access/ # T1003.001, T1003.002
│   ├── execution/         # T1059.001
│   ├── lateral_movement/  # T1021.002
│   ├── persistence/       # T1053.005, T1547.001
│   ├── defense_evasion/   # T1070.001, T1562.001, T1574.002
│   └── command_and_control/ # T1071.001
├── conversions/           # Pre-generated Splunk SPL and Elasticsearch Lucene queries
├── tests/
│   ├── validate_rules.sh  # Local validation script
│   └── test_samples.yml   # Sample events (should-trigger / should-not-trigger)
├── LICENSE
└── README.md
```

## Usage

```bash
# Install dependencies
pip install sigma-cli pySigma-backend-splunk pySigma-backend-elasticsearch pySigma-pipeline-sysmon pySigma-pipeline-windows

# Validate all rules
sigma check rules/

# Convert a rule to Splunk SPL
sigma convert -t splunk -p sysmon rules/credential_access/lsass_memory_access.yml

# Convert a rule to Elasticsearch Lucene
sigma convert -t lucene -p sysmon rules/credential_access/lsass_memory_access.yml

# Run local validation script
./tests/validate_rules.sh
```

Pre-generated conversions for all rules are available in [`conversions/`](conversions/).

## Design Decisions

- **Sysmon-first log sources**: Rules target Sysmon event categories (ProcessCreation, ProcessAccess, PipeCreated, RegistryEvent, NetworkConnection) for the richest telemetry. Most can be adapted to native Windows Security events with minor field changes.
- **Layered detection logic**: Rules use multi-selection conditions (base indicator + suspicious context + filter) to balance detection coverage against false positive rates in production environments.
- **False positive documentation**: Every rule includes documented false positive scenarios, reflecting how these rules would be tuned in a real SOC deployment.

## Author

**Hadi Marabe** -- Cybersecurity Engineering, George Mason University (2028)

## References

- [SigmaHQ Official Repository](https://github.com/SigmaHQ/sigma)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [Sigma Specification](https://sigmahq.io/docs/basics/rules.html)
- [Sysmon Configuration Reference](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
