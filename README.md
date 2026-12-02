# Custom Sigma Detection Rules

A collection of custom [Sigma](https://github.com/SigmaHQ/sigma) detection rules mapped to the MITRE ATT&CK framework. Each rule is vendor-neutral and can be converted to Splunk, Elastic, Microsoft Sentinel, and other SIEM query formats.

## What is Sigma?

Sigma is an open, generic signature format for SIEM systems. Think of it as "Snort rules for logs" -- you write detection logic once in YAML, and tools like `sigma-cli` convert it to your SIEM's native query language.

## MITRE ATT&CK Coverage

| Rule | Technique | ID | Tactic | Log Source |
|------|-----------|-----|--------|------------|
| LSASS Memory Access | OS Credential Dumping: LSASS Memory | T1003.001 | Credential Access | Sysmon (ProcessAccess) |
| Credential Dumping via Registry | OS Credential Dumping | T1003 | Credential Access | Windows Security |
| Suspicious PowerShell Execution | Command and Scripting Interpreter: PowerShell | T1059.001 | Execution | PowerShell ScriptBlock |
| PsExec Lateral Movement | Remote Services: SMB/Windows Admin Shares | T1021.002 | Lateral Movement | Sysmon (PipeCreated) |
| Scheduled Task Persistence | Scheduled Task/Job: Scheduled Task | T1053.005 | Persistence | Windows Security |
| Registry Run Key Persistence | Boot or Logon Autostart: Registry Run Keys | T1547.001 | Persistence | Sysmon (RegistryEvent) |
| Security Log Clearing | Indicator Removal: Clear Windows Event Logs | T1070.001 | Defense Evasion | Windows Security |
| C2 Beaconing Detection | (Behavioral) | -- | Command and Control | Proxy/Firewall |
| *TBD* | *Your choice* | -- | -- | -- |
| *TBD* | *Your choice* | -- | -- | -- |

## Repository Structure

```
sigma-detection-rules/
├── rules/
│   ├── credential_access/    # T1003, T1003.001
│   ├── execution/            # T1059.001
│   ├── lateral_movement/     # T1021.002
│   ├── persistence/          # T1053.005, T1547.001
│   ├── defense_evasion/      # T1070.001
│   └── command_and_control/  # C2 beaconing
├── conversions/              # Rules converted to Splunk/Elastic format
├── tests/                    # Validation scripts
└── README.md
```

## Tools Used

- [sigma-cli](https://github.com/SigmaHQ/sigma-cli) -- Rule validation and SIEM conversion
- [pySigma](https://github.com/SigmaHQ/pySigma) -- Python SDK for Sigma rule processing

## How to Use

### Validate rules
```bash
sigma check rules/
```

### Convert a rule to Splunk
```bash
sigma convert -t splunk rules/credential_access/lsass_memory_access.yml
```

### Convert a rule to Elastic
```bash
sigma convert -t elasticsearch rules/credential_access/lsass_memory_access.yml
```

## Author

**Hadi Marabe** -- Cybersecurity Engineering, George Mason University (2028)

## References

- [SigmaHQ Official Repository](https://github.com/SigmaHQ/sigma)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [Sigma Specification](https://sigmahq.io/docs/basics/rules.html)
