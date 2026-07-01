# SOC Log Analyzer & Threat Detection Tool

A lightweight, dependency-free Python tool that parses Linux syslog (`auth.log`-style) and Windows Event Log CSV exports, runs a library of **MITRE ATT&CK-mapped detection rules**, and generates a dark-themed, standalone HTML threat report.

Built as a cybersecurity portfolio project by **Carla Butler** — CompTIA Security+ | CySA+ (in progress) — [CMB Enterprise Group LLC](https://carlabee.com).

![Severity badges](https://img.shields.io/badge/Critical-13-f85149) ![High](https://img.shields.io/badge/High-4-f0883e) ![Medium](https://img.shields.io/badge/Medium-1-d4a017) ![Low](https://img.shields.io/badge/Low-2-58a6ff)

## Why this project

Security Operations Centers triage huge volumes of log data every day. This tool demonstrates the core SOC analyst workflow end-to-end: parsing raw log formats, applying detection logic grounded in a real threat framework (MITRE ATT&CK), and communicating findings in a report a stakeholder can actually read.

## Features

- **Zero external dependencies** — pure Python 3 standard library (`csv`, `re`, `argparse`, `datetime`).
- **Dual log format support**
  - Linux syslog / `auth.log` (SSH, sudo, cron, useradd, usermod, auditd, rsyslog)
  - Windows Event Log CSV exports (Security, PowerShell Operational, System channels)
- **13 detection rules mapped to MITRE ATT&CK v14**, including:
  - SSH / RDP brute force and password spraying
  - Successful login following failed attempts (credential compromise indicator)
  - Sudo privilege escalation and privileged group membership changes
  - New local/domain account creation
  - Encoded / obfuscated PowerShell execution
  - Scheduled task creation
  - LOLBin abuse (`certutil`, `mshta`, `regsvr32`)
  - Windows/Linux audit log clearing
  - Security tool tampering (Defender, auditd stopped)
  - Possible C2 payload retrieval (pipe-to-shell patterns)
- **Severity scoring** (Critical / High / Medium / Low) based on technique impact and behavior confidence.
- **Dark-themed HTML report** with severity-coded findings, MITRE technique IDs + tactics, evidence snippets, and scan metadata — no server or browser dependency required to view.

## MITRE ATT&CK Coverage

| Technique ID | Name | Tactic |
|---|---|---|
| T1110.001 | Brute Force: Password Guessing | Credential Access |
| T1110.003 | Brute Force: Password Spraying | Credential Access |
| T1078 | Valid Accounts | Defense Evasion / Persistence |
| T1548.003 | Abuse Elevation Control: Sudo | Privilege Escalation |
| T1136.001 | Create Account: Local Account | Persistence |
| T1098 | Account Manipulation | Persistence |
| T1059.001 | Command and Scripting Interpreter: PowerShell | Execution |
| T1053.005 | Scheduled Task/Job | Execution / Persistence |
| T1218 | System Binary Proxy Execution (LOLBin) | Defense Evasion |
| T1070.001 | Indicator Removal: Clear Event Logs | Defense Evasion |
| T1562.001 | Impair Defenses: Disable Security Tools | Defense Evasion |
| T1071.001 | Application Layer Protocol (C2) | Command and Control |

## Quick Start

```bash
git clone https://github.com/CarlaBeeTech/soc-log-analyzer.git
cd soc-log-analyzer

# Run against the bundled sample logs (Linux + Windows, with injected IOCs)
python3 analyzer.py --sample -o sample_report.html

# Run against your own logs
python3 analyzer.py /path/to/auth.log /path/to/events.csv -o report.html
```

Open the generated `.html` file in any browser — no server required.

### Sample output

```
[+] Parsed 54 log lines/events from 2 file(s)
[+] 20 findings: 13 Critical, 4 High, 1 Medium, 2 Low
[+] Report written to sample_report.html
```

## Windows CSV format

The tool expects a CSV export with these columns (matches a standard `Get-WinEvent | Export-Csv` shape):

```
TimeCreated, EventID, LevelDisplayName, ProviderName, Message, AccountName, SourceIP, ComputerName
```

## Project structure

```
soc-log-analyzer/
├── analyzer.py              # Detection engine + HTML report generator
├── sample_logs/
│   ├── linux_auth.log       # Sample Linux syslog with injected IOCs
│   └── windows_events.csv   # Sample Windows Event Log export with injected IOCs
├── sample_report.html       # Pre-generated report from the sample logs
├── requirements.txt         # Empty — stdlib only
└── README.md
```

## Roadmap

- [ ] Add Sysmon (Event ID 1/3/11) process and network correlation
- [ ] Add JSON/STIX export for SOAR ingestion
- [ ] Add configurable detection thresholds via YAML rule file
- [ ] Add Splunk-style SPL query equivalents alongside each finding

## Author

**Carla Butler (Carla Bee)** — CMB Enterprise Group LLC
Cybersecurity career transition project | Security+ CE, CySA+ (in progress) | Per Scholas Cybersecurity with AI Tools cohort (Aug 2026)
[carlabee.com](https://carlabee.com) · info@carlabee.com

## License

MIT — free to use, fork, and adapt for your own portfolio or SOC training purposes.
