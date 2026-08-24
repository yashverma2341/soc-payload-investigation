# SOC Payload Investigation & Detection Pipeline

A Linux-based SOC detection and investigation project using Wazuh, Auditd, and a custom Bash investigation framework.

## Overview

This project demonstrates an end-to-end SOC workflow for detecting and investigating a suspicious payload execution chain on a Linux endpoint.

The pipeline correlates:

1. Payload download
2. File permission modification
3. Payload execution from `/tmp`
4. Process identification
5. File enrichment
6. Static payload analysis
7. IOC extraction
8. Threat intelligence enrichment
9. MITRE ATT&CK mapping
10. Risk assessment
11. Automated JSON incident case-file generation

The project is designed as a controlled defensive security lab using intentionally benign test payloads.

## Architecture

The system uses Auditd for endpoint process telemetry and Wazuh for log collection, detection, and correlation.

The main components are:

- Linux endpoint
- Auditd
- Wazuh Agent
- Wazuh Manager
- Custom Wazuh rules
- SOC investigation script
- IOC extraction
- VirusTotal enrichment
- MITRE ATT&CK mapping
- JSON incident case files

Detailed architecture documentation is available in:

`docs/architecture.md`

## Detection Chain

```text
Payload Download
       |
       v
Permission Modification
       |
       v
Payload Execution
       |
       v
Auditd
       |
       v
Wazuh
       |
       v
Custom Detection Rules
       |
       v
Correlation Rule
       |
       v
SOC Investigation Script
       |
       v
Evidence Collection
       |
       v
Risk Assessment
       |
       v
JSON Incident Case File
```

## Custom Detection Rules

| Rule ID | Level | Detection |
|---|---:|---|
| 100002 | 10 | Suspicious process execution from `/tmp` |
| 100003 | 12 | Suspicious Bash execution from `/tmp` |
| 100004 | 10 | `chmod` activity from `/tmp` |
| 100005 | 8 | `curl` download activity from `/tmp` |
| 100006 | 14 | Correlated suspicious payload execution |

The primary correlation chain is:

```text
100005 - Download
      |
      v
100004 - Permission Change
      |
      v
100003 - Execution
      |
      v
100006 - Correlation
      |
      v
HIGH SEVERITY ALERT
```

## Investigation Capabilities

The investigation script collects and correlates:

- Payload filename
- Download source
- Download timestamp
- Permission-change timestamp
- Execution timestamp
- PID and PPID
- Executable
- Command
- Working directory
- Parent-process status
- File metadata
- SHA-256 hash
- Static payload indicators
- IP addresses
- URLs
- Domains
- Threat intelligence
- MITRE ATT&CK techniques
- Risk score

The resulting evidence is stored as a structured JSON incident case file under:

`/var/log/soc-investigations/`

## MITRE ATT&CK Coverage

The current detection scenario maps observed behavior to:

- T1105 - Ingress Tool Transfer
- T1222.002 - File and Directory Permissions Modification
- T1059.004 - Command and Scripting Interpreter: Unix Shell

## Risk Assessment

The investigation assigns a behavioral risk score based on the evidence collected.

Current classification:

```text
0-2   LOW
3-5   MEDIUM
6-8   HIGH
9+    CRITICAL
```

The current controlled scenario produces:

```text
Behavioral Severity: HIGH
Risk Score: 7
Final Risk: HIGH
```

The final assessment is included in the JSON incident case file.

## Incident Case Files

Each investigation generates a unique incident ID and a structured JSON case file.

Case files are stored locally under:

`/var/log/soc-investigations/`

The case file contains:

- Incident information
- Host information
- Payload information
- Investigation timeline
- Process information
- Parent-process information
- MITRE ATT&CK techniques
- Risk scoring
- Indicators of compromise
- Threat-intelligence results

## Project Structure

```text
soc-payload-investigation/
├── .gitignore
├── LICENSE
├── README.md
├── local_rules.xml
├── soc-payload-investigate.sh
├── config/
│   ├── audit.rules
│   └── wazuh-rules-install.md
└── docs/
    └── architecture.md
```

## Example Investigation

The controlled test scenario demonstrates the following execution chain:

```text
curl download
      |
      v
/tmp/scenario-b-downloaded.sh
      |
      v
chmod +x
      |
      v
bash execution
      |
      v
Auditd telemetry
      |
      v
Wazuh detection
      |
      v
Correlation alert
      |
      v
SOC investigation
```

The investigation produces evidence including:

- Payload hash
- Process information
- Execution timeline
- File metadata
- IOCs
- MITRE ATT&CK techniques
- Threat-intelligence status
- Risk assessment

## Security Considerations

The payloads used in this project are intentionally benign and are designed for a controlled security laboratory environment.

The investigation performs static payload analysis without executing the captured payload during analysis.

Threat intelligence is treated as an additional enrichment source and does not independently determine the final incident severity.

## Technologies

- Linux
- Bash
- Wazuh
- Auditd
- jq
- SSH
- VirusTotal API
- MITRE ATT&CK

## Project Goal

The goal of this project is to demonstrate practical SOC capabilities including:

- Endpoint telemetry analysis
- Detection engineering
- Event correlation
- Process investigation
- File analysis
- IOC extraction
- Threat intelligence enrichment
- MITRE ATT&CK mapping
- Risk assessment
- Incident documentation

The project demonstrates how raw endpoint telemetry can be transformed into structured security evidence and an actionable incident case file.
