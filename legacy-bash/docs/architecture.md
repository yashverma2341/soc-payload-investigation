# SOC Payload Investigation & Detection Pipeline

## 1. Overview

This project implements a Linux-based SOC detection and investigation pipeline using Wazuh and Auditd.

The system detects and investigates a suspicious payload execution chain involving:

1. Payload download
2. File permission modification
3. Payload execution from `/tmp`
4. Process identification
5. IOC extraction
6. Threat intelligence enrichment
7. Risk assessment
8. Automated incident case-file generation

The objective is to demonstrate an end-to-end SOC investigation workflow using endpoint telemetry.

## 2. Architecture

                         SOC ANALYST
                              |
                              v
                +---------------------------+
                | Investigation Script      |
                | soc-payload-              |
                | investigate.sh             |
                +-------------+-------------+
                              |
                +-------------+-------------+
                |                           |
                v                           v
       +----------------+          +----------------+
       | Wazuh Alerts   |          | Linux Endpoint |
       | alerts.json    |          | 192.168.64.6   |
       +--------+-------+          +--------+-------+
                |                           |
                v                           v
       +----------------+          +----------------+
       | Wazuh Manager  |<---------| Auditd         |
       | Detection      |          | Process Events |
       +--------+-------+          +----------------+
                |
                v
       +----------------+
       | Custom Rules   |
       | 100003-100006  |
       +--------+-------+
                |
                v
       +----------------+
       | Correlation    |
       | Detection      |
       +--------+-------+
                |
                v
       +----------------+
       | JSON Case File |
       +----------------+


Detection Flow

Payload Download
       |
       v
Permission Change
       |
       v
Payload Execution
       |
       v
Auditd
       |
       v
Wazuh Agent
       |
       v
Wazuh Manager
       |
       v
Custom Detection Rules
       |
       v
Correlation Alert
       |
       v
Investigation Script
       |
       v
IOC + Process + File Analysis
       |
       v
Risk Assessment
       |
       v
JSON Incident Case

## 3. Detection Layer

The detection pipeline uses Auditd telemetry collected from the Linux endpoint and processed by Wazuh.

### Auditd

Auditd monitors process execution through the `execve` system call:

-a always,exit -F arch=b64 -S execve -F key=process_execution

This provides execution evidence including:

-PID
-PPID
-Executable
-Command arguments
-Current working directory
-User
-Execution status

### Wazuh Custom Rules

The project uses the following custom rules:

| Rule ID | Level | Detection                               |
| ------- | ----- | --------------------------------------- |
| 100003  |    12 | Suspicious Bash execution from `/tmp`   |
| 100004  |    10 | `chmod` activity from `/tmp`            |
| 100005  |     8 | `curl` download activity from `/tmp`    |
| 100006  |    14 | Correlated suspicious payload execution |

The detection chain is:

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


## 4. Investigation Workflow

Once Wazuh generates the correlated alert, the investigation script performs automated evidence collection.

### Investigation Sequence

Wazuh Alert
    |
    v
Identify Payload
    |
    v
Locate Download Event
    |
    v
Locate Permission Change
    |
    v
Locate Execution Event
    |
    v
Extract PID / PPID
    |
    v
File Enrichment
    |
    v
Process Investigation
    |
    v
Static Payload Analysis
    |
    v
IOC Extraction
    |
    v
Threat Intelligence
    |
    v
Risk Scoring
    |
    v
JSON Case File

### Evidence Collected

The investigation collects:

-Payload filename
-SHA-256 hash
-Download source
-Download timestamp
-Permission-change timestamp
-Execution timestamp
-PID and PPID
-Executable
-Command
-Working directory
-Parent-process status
-MITRE ATT&CK techniques
-IP addresses
-URLs
-Domains
-Threat-intelligence results
-Risk score

The resulting evidence is stored as a structured JSON incident case file under:

/var/log/soc-investigations/

## 5. Process Attribution

The investigation uses Auditd execution telemetry to identify the process and its historical parent process.

Example:

PID  : 7328
PPID : 3290
Executable : /usr/bin/bash
Command : ./scenario-b-downloaded.sh
CWD : /tmp

The PPID represents the parent process recorded at the time of execution.

The investigation script also checks the current process table to determine whether that parent process still exists.

### Parent Process States

Historical PPID exists
        |
        v
Check current process table
        |
        +----> Process found
        |         |
        |         v
        |      RUNNING
        |
        +----> Process not found
                  |
                  v
              NOT_RUNNING

NOT_RUNNING does not mean that the PPID was missing. It means that Auditd recorded the historical PPID, but the parent process no longer exists when the investigation is performed.

## 6. File Enrichment

The investigation enriches the detected payload using endpoint-side file information.

Collected evidence includes:

- File path
- File type
- File permissions
- File owner
- File size
- SHA-256 hash

Example:

File:
 /tmp/scenario-b-downloaded.sh

SHA-256:
 e8e182a504f0613afe5f8d5d12725d91a54abd856fd4ce3a5f090f14dc2ed860

Type:
 Bourne-Again shell script, ASCII text executable

Permissions:
 -rwxrwxr-x

Owner:
 yash_v

Size:
 110 bytes

File enrichment provides additional evidence about the payload and allows the investigation to uniquely identify the captured file using its SHA-256 hash.

## 7. Static Payload Analysis

The investigation performs static analysis of the captured payload without executing it.

The analysis identifies:

- Shell type
- Suspicious command indicators
- Network indicators
- URLs
- IP addresses
- Persistence indicators

Example payload:

#!/bin/bash
echo "SOC Scenario B test"
echo "TEST_IP=192.0.2.10"
echo "TEST_URL=http://example.test/download"

Analysis result:

Shell:
Bash detected

Suspicious command indicators:
None detected

Network indicators:
URLs detected: 1
IP addresses detected: 1

Persistence indicators:
None detected

Static analysis is performed on the captured file contents and does not execute the payload.

## 8. IOC Extraction

The investigation extracts indicators of compromise from the captured payload.

The following IOC types are collected:

- SHA-256 hash
- IPv4 addresses
- URLs
- Domains

Example:

SHA-256:
e8e182a504f0613afe5f8d5d12725d91a54abd856fd4ce3a5f090f14dc2ed860

IP:
192.0.2.10

URL:
http://example.test/download

Domain:
example.test

The extracted IOCs are included in the final JSON incident case file for further investigation and threat-intelligence enrichment.

## 9. Threat Intelligence

The investigation optionally enriches the payload SHA-256 hash using VirusTotal.

The integration uses the environment variable:

VT_API_KEY

The threat-intelligence module can return the following states:

NOT CONFIGURED
UNKNOWN
FOUND

NOT CONFIGURED indicates that the VirusTotal API key is not available.

UNKNOWN indicates that the hash was queried but no matching threat-intelligence result was returned.

FOUND indicates that a matching VirusTotal result was returned for the submitted hash.

Threat-intelligence results are stored in the final JSON incident case file as enrichment data.

Threat intelligence is used as an additional investigation source and does not independently determine the final incident severity.

## 10. MITRE ATT&CK Mapping

The investigation maps observed behaviors to relevant MITRE ATT&CK techniques.

T1105 - Ingress Tool Transfer

Evidence:
curl downloaded the payload.


T1222.002 - File and Directory Permissions Modification

Evidence:
chmod +x was used to modify the payload permissions.


T1059.004 - Command and Scripting Interpreter: Unix Shell

Evidence:
The payload was executed using /usr/bin/bash.

Command:
./scenario-b-downloaded.sh


Observed Attack Chain:

T1105
  |
  v
Payload Transfer
  |
  v
T1222.002
  |
  v
Permission Modification
  |
  v
T1059.004
  |
  v
Unix Shell Execution


The mapped techniques are included in the final JSON incident case file as part of the investigation evidence.

## 11. Risk Assessment

The investigation assigns a risk score based on the observed behavior and evidence collected during the investigation.

The current scenario produces the following assessment:

Behavioral Severity:
HIGH

Risk Score:
7

Final Risk:
HIGH

Risk classification:

0-2   LOW
3-5   MEDIUM
6-8   HIGH
9+    CRITICAL

The risk assessment considers behavioral evidence such as payload download, permission modification, and execution from the /tmp directory.

The final risk level is included in the JSON incident case file.


## 12. Case Management

Each investigation generates a unique incident ID and a structured JSON case file.

Example incident ID:

INC-YYYYMMDD-HHMMSS

The final case file is stored under:

/var/log/soc-investigations/

The JSON case file contains:

- Incident ID
- Severity
- Investigation status
- Host information
- Payload information
- Investigation timeline
- Process information
- Parent-process information
- MITRE ATT&CK techniques
- Risk score
- Indicators of compromise
- Threat-intelligence results

The case file provides a structured record of the investigation and preserves the collected evidence for incident review and further analysis.

## 13. End-to-End Detection Flow

The complete detection and investigation workflow operates as follows:

Payload Download
       |
       v
File Stored in /tmp
       |
       v
Permission Modification
       |
       v
Payload Execution
       |
       v
Auditd Process Telemetry
       |
       v
Wazuh Agent
       |
       v
Wazuh Manager
       |
       v
Custom Detection Rules
       |
       v
Correlation Rule 100006
       |
       v
High-Severity Alert
       |
       v
SOC Investigation Script
       |
       +-------------------+
       |                   |
       v                   v
File Enrichment     Process Investigation
       |                   |
       +---------+---------+
                 |
                 v
        Static Payload Analysis
                 |
                 v
           IOC Extraction
                 |
                 v
       Threat Intelligence
                 |
                 v
          MITRE ATT&CK
                 |
                 v
          Risk Assessment
                 |
                 v
        JSON Incident Case
                 |
                 v
             SOC Analyst

The pipeline provides an end-to-end workflow from endpoint detection through investigation, enrichment, risk assessment, and structured incident documentation.

## 14. Security Value

This project demonstrates an end-to-end SOC detection and investigation workflow rather than relying on a single detection rule.

The project demonstrates the ability to:

- Collect endpoint security telemetry
- Create custom Wazuh detection rules
- Correlate multiple security events
- Investigate process execution
- Identify historical process relationships
- Perform file enrichment
- Perform static payload analysis
- Extract indicators of compromise
- Enrich evidence using threat intelligence
- Map observed behavior to MITRE ATT&CK
- Assign a risk level
- Generate structured JSON incident case files

The architecture demonstrates how endpoint telemetry can be transformed into actionable security evidence for SOC investigation and incident response.

The project is designed as a controlled defensive security lab using intentionally benign test payloads.

