# SOC Payload Investigation & Detection Pipeline

An end-to-end SOC detection, correlation, and automated investigation pipeline built on Wazuh and Auditd — evolved from a bash proof-of-concept into a modular, automatically-triggered Python system.

## Project evolution

This repo shows the project growing in three stages, each preserved in the history:

1. **Bash MVP** (`legacy-bash/`) — the original working detection + investigation script.
2. **Python rewrite** (`src/`) — a modular rewrite fixing real bugs found in the bash version (see below), with proper error handling and testable components.
3. **Automated triggering** — the Python pipeline now runs automatically via Wazuh active-response the instant a correlation alert fires, with zero manual steps.

## Overview

The pipeline detects and investigates a suspicious payload execution chain on a Linux endpoint:

1. Payload download (`curl` from `/tmp`)
2. File permission change (`chmod +x`)
3. Payload execution
4. Correlation across all three (by filename + parent process ID)
5. Remote enrichment (SHA-256 hash, file type, content) via SSH
6. Static payload analysis + IOC extraction
7. VirusTotal threat intelligence lookup
8. MITRE ATT&CK mapping
9. Risk scoring
10. Structured JSON incident case file — generated automatically, no manual steps

## Architecture

- `soc-server` — Wazuh manager, indexer, dashboard; runs the Python investigation pipeline
- `yash_v` — Wazuh agent; where the payload is downloaded and executed
alerts.py -> reads and filters Wazuh's alerts.json
parser.py -> extracts structured fields from a download alert
correlate.py -> matches chmod + execution events to a download (by filename + PPID)
remote.py -> SSH (via paramiko) into the victim endpoint for hash/type/content
scoring.py -> static payload scanning, risk scoring, MITRE ATT&CK mapping
threat_intel.py -> VirusTotal hash lookup
main.py -> orchestrates the above into one JSON incident case file
active_response_wrapper.py -> Wazuh active-response entrypoint; triggers main.py automatically

## Custom Detection Rules

| Rule ID | Level | Detection |
|---|---:|---|
| 100003 | 12 | Suspicious Bash execution from `/tmp` |
| 100004 | 10 | `chmod` activity from `/tmp` |
| 100005 | 8 | `curl` download activity from `/tmp` |
| 100006 | 14 | Correlated suspicious payload execution |

## Why the Python rewrite

A review of the original bash script surfaced real issues, fixed in the rewrite:

- **Log-noise false correlation.** The bash version matched the *most recent* chmod/execution alert. On a live system, unrelated chmod events (e.g. Ubuntu's `update-notifier`) can land in `/tmp` and get mismatched to the wrong investigation. The rewrite matches on filename + PPID together.
- **Fragile positional argument parsing.** The bash script assumed the download URL always sat at a fixed argument index (`a3`). Replaying the same attack chain with a slightly different `curl` invocation put the URL at `a4` instead. The rewrite finds the URL by pattern, not position.
- **Hardcoded config.** Endpoint IP, SSH user, and the VirusTotal API key were hardcoded. Now loaded from a gitignored `.env` file (see `.env.example`).
- **No error handling on network/SSH calls.** Failures previously produced silent empty variables that propagated into the report as if they were real findings. The rewrite returns explicit error states.

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # then fill in real values
```

## Usage

Manual run:
```bash
python3 src/main.py
```

Automatic (recommended): see **Active-response setup** below — the pipeline runs itself when rule 100006 fires.

Produces a structured JSON case file under `/var/log/soc-investigations/`.

## Active-response setup (automatic triggering)

1. Copy `src/active_response_wrapper.py` to `/var/ossec/active-response/bin/soc-investigate.py`
   (owned `root:wazuh`, permissions `750`)
2. Add to `/var/ossec/etc/ossec.conf`:
```xml
   <command>
     <name>soc-investigate</name>
     <executable>soc-investigate.py</executable>
     <timeout_allowed>no</timeout_allowed>
   </command>
   <active-response>
     <command>soc-investigate</command>
     <location>server</location>
     <rules_id>100006</rules_id>
   </active-response>
```
   Note: `<location>server</location>` is required — `local` routes the command to the
   *alerting agent* rather than the manager, which silently fails since the pipeline
   (Python env, SSH keys, alerts.json access) only exists on the manager. This took a full
   debugging session (strace on wazuh-analysisd, socket inspection, log correlation) to
   track down — documented as a good example of systematic debugging under `docs/` (legacy).
3. Restart: `sudo systemctl restart wazuh-manager`

**Known limitation:** a short delay (2s) is built into the wrapper before running the
investigation, to avoid a race condition where `alerts.json` hasn't flushed to disk yet
when active-response fires. A more robust fix would retry the correlation lookup instead
of a fixed sleep.

## MITRE ATT&CK Coverage

- T1105 - Ingress Tool Transfer
- T1222.002 - File and Directory Permissions Modification
- T1059.004 - Command and Scripting Interpreter: Unix Shell

## Risk Assessment

```text
0-2   LOW
3-5   MEDIUM
6-8   HIGH
9+    CRITICAL
```

## Security Considerations

Test payloads are intentionally benign, built for a controlled lab. Static analysis never executes the captured payload during investigation. Threat intelligence is an enrichment signal, not a sole determinant of severity.

## Project Structure

```text
soc-payload-investigation/
├── src/                          # Python pipeline (current)
│   ├── alerts.py
│   ├── parser.py
│   ├── correlate.py
│   ├── remote.py
│   ├── scoring.py
│   ├── threat_intel.py
│   ├── main.py
│   └── active_response_wrapper.py
├── legacy-bash/                  # Original bash MVP
│   ├── soc-payload-investigate.sh
│   ├── local_rules.xml
│   ├── config/
│   ├── docs/
│   └── examples/
├── requirements.txt
├── .env.example
└── README.md
```

## What's next

- SOAR handoff: feed case files into TheHive / Shuffle for automated response
- Express detection logic as Sigma rules with CI validation
- Retry-based correlation lookup instead of fixed sleep (see Known limitation above)

## Technologies

Linux, Python, Bash, Wazuh, Auditd, paramiko, requests, VirusTotal API, MITRE ATT&CK
