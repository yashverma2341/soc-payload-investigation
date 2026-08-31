# Python Rewrite: SOC Payload Investigation Pipeline

This branch rewrites the original bash investigation script (`main` branch) as a modular Python pipeline. The detection logic, correlation chain, and risk model are unchanged — the goal was fixing real fragility in the original implementation and building a foundation for automation (Wazuh active-response, SOAR handoff).

## Why rewrite it

A code review of the original bash script surfaced a few real issues:

- **Log-noise false correlation.** The original correlation logic grabbed the *most recent* chmod/execution alert as a match. On a live system, unrelated chmod events (e.g. Ubuntu's `update-notifier`) can land in `/tmp` and get mismatched to the wrong investigation. The rewrite matches on filename + PPID together, so unrelated events are correctly excluded.
- **Fragile positional argument parsing.** The bash script assumed the download URL always sat at a fixed argument index (`a3`). Replaying the same attack chain with a slightly different `curl` invocation put the URL at `a4` instead — silently breaking a hardcoded-index approach. The rewrite finds the URL by pattern (starts with `http`) instead of position.
- **Hardcoded config.** Endpoint IP, SSH user, and the VirusTotal API key were hardcoded in the script. Now loaded from a gitignored `.env` file (see `.env.example` for the required variables).
- **No error handling on network/SSH calls.** A failed SSH connection or VirusTotal timeout previously produced silent empty variables that propagated into the final report as if they were real findings. The rewrite raises/returns explicit error states instead.

## Architecture

- alerts.py -> reads and filters Wazuh's alerts.json
- parser.py -> extracts structured fields from a download alert
- correlate.py -> matches chmod + execution events to a download (by filename + PPID)
- remote.py -> SSH (via paramiko) into the victim endpoint for hash/type/content
- scoring.py -> static payload scanning, risk scoring, MITRE ATT&CK mapping
- threat_intel.py -> VirusTotal hash lookup
- main.py -> orchestrates the above into one JSON incident case file


## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # then fill in real values
```

## Usage

```bash
python3 src/main.py
```

Produces a structured JSON case file under `/var/log/soc-investigations/`.

## What's next

- Trigger this automatically via Wazuh active-response instead of running it manually
- Hand off the generated case file to TheHive / Shuffle for SOAR-driven response
- Express detection logic as Sigma rules with CI validation

## Active-response setup (automatic triggering)

The investigation pipeline runs automatically when rule 100006 fires, via Wazuh active-response.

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
   (Python env, SSH keys, alerts.json access) only exists on the manager.
3. Restart: `sudo systemctl restart wazuh-manager`

Known limitation: a short delay (2s) is built into the wrapper before running the
investigation, to avoid a race condition where alerts.json hasn't been flushed to disk
yet when active-response fires. A more robust fix would be retrying the correlation
lookup instead of a fixed sleep.
