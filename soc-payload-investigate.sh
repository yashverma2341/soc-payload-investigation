#!/bin/bash

ALERTS="/var/ossec/logs/alerts/alerts.json"

ENDPOINT="192.168.64.6"
REMOTE_USER="yash_v"
INCIDENT_ID="INC-$(date +%Y%m%d-%H%M%S)"
REPORT_FILE="/var/log/soc-investigations/${INCIDENT_ID}.txt"

echo "==================================================="
echo "          SOC PAYLOAD INVESTIGATION"
echo "==================================================="
echo

# Find the latest download alert
DOWNLOAD=$(sudo grep '"id":"100005"' "$ALERTS" | tail -1)

if [ -z "$DOWNLOAD" ]; then
    echo "[!] No payload download detected."
    exit 0
fi

exec > >(tee "$REPORT_FILE") 2>&1

# Extract information from the download alert
FILE=$(echo "$DOWNLOAD" | jq -r '.data.audit.execve.a2')
PARENT_PID=$(echo "$DOWNLOAD" | jq -r '.data.audit.ppid')
DOWNLOAD_TIME=$(echo "$DOWNLOAD" | jq -r '.timestamp')
DOWNLOAD_EPOCH=$(date -d "$DOWNLOAD_TIME" +%s)
SOURCE=$(echo "$DOWNLOAD" | jq -r '.data.audit.execve.a3')

echo "Payload       : $FILE"
echo "Parent PID    : $PARENT_PID"
echo "Download Time : $DOWNLOAD_TIME"
echo "Source        : $SOURCE"

echo
echo "---------------------------------------------------"
echo "[1] DOWNLOAD"
echo "---------------------------------------------------"

echo "$DOWNLOAD" | jq -r '[
    .timestamp,
    .data.audit.command,
    .data.audit.execve.a3
] | @tsv'

echo
echo "---------------------------------------------------"
echo "[2] PERMISSION CHANGE"
echo "---------------------------------------------------"

CHMOD_TIME=$(sudo grep '"id":"100004"' "$ALERTS" |
jq -r --arg file "$FILE" --arg ppid "$PARENT_PID" '
select(
    (.data.audit.execve.a2 | endswith($file))
    and
    (.data.audit.ppid == $ppid)
)
| [
    .timestamp,
    .data.audit.execve.a1,
    .data.audit.execve.a2
] | @tsv
'   | grep -F $'\t+x\t' | head -1 | cut -f1)

if [ -n "$CHMOD_TIME" ]; then
	CHMOD_EPOCH=$(date -d "$CHMOD_TIME" +%s)
	CHMOD_DELAY=$((CHMOD_EPOCH - DOWNLOAD_EPOCH))

	echo "Chmod +x		 : $CHMOD_TIME"
	echo "File		 : $FILE"
	echo "Time after download: $CHMOD_DELAY seconds"
	echo "			 : $((CHMOD_DELAY / 60)) minutes $((CHMOD_DELAY % 60)) seconds"
else
	echo "No matching chmod +x event detected"
fi

echo
echo "---------------------------------------------------"
echo "[3] EXECUTION"
echo "---------------------------------------------------"

EXEC_EVENT=$(sudo grep '"id":"100006"' "$ALERTS" |
jq -c --arg file "$FILE" '
select(
    (.data.audit.cwd == "/tmp")
    and
    (
        (.data.audit.execve.a1 // "") == ("./" + $file)
        or
        (.data.audit.file.name // "") == ("./" + $file)
    )
)' | tail -1)

if [ -n "$EXEC_EVENT" ]; then

    EXEC_TIME=$(echo "$EXEC_EVENT" | jq -r '.timestamp')

    EXEC_EPOCH=$(date -d "$EXEC_TIME" +%s)
    ELAPSED=$((EXEC_EPOCH - DOWNLOAD_EPOCH))

    EXEC_PID=$(echo "$EXEC_EVENT" | jq -r '.data.audit.pid')
    EXEC_PPID=$(echo "$EXEC_EVENT" | jq -r '.data.audit.ppid')
    EXEC_EXE=$(echo "$EXEC_EVENT" | jq -r '.data.audit.exe')
    EXEC_A0=$(echo "$EXEC_EVENT" | jq -r '.data.audit.execve.a0')
    EXEC_A1=$(echo "$EXEC_EVENT" | jq -r '.data.audit.execve.a1')
    EXEC_CWD=$(echo "$EXEC_EVENT" | jq -r '.data.audit.cwd')

    echo "Matched execution : $EXEC_TIME"
    echo "Time from download : $ELAPSED seconds"
    echo "                : $((ELAPSED / 60)) minutes $((ELAPSED % 60)) seconds"

else

    EXEC_TIME=""
    EXEC_PID=""
    EXEC_PPID=""
    EXEC_EXE=""
    EXEC_A0=""
    EXEC_A1=""
    EXEC_CWD=""

    echo "No matching execution detected."

fi

echo
echo "==================================================="
echo "          CORRELATION RESULT"
echo "==================================================="

CHMOD_COUNT=$(sudo grep '"id":"100004"' "$ALERTS" |
jq -r --arg file "$FILE" --arg ppid "$PARENT_PID" '
select(
    (.data.audit.execve.a2 | endswith($file))
    and
    (.data.audit.ppid == $ppid)
)
| .timestamp
' | wc -l)

EXEC_COUNT=$(sudo grep '"id":"100006"' "$ALERTS" |
jq -r --arg file "$FILE" --arg ppid "$PARENT_PID" '
select(
    (.data.audit.execve.a1 | contains($file))
    and
    (.data.audit.ppid == $ppid)
)
| .timestamp
' | wc -l)

if [ "$CHMOD_COUNT" -gt 0 ] && [ "$EXEC_COUNT" -gt 0 ]; then
    RESULT="SUSPICIOUS PAYLOAD EXECUTION"
    SEVERITY="HIGH"
    CHAIN="DOWNLOAD -> CHMOD -> EXECUTION"
else
    RESULT="INCOMPLETE CHAIN"
    SEVERITY="MEDIUM"
    CHAIN="INCOMPLETE"
fi

echo
echo "RESULT   : $RESULT"
echo "SEVERITY : $SEVERITY"
echo "CHAIN    : $CHAIN"

echo
echo "================================================="
echo "          [4] FILE ENRICHMENT"
echo "================================================="

REMOTE_FILE="/tmp/$FILE"

echo "ENDPOINT  : $ENDPOINT"
echo "File      : $REMOTE_FILE"

echo
echo "Collecting endpoint information..."

HASH=$(sudo -u "$REMOTE_USER" ssh -o BatchMode=yes "$REMOTE_USER@$ENDPOINT" \
    "sha256sum '$REMOTE_FILE'" | awk '{print $1}')

echo "SHA-256:"
echo "$HASH"

echo
echo "File type:"
sudo -u "$REMOTE_USER" ssh -o BatchMode=yes "$REMOTE_USER@$ENDPOINT" \
    "file '$REMOTE_FILE'"

echo
echo "Metadata:"
sudo -u "$REMOTE_USER" ssh -o BatchMode=yes "$REMOTE_USER@$ENDPOINT" \
    "stat -c '%A %U %G %s bytes' '$REMOTE_FILE'"

echo
echo "==================================================="
echo "          [5] PROCESS INFORMATION"
echo "==================================================="

echo "PID        : $EXEC_PID"
echo "PPID       : $EXEC_PPID"
echo "Executable : $EXEC_EXE"
echo "Command    : $EXEC_A1"
echo "CWD        : $EXEC_CWD"

echo
echo "==================================================="
echo "          [6] PARENT PROCESS"
echo "==================================================="

PARENT_INFO=""
PARENT_STATUS="UNKNOWN"

if [ -n "$EXEC_PPID" ]; then

    PARENT_INFO=$(ssh -o BatchMode=yes \
        "$REMOTE_USER@$ENDPOINT" \
        "ps -p $EXEC_PPID -o pid=,ppid=,user=,comm=,args=" 2>/dev/null)

    if [ -n "$PARENT_INFO" ]; then

        PARENT_STATUS="RUNNING"

        echo "Parent PID    : $EXEC_PPID"
        echo "Parent Process: $PARENT_INFO"
        echo "Status        : RUNNING"

    else

        PARENT_STATUS="NOT_RUNNING"

        echo "Parent PID    : $EXEC_PPID"
        echo "Parent Process: Terminated / not present at investigation time"
        echo "Status        : NOT_RUNNING"
        echo "Note          : Historical PPID was captured from Auditd, but the process is no longer active."

    fi

else

    PARENT_STATUS="NOT_APPLICABLE"

    echo "Parent PID    : NOT AVAILABLE"
    echo "Parent Process: NOT APPLICABLE"
    echo "Status        : NO EXECUTION EVIDENCE"

fi

echo
echo "==================================================="
echo "          [7] INCIDENT ASSESSMENT"
echo "==================================================="

echo
echo "Incident ID : $INCIDENT_ID"
echo "Severity    : $SEVERITY"
echo "Status      : $RESULT"

echo
echo "HOST"
echo "Endpoint    : $ENDPOINT"
echo "User        : $REMOTE_USER"

echo
echo "PAYLOAD"
echo "File        : $FILE"
echo "SHA-256     : $HASH"
echo "Source      : $SOURCE"

echo
echo "TIMELINE"
echo "Download    : $DOWNLOAD_TIME"
echo "Chmod +x    : $CHMOD_TIME"
echo "Execution   : $EXEC_TIME"
echo "Elapsed     : $ELAPSED seconds"

echo
echo "PROCESS"
echo "PID         : $EXEC_PID"
echo "PPID        : $EXEC_PPID"
echo "Executable  : $EXEC_EXE"
echo "Command     : $EXEC_A1"
echo "CWD         : $EXEC_CWD"

echo
echo "PARENT"
echo "PID         : $EXEC_PPID"

if [ -n "$PARENT_INFO" ]; then
    echo "Process     : $PARENT_INFO"
else
    echo "Process     : Terminated / not present at investigation time"
fi

echo "Status	  : $PARENT_STATUS"

echo
echo "ASSESSMENT"

if [ "$CHMOD_COUNT" -gt 0 ] && [ "$EXEC_COUNT" -gt 0 ]; then

    echo "High-confidence suspicious payload execution detected."
    echo "The payload was downloaded, made executable, and"
    echo "executed from the /tmp directory."

elif [ -n "$DOWNLOAD" ]; then

    echo "Payload download detected."
    echo "No matching permission modification or execution"
    echo "was observed for this payload."

fi

echo
echo "==================================================="
echo "          [8] MITRE ATT&CK MAPPING"
echo "==================================================="

if [ -n "$DOWNLOAD" ]; then
    echo
    echo "T1105 - Ingress Tool Transfer"
    echo "Evidence  : curl downloaded payload"
    echo "Source    : $SOURCE"
    echo "Payload   : $FILE"
fi

if [ -n "$CHMOD_TIME" ]; then
    echo
    echo "T1222.002 - File and Directory Permissions Modification"
    echo "Evidence  : chmod +x"
    echo "Target    : /tmp/$FILE"
fi

if [ -n "$EXEC_TIME" ] && [ -n "$EXEC_EXE" ]; then
    echo
    echo "T1059.004 - Command and Scripting Interpreter: Unix Shell"
    echo "Evidence  : $EXEC_EXE"
    echo "Command   : $EXEC_A1"
fi

echo
echo "==================================================="
echo "          [9] RECOMMENDED RESPONSE"
echo "==================================================="

if [ "$SEVERITY" = "HIGH" ]; then

echo
echo "1. CONTAIN"
echo "   Isolate endpoint $ENDPOINT if malicious activity is confirmed."

echo
echo "2. PRESERVE"
echo "   Preserve the payload and relevant Wazuh/audit logs."
echo "   SHA-256: $HASH"

echo
echo "3. INVESTIGATE"
echo "   Review the source: $SOURCE"
echo "   Review process PID: $EXEC_PID"
echo "   Review parent PID: $EXEC_PPID"
echo "   Review commands executed from /tmp."

echo
echo "4. ANALYZE"
echo "   Perform static analysis of the payload."
echo "   Check the SHA-256 against trusted threat-intelligence sources."

echo
echo "5. REMEDIATE"
echo "   Remove the payload after evidence preservation."
echo "   Review persistence mechanisms and related processes."
echo "   Rotate credentials if compromise is confirmed."

else

echo
    echo "1. INVESTIGATE"
    echo "   Review the available download, permission, and execution evidence."

    echo
    echo "2. PRESERVE"
    echo "   Preserve relevant Wazuh/audit logs and payload information."

    echo
    echo "3. MONITOR"
    echo "   Monitor the endpoint for additional suspicious activity."

    echo
    echo "4. ESCALATE"
    echo "   Escalate to further investigation if additional suspicious"
    echo "   behavior is identified."

fi

echo
echo "==================================================="

IOC_IPS=$(echo "$PAYLOAD_CONTENT" |
    grep -Eo '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' |
    sort -u)

IOC_URLS=$(echo "$PAYLOAD_CONTENT" |
    grep -Eo 'https?://[^"[:space:]\)]+' |
    sort -u)

IOC_DOMAINS=$(echo "$PAYLOAD_CONTENT" |
    grep -Eo '\b([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b' |
    sort -u)

echo
echo "==================================================="
echo "          [10] EVIDENCE SUMMARY"
echo "==================================================="

RISK_INDICATORS=0

if [ -n "$DOWNLOAD" ]; then
    DOWNLOAD_STATUS="YES"
    RISK_INDICATORS=$((RISK_INDICATORS + 1))
else
    DOWNLOAD_STATUS="NO"
fi

if [ -n "$CHMOD_TIME" ]; then
    CHMOD_STATUS="YES"
    RISK_INDICATORS=$((RISK_INDICATORS + 1))
else
    CHMOD_STATUS="NO"
fi

if [ -n "$EXEC_TIME" ]; then
    EXECUTION_STATUS="YES"
    RISK_INDICATORS=$((RISK_INDICATORS + 1))
else
    EXECUTION_STATUS="NO"
fi

if [ -n "$HASH" ]; then
    HASH_STATUS="PRESENT"
else
    HASH_STATUS="MISSING"
fi

if [ -n "$EXEC_PID" ]; then
    PROCESS_STATUS="CAPTURED"
else
    PROCESS_STATUS="NOT CAPTURED"
fi

echo
echo "Risk Indicators : $RISK_INDICATORS"
echo "Download        : $DOWNLOAD_STATUS"
echo "Permission      : $CHMOD_STATUS"
echo "Execution       : $EXECUTION_STATUS"

ATTACK_COUNT=0

if [ -n "$DOWNLOAD" ]; then
    ATTACK_COUNT=$((ATTACK_COUNT + 1))
fi

if [ -n "$CHMOD_TIME" ]; then
    ATTACK_COUNT=$((ATTACK_COUNT + 1))
fi

if [ -n "$EXEC_TIME" ]; then
    ATTACK_COUNT=$((ATTACK_COUNT + 1))
fi

echo
echo "ATT&CK          : $ATTACK_COUNT techniques"
echo "File Hash       : $HASH_STATUS"
echo "Process         : $PROCESS_STATUS"
echo "Parent Process  : $PARENT_STATUS"

echo
echo "Overall Risk    : $SEVERITY"

echo
echo "==================================================="
echo "          [10.5] THREAT INTELLIGENCE"
echo "==================================================="

VT_STATUS="UNKNOWN"
VT_MALICIOUS=0
VT_SUSPICIOUS=0
VT_HARMLESS=0
VT_UNDETECTED=0
VT_REPUTATION=0

if [ -n "$VT_API_KEY" ]; then

    VT_RESPONSE=$(curl -sS \
        --request GET \
        --url "https://www.virustotal.com/api/v3/files/$HASH" \
        --header "x-apikey: $VT_API_KEY")

    VT_ERROR=$(echo "$VT_RESPONSE" | jq -r '.error.code // empty')

    if [ "$VT_ERROR" = "NotFoundError" ]; then
        VT_STATUS="UNKNOWN"
        echo "Status       : UNKNOWN"
        echo "Reason       : Hash not found in VirusTotal"

    elif echo "$VT_RESPONSE" | jq -e '.data.attributes.last_analysis_stats' > /dev/null 2>&1; then

        VT_STATUS="FOUND"

        VT_MALICIOUS=$(echo "$VT_RESPONSE" |
            jq -r '.data.attributes.last_analysis_stats.malicious // 0')

        VT_SUSPICIOUS=$(echo "$VT_RESPONSE" |
            jq -r '.data.attributes.last_analysis_stats.suspicious // 0')

        VT_HARMLESS=$(echo "$VT_RESPONSE" |
            jq -r '.data.attributes.last_analysis_stats.harmless // 0')

        VT_UNDETECTED=$(echo "$VT_RESPONSE" |
            jq -r '.data.attributes.last_analysis_stats.undetected // 0')

        VT_REPUTATION=$(echo "$VT_RESPONSE" |
            jq -r '.data.attributes.reputation // 0')

        echo "Status       : FOUND"
        echo "Malicious    : $VT_MALICIOUS"
        echo "Suspicious   : $VT_SUSPICIOUS"
        echo "Harmless     : $VT_HARMLESS"
        echo "Undetected   : $VT_UNDETECTED"
        echo "Reputation   : $VT_REPUTATION"

    else

        VT_STATUS="ERROR"
        echo "Status       : ERROR"
        echo "Unable to parse VirusTotal response."

    fi

else

    VT_STATUS="NOT_CONFIGURED"
    echo "Status       : NOT CONFIGURED"
    echo "Reason       : VT_API_KEY is not set."

fi

echo
echo "==================================================="
echo "          [11] STATIC PAYLOAD ANALYSIS"
echo "==================================================="

PAYLOAD_CONTENT=$(sudo -u "$REMOTE_USER" ssh -o BatchMode=yes \
    "$REMOTE_USER@$ENDPOINT" \
    "cat '$REMOTE_FILE'")

echo
echo "File          : $FILE"
echo "Analysis      : STATIC ONLY"
echo "Execution     : NOT PERFORMED"

echo
echo "Shell:"
if echo "$PAYLOAD_CONTENT" | grep -q '^#!.*bash'; then
    echo "  Bash detected"
elif echo "$PAYLOAD_CONTENT" | grep -q '^#!.*sh'; then
    echo "  POSIX shell detected"
else
    echo "  Interpreter not identified"
fi

echo
echo "Suspicious command indicators:"

INDICATOR_COUNT=0

if echo "$PAYLOAD_CONTENT" | grep -Eq '\b(curl|wget)\b'; then
    echo "  [!] Network download command detected"
    INDICATOR_COUNT=$((INDICATOR_COUNT + 1))
fi

if echo "$PAYLOAD_CONTENT" | grep -Eq '\b(chmod|chown)\b'; then
    echo "  [!] Permission modification command detected"
    INDICATOR_COUNT=$((INDICATOR_COUNT + 1))
fi

if echo "$PAYLOAD_CONTENT" | grep -Eq '\b(sudo|su)\b'; then
    echo "  [!] Privilege-related command detected"
    INDICATOR_COUNT=$((INDICATOR_COUNT + 1))
fi

if echo "$PAYLOAD_CONTENT" | grep -Eq '\b(eval|exec)\b'; then
    echo "  [!] Dynamic command execution detected"
    INDICATOR_COUNT=$((INDICATOR_COUNT + 1))
fi

if echo "$PAYLOAD_CONTENT" | grep -Eq '\b(base64)\b'; then
    echo "  [!] Base64/encoding utility detected"
    INDICATOR_COUNT=$((INDICATOR_COUNT + 1))
fi

if echo "$PAYLOAD_CONTENT" | grep -Eq '\b(nc|netcat)\b'; then
    echo "  [!] Netcat detected"
    INDICATOR_COUNT=$((INDICATOR_COUNT + 1))
fi

echo
echo "Network indicators:"

URL_COUNT=$(echo "$PAYLOAD_CONTENT" | grep -Eo 'https?://[^"[:space:]]+' | wc -l)

IP_COUNT=$(echo "$PAYLOAD_CONTENT" | grep -Eo \
    '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' | wc -l)

echo "  URLs detected : $URL_COUNT"
echo "  IPs detected  : $IP_COUNT"

echo
echo "Persistence indicators:"

PERSISTENCE_COUNT=0

if echo "$PAYLOAD_CONTENT" | grep -Eq \
    '(/etc/cron|/etc/systemd|/etc/init|crontab|systemctl)'; then
    echo "  [!] Possible persistence mechanism detected"
    PERSISTENCE_COUNT=$((PERSISTENCE_COUNT + 1))
else
    echo "  None detected"
fi

echo
echo "Analysis summary:"
echo "  Suspicious indicators : $INDICATOR_COUNT"
echo "  URLs                  : $URL_COUNT"
echo "  IP addresses          : $IP_COUNT"
echo "  Persistence indicators: $PERSISTENCE_COUNT"

echo
echo "Payload content:"
echo "---------------------------------------------------"
echo "$PAYLOAD_CONTENT"
echo "---------------------------------------------------"

echo
echo "==================================================="
echo "          [12] RISK SCORING"
echo "==================================================="

RISK_SCORE=0

# Behavioral evidence
if [ -n "$DOWNLOAD" ]; then
    RISK_SCORE=$((RISK_SCORE + 1))
fi

if [ -n "$CHMOD_TIME" ]; then
    RISK_SCORE=$((RISK_SCORE + 1))
fi

if [ -n "$EXEC_TIME" ]; then
    RISK_SCORE=$((RISK_SCORE + 2))
fi

# Execution from /tmp
if [ "$EXEC_CWD" = "/tmp" ]; then
    RISK_SCORE=$((RISK_SCORE + 1))
fi

# Static analysis
if [ "$INDICATOR_COUNT" -gt 0 ]; then
    RISK_SCORE=$((RISK_SCORE + 2))
fi

# Network indicators
if [ "$URL_COUNT" -gt 0 ] || [ "$IP_COUNT" -gt 0 ]; then
    RISK_SCORE=$((RISK_SCORE + 2))
fi

# Persistence
if [ "$PERSISTENCE_COUNT" -gt 0 ]; then
    RISK_SCORE=$((RISK_SCORE + 3))
fi

# Threat intelligence
if [ "$VT_MALICIOUS" -gt 0 ]; then
    RISK_SCORE=$((RISK_SCORE + 5))
elif [ "$VT_SUSPICIOUS" -gt 0 ]; then
    RISK_SCORE=$((RISK_SCORE + 3))
fi

# Determine final risk level
if [ "$RISK_SCORE" -ge 9 ]; then
    FINAL_RISK="CRITICAL"
elif [ "$RISK_SCORE" -ge 6 ]; then
    FINAL_RISK="HIGH"
elif [ "$RISK_SCORE" -ge 3 ]; then
    FINAL_RISK="MEDIUM"
else
    FINAL_RISK="LOW"
fi

echo "Behavioral Severity : $SEVERITY"
echo "Risk Score          : $RISK_SCORE"
echo "Final Risk          : $FINAL_RISK"

echo
echo "==================================================="
echo "          [13] IOC EXTRACTION"
echo "==================================================="

echo
echo "SHA-256:"
echo "  $HASH"

echo
echo "IPv4 addresses:"

IOC_IPS=$(echo "$PAYLOAD_CONTENT" |
    grep -Eo '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' |
    sort -u)

if [ -n "$IOC_IPS" ]; then
    echo "$IOC_IPS" | sed 's/^/  /'
else
    echo "  None detected"
fi

echo
echo "URLs:"

IOC_URLS=$(echo "$PAYLOAD_CONTENT" |
    grep -Eo 'https?://[^"[:space:])>]+' |
    sort -u)

if [ -n "$IOC_URLS" ]; then
    echo "$IOC_URLS" | sed 's/^/  /'
else
    echo "  None detected"
fi

echo
echo "Domains:"

IOC_DOMAINS=$(echo "$PAYLOAD_CONTENT" |
    grep -Eo '\b([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b' |
    sort -u)

if [ -n "$IOC_DOMAINS" ]; then
    echo "$IOC_DOMAINS" | sed 's/^/  /'
else
    echo "  None detected"
fi

echo
echo
echo "==================================================="
echo "         [14] FINAL JSON CASE FILE"
echo "==================================================="

JSON_FILE="/var/log/soc-investigations/${INCIDENT_ID}.json"

ATTACK_COUNT=0

if [ -n "$DOWNLOAD" ]; then
    ATTACK_COUNT=$((ATTACK_COUNT + 1))
fi

if [ -n "$CHMOD_TIME" ]; then
    ATTACK_COUNT=$((ATTACK_COUNT + 1))
fi

if [ -n "$EXEC_TIME" ]; then
    ATTACK_COUNT=$((ATTACK_COUNT + 1))
fi

jq -n \
  --arg incident_id "$INCIDENT_ID" \
  --arg severity "$SEVERITY" \
  --arg result "$RESULT" \
  --arg chain "$CHAIN" \
  --arg endpoint "$ENDPOINT" \
  --arg user "$REMOTE_USER" \
  --arg file "$FILE" \
  --arg hash "$HASH" \
  --arg source "$SOURCE" \
  --arg download_time "$DOWNLOAD_TIME" \
  --arg chmod_time "$CHMOD_TIME" \
  --arg execution_time "$EXEC_TIME" \
  --arg elapsed "$ELAPSED" \
  --arg pid "$EXEC_PID" \
  --arg ppid "$EXEC_PPID" \
  --arg executable "$EXEC_EXE" \
  --arg command "$EXEC_A1" \
  --arg cwd "$EXEC_CWD" \
  --arg parent "$PARENT_INFO" \
  --arg parent_status "$PARENT_STATUS" \
  --arg download "$DOWNLOAD" \
  --arg chmod "$CHMOD_TIME" \
  --arg execution "$EXEC_TIME" \
  --arg ioc_ips "$IOC_IPS" \
  --arg ioc_urls "$IOC_URLS" \
  --arg ioc_domains "$IOC_DOMAINS" \
  --arg attack_count "$ATTACK_COUNT" \
  --arg indicator_count "$INDICATOR_COUNT" \
  --arg url_count "$URL_COUNT" \
  --arg ip_count "$IP_COUNT" \
  --arg persistence_count "$PERSISTENCE_COUNT" \
  --arg payload_content "$PAYLOAD_CONTENT" \
  --arg vt_status "$VT_STATUS" \
  --arg vt_malicious "$VT_MALICIOUS" \
  --arg vt_suspicious "$VT_SUSPICIOUS" \
  --arg vt_harmless "$VT_HARMLESS" \
  --arg vt_undetected "$VT_UNDETECTED" \
  --arg vt_reputation "$VT_REPUTATION" \
  --arg risk_score "$RISK_SCORE" \
  --arg final_risk "$FINAL_RISK" \
'{
  incident_id: $incident_id,

  severity: $severity,

  status: $result,

  result: $result,

  chain: $chain,

  host: {
    endpoint: $endpoint,
    user: $user
  },

  payload: {
    file: $file,
    sha256: $hash,
    source: $source
  },

  timeline: {
    download: $download_time,
    chmod: $chmod_time,
    execution: $execution_time,
    elapsed_seconds: (
      if $elapsed == "" then null
      else ($elapsed | tonumber)
      end
    )
  },

  process: {
    pid: (
      if $pid == "" then null
      else ($pid | tonumber)
      end
    ),
    ppid: (
      if $ppid == "" then null
      else ($ppid | tonumber)
      end
    ),
    executable: $executable,
    command: $command,
    cwd: $cwd
  },

  parent_process: {
    pid: (
      if $ppid == "" then null
      else ($ppid | tonumber)
      end
    ),
    status: $parent_status,
    details: (
      if $parent == "" then null
      else $parent
      end
    )
  },

  mitre_attack: [
    (if $download != "" then
      {
        id: "T1105",
        name: "Ingress Tool Transfer"
      }
    else empty end),

    (if $chmod != "" then
      {
        id: "T1222.002",
        name: "File and Directory Permissions Modification"
      }
    else empty end),

    (if $execution != "" then
      {
        id: "T1059.004",
        name: "Command and Scripting Interpreter: Unix Shell"
      }
    else empty end)
  ],

  evidence_summary: {
    risk_indicators: (
      if $attack_count == "" then 0
      else ($attack_count | tonumber)
      end
    ),

    download: ($download != ""),

    permission_change: ($chmod != ""),

    execution: ($execution != ""),

    attack_techniques: (
      if $attack_count == "" then 0
      else ($attack_count | tonumber)
      end
    ),

    hash_present: ($hash != ""),

    process_captured: ($pid != ""),

    parent_process: $parent_status,

    overall_risk: $severity
  },

    threat_intelligence: {
      source: "VirusTotal",
      status: $vt_status,

      malicious: (
        if $vt_status == "FOUND"
        then ($vt_malicious | tonumber)
        else null
        end
      ),

      suspicious: (
        if $vt_status == "FOUND"
        then ($vt_suspicious | tonumber)
        else null
        end
      ),

      harmless: (
        if $vt_status == "FOUND"
        then ($vt_harmless | tonumber)
        else null
        end
      ),

      undetected: (
        if $vt_status == "FOUND"
        then ($vt_undetected | tonumber)
        else null
        end
      ),

      reputation: (
        if $vt_status == "FOUND"
        then ($vt_reputation | tonumber)
        else null
         end
      )
  },
  static_analysis: {
    analysis_type: "STATIC ONLY",
    execution_performed: false,
    shell: (
      if ($payload_content | test("^#!.*bash"))
      then "Bash detected"
      elif ($payload_content | test("^#!.*sh"))
      then "POSIX shell detected"
      else "Interpreter not identified"
      end
    ),
    suspicious_indicators: (
      if $indicator_count == "" then 0
      else ($indicator_count | tonumber)
      end
    ),
    urls_detected: (
      if $url_count == "" then 0
      else ($url_count | tonumber)
      end
    ),
    ips_detected: (
      if $ip_count == "" then 0
      else ($ip_count | tonumber)
      end
    ),
    persistence_indicators: (
      if $persistence_count == "" then 0
      else ($persistence_count | tonumber)
      end
    ),
    payload_content: $payload_content
  },

  iocs: {
    sha256: $hash,

    ips: (
      if $ioc_ips == ""
      then []
      else ($ioc_ips | split("\n"))
      end
    ),

    urls: (
      if $ioc_urls == ""
      then []
      else ($ioc_urls | split("\n"))
      end
    ),

    domains: (
      if $ioc_domains == ""
      then []
      else ($ioc_domains | split("\n"))
      end
    )
  },

  risk_scoring: {
    score: (
      if $risk_score == "" then 0
      else ($risk_score | tonumber)
      end
    ),

    final_risk: $final_risk
  }
}' | sudo tee "$JSON_FILE" > /dev/null

echo "JSON report : $JSON_FILE"
echo "==================================================="
