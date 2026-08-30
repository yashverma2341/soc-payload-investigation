import json
import os
from datetime import datetime

from alerts import get_alerts_by_rule_id
from parser import extract_download_info
from correlate import find_matching_chmod, find_matching_execution
from remote import get_ssh_client, get_file_hash, get_file_type, get_file_metadata, get_file_content
from scoring import scan_payload_indicators, calculate_risk_score, build_mitre_mapping
from threat_intel import check_virustotal
from config import ENDPOINT, REMOTE_USER

CASE_FILE_DIR = "/var/log/soc-investigations"


def run_investigation():
    incident_id = f"INC-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    print(f"Starting investigation: {incident_id}")

    downloads = get_alerts_by_rule_id("100005")
    if not downloads:
        print("[!] No payload download detected. Exiting.")
        return None

    download_info = extract_download_info(downloads[-1])
    print(f"[1] Download detected: {download_info['filename']} from {download_info['source_url']}")

    chmod_info = find_matching_chmod(download_info)
    print(f"[2] Chmod match: {'found' if chmod_info else 'not found'}")

    exec_info = find_matching_execution(download_info)
    print(f"[3] Execution match: {'found' if exec_info else 'not found'}")

    remote_file = f"/tmp/{download_info['filename']}"
    client = get_ssh_client()
    file_hash = get_file_hash(client, remote_file)
    file_type = get_file_type(client, remote_file)
    file_metadata = get_file_metadata(client, remote_file)
    file_content = get_file_content(client, remote_file)
    client.close()
    print(f"[4] File enrichment complete. SHA-256: {file_hash}")

    payload_scan = scan_payload_indicators(file_content)
    print(f"[5] Static analysis complete. Indicators found: {payload_scan['indicator_count']}")

    vt_result = check_virustotal(file_hash)
    print(f"[6] VirusTotal status: {vt_result['status']}")

    mitre = build_mitre_mapping(download_info, chmod_info, exec_info)

    score, risk_level = calculate_risk_score(download_info, chmod_info, exec_info, payload_scan, vt_result)
    print(f"[7] Risk score: {score} ({risk_level})")

    case = {
        "incident_id": incident_id,
        "risk_score": score,
        "risk_level": risk_level,
        "host": {
            "endpoint": ENDPOINT,
            "user": REMOTE_USER,
        },
        "payload": {
            "filename": download_info["filename"],
            "source_url": download_info["source_url"],
            "sha256": file_hash,
            "file_type": file_type,
            "metadata": file_metadata,
        },
        "timeline": {
            "download": download_info["timestamp"],
            "chmod": chmod_info["timestamp"] if chmod_info else None,
            "execution": exec_info["timestamp"] if exec_info else None,
        },
        "process": exec_info if exec_info else None,
        "mitre_attack": mitre,
        "static_analysis": payload_scan,
        "threat_intelligence": vt_result,
    }

    os.makedirs(CASE_FILE_DIR, exist_ok=True)
    case_file_path = os.path.join(CASE_FILE_DIR, f"{incident_id}.json")
    with open(case_file_path, "w") as f:
        json.dump(case, f, indent=2)

    print(f"\n[8] Case file written: {case_file_path}")
    return case


if __name__ == "__main__":
    run_investigation()
