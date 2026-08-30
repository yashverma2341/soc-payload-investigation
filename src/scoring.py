import re


def scan_payload_indicators(content):
    if content is None:
        content = ""

    suspicious_patterns = [
        r"\b(curl|wget)\b",
        r"\b(chmod|chown)\b",
        r"\b(sudo|su)\b",
        r"\b(eval|exec)\b",
        r"\bbase64\b",
        r"\b(nc|netcat)\b",
    ]
    indicator_count = sum(1 for p in suspicious_patterns if re.search(p, content))

    urls = re.findall(r"https?://[^\s\)\"]+", content)
    ips = re.findall(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", content)
    domains = re.findall(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b", content)

    persistence_patterns = [r"/etc/cron", r"/etc/systemd", r"/etc/init", r"crontab", r"systemctl"]
    persistence_count = sum(1 for p in persistence_patterns if re.search(p, content))

    return {
        "indicator_count": indicator_count,
        "urls": sorted(set(urls)),
        "ips": sorted(set(ips)),
        "domains": sorted(set(domains)),
        "persistence_count": persistence_count,
    }


def calculate_risk_score(download_info, chmod_info, exec_info, payload_scan, vt_result=None):
    score = 0

    if download_info:
        score += 1
    if chmod_info:
        score += 1
    if exec_info:
        score += 2
    if exec_info and exec_info.get("cwd") == "/tmp":
        score += 1
    if payload_scan["indicator_count"] > 0:
        score += 2
    if payload_scan["urls"] or payload_scan["ips"]:
        score += 2
    if payload_scan["persistence_count"] > 0:
        score += 3

    if vt_result:
        if vt_result.get("malicious", 0) > 0:
            score += 5
        elif vt_result.get("suspicious", 0) > 0:
            score += 3

    if score >= 9:
        risk_level = "CRITICAL"
    elif score >= 6:
        risk_level = "HIGH"
    elif score >= 3:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return score, risk_level


def build_mitre_mapping(download_info, chmod_info, exec_info):
    techniques = []

    if download_info:
        techniques.append({"id": "T1105", "name": "Ingress Tool Transfer"})
    if chmod_info:
        techniques.append({"id": "T1222.002", "name": "File and Directory Permissions Modification"})
    if exec_info:
        techniques.append({"id": "T1059.004", "name": "Command and Scripting Interpreter: Unix Shell"})

    return techniques


if __name__ == "__main__":
    from alerts import get_alerts_by_rule_id
    from parser import extract_download_info
    from correlate import find_matching_chmod, find_matching_execution
    from remote import get_ssh_client, get_file_content

    downloads = get_alerts_by_rule_id("100005")
    download_info = extract_download_info(downloads[-1])
    chmod_info = find_matching_chmod(download_info)
    exec_info = find_matching_execution(download_info)

    client = get_ssh_client()
    content = get_file_content(client, f"/tmp/{download_info['filename']}")
    client.close()

    scan = scan_payload_indicators(content)
    print("Payload scan:", scan)

    score, level = calculate_risk_score(download_info, chmod_info, exec_info, scan)
    print(f"\nRisk score: {score}")
    print(f"Risk level: {level}")

    mitre = build_mitre_mapping(download_info, chmod_info, exec_info)
    print("\nMITRE ATT&CK techniques:")
    for t in mitre:
        print(f"  {t['id']} - {t['name']}")
