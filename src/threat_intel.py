import requests
from config import VT_API_KEY


def check_virustotal(file_hash):
    if not VT_API_KEY:
        return {"status": "NOT_CONFIGURED", "reason": "VT_API_KEY is not set."}

    if not file_hash:
        return {"status": "SKIPPED", "reason": "No hash provided."}

    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": VT_API_KEY}

    try:
        response = requests.get(url, headers=headers, timeout=10)
    except requests.exceptions.RequestException as e:
        return {"status": "ERROR", "reason": str(e)}

    if response.status_code == 404:
        return {"status": "UNKNOWN", "reason": "Hash not found in VirusTotal"}

    if response.status_code != 200:
        return {"status": "ERROR", "reason": f"HTTP {response.status_code}"}

    data = response.json()
    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    reputation = data.get("data", {}).get("attributes", {}).get("reputation", 0)

    return {
        "status": "FOUND",
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "reputation": reputation,
    }


if __name__ == "__main__":
    from alerts import get_alerts_by_rule_id
    from parser import extract_download_info
    from remote import get_ssh_client, get_file_hash

    downloads = get_alerts_by_rule_id("100005")
    download_info = extract_download_info(downloads[-1])

    client = get_ssh_client()
    file_hash = get_file_hash(client, f"/tmp/{download_info['filename']}")
    client.close()

    print("File hash:", file_hash)

    result = check_virustotal(file_hash)
    print("\nVirusTotal result:")
    for k, v in result.items():
        print(f"  {k}: {v}")
