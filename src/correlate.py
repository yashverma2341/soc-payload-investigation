from alerts import get_alerts_by_rule_id
from parser import extract_download_info


def extract_chmod_info(alert):
    execve = alert.get("data", {}).get("audit", {}).get("execve", {})
    args = []
    i = 0
    while f"a{i}" in execve:
        args.append(execve[f"a{i}"])
        i += 1

    mode = args[1] if len(args) > 1 else None       # e.g. "+x"
    filename = args[2] if len(args) > 2 else None    # e.g. "scenario-c.sh"

    return {
        "mode": mode,
        "filename": filename,
        "ppid": alert.get("data", {}).get("audit", {}).get("ppid"),
        "timestamp": alert.get("timestamp"),
    }


def find_matching_chmod(download_info):
    chmod_alerts = get_alerts_by_rule_id("100004")

    for alert in chmod_alerts:
        info = extract_chmod_info(alert)
        if (
            info["filename"] == download_info["filename"]
            and info["ppid"] == download_info["ppid"]
            and info["mode"] == "+x"
        ):
            return info

    return None

def extract_execution_info(alert):
    audit = alert.get("data", {}).get("audit", {})
    execve = audit.get("execve", {})
    args = []
    i = 0
    while f"a{i}" in execve:
        args.append(execve[f"a{i}"])
        i += 1

    return {
        "command": args[1] if len(args) > 1 else None,  # e.g. "./scenario-c.sh"
        "exe": audit.get("exe"),
        "pid": audit.get("pid"),
        "ppid": audit.get("ppid"),
        "cwd": audit.get("cwd"),
        "timestamp": alert.get("timestamp"),
    }


def find_matching_execution(download_info):
    exec_alerts = get_alerts_by_rule_id("100006")

    for alert in exec_alerts:
        info = extract_execution_info(alert)
        expected_command = f"./{download_info['filename']}"
        if (
            info["command"] == expected_command
            and info["ppid"] == download_info["ppid"]
            and info["cwd"] == "/tmp"
        ):
            return info

    return None

if __name__ == "__main__":
    downloads = get_alerts_by_rule_id("100005")
    if not downloads:
        print("No download alerts found.")
    else:
        download_info = extract_download_info(downloads[-1])
        print("Download info:")
        for k, v in download_info.items():
            print(f"  {k}: {v}")

        chmod_info = find_matching_chmod(download_info)
        print("\nMatching chmod info:")
        if chmod_info:
            for k, v in chmod_info.items():
                print(f"  {k}: {v}")
        else:
            print("  No matching chmod +x event found.")

        exec_info = find_matching_execution(download_info)
        print("\nMatching execution info:")
        if exec_info:
            for k, v in exec_info.items():
                print(f"  {k}: {v}")
        else:
            print("  No matching execution event found.")

