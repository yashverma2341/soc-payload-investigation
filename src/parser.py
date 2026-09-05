def extract_download_info(alert):
    execve = alert.get("data", {}).get("audit", {}).get("execve", {})

    # Grab every positional argument (a0, a1, a2, ...) in order
    args = []
    i = 0
    while f"a{i}" in execve:
        args.append(execve[f"a{i}"])
        i += 1

    # The filename is whatever argument comes right after "-o"
    filename = None
    if "-o" in args:
        idx = args.index("-o")
        if idx + 1 < len(args):
            filename = args[idx + 1]

    # The source URL is whichever argument starts with http:// or https://
    source_url = next((a for a in args if a.startswith("http://") or a.startswith("https://")), None)

    return {
        "filename": filename,
        "source_url": source_url,
        "ppid": alert.get("data", {}).get("audit", {}).get("ppid"),
        "timestamp": alert.get("timestamp"),
        "raw_args": args,
    }


if __name__ == "__main__":
    from alerts import get_alerts_by_rule_id

    downloads = get_alerts_by_rule_id("100005")
    if downloads:
        info = extract_download_info(downloads[-1])
        for key, value in info.items():
            print(f"{key}: {value}")
    else:
        print("No download alerts found.")
