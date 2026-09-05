import json
from config import WAZUH_ALERTS_PATH


def get_alerts_by_rule_id(rule_id):
    matches = []
    with open(WAZUH_ALERTS_PATH, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                alert = json.loads(line)
            except json.JSONDecodeError:
                continue
            if alert.get("rule", {}).get("id") == rule_id:
                matches.append(alert)
    return matches


if __name__ == "__main__":
    results = get_alerts_by_rule_id("100005")
    print(f"Found {len(results)} alert(s) with rule id 100005")
    if results:
        print(json.dumps(results[-1], indent=2))


