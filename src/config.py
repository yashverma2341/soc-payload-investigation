import os
from dotenv import load_dotenv

load_dotenv()

WAZUH_MANAGER = os.getenv("WAZUH_MANAGER")
WAZUH_ALERTS_PATH = os.getenv("WAZUH_ALERTS_PATH")
ENDPOINT = os.getenv("ENDPOINT")
REMOTE_USER = os.getenv("REMOTE_USER")
VT_API_KEY = os.getenv("VT_API_KEY")
SSH_KEY_PATH = os.getenv("SSH_KEY_PATH")

if __name__ == "__main__":
    print("WAZUH_MANAGER:", WAZUH_MANAGER)
    print("WAZUH_ALERTS_PATH:", WAZUH_ALERTS_PATH)
    print("ENDPOINT:", ENDPOINT)
    print("REMOTE_USER:", REMOTE_USER)
    print("VT_API_KEY set:", bool(VT_API_KEY))
