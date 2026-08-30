#!/usr/bin/env python3
import sys
import subprocess
import json
from datetime import datetime

LOG_FILE = "/var/log/soc-investigations/active-response.log"
VENV_PYTHON = "/home/yash_v/soc-payload-investigation-py/venv/bin/python3"
MAIN_SCRIPT = "/home/yash_v/soc-payload-investigation-py/src/main.py"


def log(message):
    with open(LOG_FILE, "a") as f:
        f.write(f"{datetime.now().isoformat()} {message}\n")


def main():
    raw_input = sys.stdin.read()
    log(f"Active-response triggered. Raw input: {raw_input[:200]}")

    result = subprocess.run(
        [VENV_PYTHON, MAIN_SCRIPT],
        capture_output=True,
        text=True,
    )

    log(f"main.py exit code: {result.returncode}")
    log(f"main.py stdout: {result.stdout[-500:]}")
    if result.returncode != 0:
        log(f"main.py stderr: {result.stderr[-500:]}")


if __name__ == "__main__":
    main()
