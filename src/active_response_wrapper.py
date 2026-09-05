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
    import select
    import os

    raw_input = ""
    if select.select([sys.stdin], [], [], 2.0)[0]:
        raw_input = os.read(sys.stdin.fileno(), 65536).decode(errors="replace")
    else:
        raw_input = "(no stdin received within timeout)"

    log(f"Active-response triggered. Raw input: {raw_input[:200]}")

    import time
    time.sleep(2)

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
