
import json
from pathlib import Path
from datetime import datetime

BASE_DIR = Path(__file__).resolve().parent.parent

LOG_FILE = BASE_DIR / "tests" / "sample_logs.json"


def generate_test_event():

    with LOG_FILE.open("r", encoding="utf-8") as file:
        logs = json.load(file)

    event = {
        "timestamp": datetime.now().isoformat(),
        "event_id": 4104,
        "username": "SOC-Test-User",
        "source_ip": "192.168.1.220",
        "event_type": "Process Execution",
        "severity": "High",
        "message": (
            "SIMULATED TEST: powershell "
            "-encodedcommand TEST_ONLY"
        )
    }

    logs.append(event)

    temporary_file = LOG_FILE.with_suffix(".tmp")

    with temporary_file.open("w", encoding="utf-8") as file:
        json.dump(logs, file, indent=4)

    temporary_file.replace(LOG_FILE)

    print("=" * 45)
    print("SIMULATED SECURITY EVENT GENERATED")
    print("=" * 45)
    print("Threat: Suspicious PowerShell Activity")
    print("Severity: High")
    print("Source IP: 192.168.1.220")
    print("Waiting for continuous monitoring...")
    print("Check your dashboard and Gmail inbox.")


if __name__ == "__main__":
    generate_test_event()
