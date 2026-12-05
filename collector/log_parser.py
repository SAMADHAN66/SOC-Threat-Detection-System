
import json
from pathlib import Path


def parse_logs(file_path):
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {path}")

    with path.open("r", encoding="utf-8") as file:
        logs = json.load(file)

    parsed_events = []

    for log in logs:
        event = {
            "timestamp": log.get("timestamp", "Unknown"),
            "event_id": log.get("event_id", "Unknown"),
            "username": log.get("username", "Unknown"),
            "source_ip": log.get("source_ip", "Unknown"),
            "destination_ip": log.get("destination_ip"),
            "destination_port": log.get("destination_port"),
            "event_type": log.get("event_type", "Unknown"),
            "severity": log.get("severity", "Low"),
            "message": log.get("message", ""),
            "file_path": log.get("file_path"),
            "action": log.get("action", "")
        }

        parsed_events.append(event)

    return parsed_events
