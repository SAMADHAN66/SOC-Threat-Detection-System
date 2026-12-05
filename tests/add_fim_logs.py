
import json
from pathlib import Path

file_path = Path(__file__).resolve().parent / "sample_logs.json"

with file_path.open("r", encoding="utf-8") as file:
    logs = json.load(file)

new_events = [
    {
        "timestamp": "2026-11-28 09:15:00",
        "event_id": 1001,
        "username": "admin",
        "event_type": "File Integrity",
        "file_path": "C:/SOC-Lab/config.txt",
        "action": "modified"
    },
    {
        "timestamp": "2026-11-28 09:16:00",
        "event_id": 1002,
        "username": "user1",
        "event_type": "File Integrity",
        "file_path": "C:/SOC-Lab/security.log",
        "action": "deleted"
    },
    {
        "timestamp": "2026-11-28 09:17:00",
        "event_id": 1003,
        "username": "user2",
        "event_type": "File Integrity",
        "file_path": "C:/SOC-Lab/unknown.txt",
        "action": "created"
    }
]

for event in new_events:
    if event not in logs:
        logs.append(event)

with file_path.open("w", encoding="utf-8") as file:
    json.dump(logs, file, indent=4)

print("File Integrity test logs added successfully.")
print(f"Total events: {len(logs)}")
