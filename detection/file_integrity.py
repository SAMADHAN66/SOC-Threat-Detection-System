
def detect_file_integrity(events):
    alerts = []

    for event in events:
        if event.get("event_type") != "File Integrity":
            continue

        file_path = event.get("file_path")
        action = event.get("action", "").lower()

        if not file_path:
            continue

        if action in ["modified", "deleted", "created"]:
            severity = "High" if action == "deleted" else "Medium"

            alerts.append({
                "alert_type": "File Integrity Alert",
                "file_path": file_path,
                "action": action,
                "username": event.get("username"),
                "severity": severity,
                "timestamp": event.get("timestamp"),
                "status": "Open"
            })

    return alerts
