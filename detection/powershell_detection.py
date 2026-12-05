
def detect_powershell(events):
    alerts = []

    suspicious_patterns = [
        "-encodedcommand",
        "-enc ",
        "-executionpolicy bypass",
        "invoke-expression",
        "downloadstring",
        "-windowstyle hidden"
    ]

    for event in events:
        message = str(event.get("message", "")).lower()

        if "powershell" not in message:
            continue

        matched_patterns = [
            pattern for pattern in suspicious_patterns
            if pattern in message
        ]

        if matched_patterns:
            alerts.append({
                "alert_type": "Suspicious PowerShell Activity",
                "source_ip": event.get("source_ip"),
                "username": event.get("username"),
                "severity": "High",
                "timestamp": event.get("timestamp"),
                "matched_patterns": matched_patterns,
                "status": "Open"
            })

    return alerts
