
from collections import defaultdict
from datetime import datetime


def create_alert(event, alert_type, severity):

    return {
        "alert_type": alert_type,
        "severity": severity,
        "source_ip": event.get("source_ip", "Unknown"),
        "timestamp": event["timestamp"],
        "status": "Open",
        "username": event.get("username", "Unknown"),
        "computer": event.get("computer", "Unknown"),
        "event_id": event["event_id"],
        "record_id": event["record_id"],
        "channel": event["channel"],
        "source": "Live Windows Event"
    }


def detect_windows_threats(events):

    alerts = []

    failed_logins = defaultdict(list)

    suspicious_patterns = [
        "-encodedcommand",
        "-enc ",
        "-executionpolicy bypass",
        "invoke-expression",
        "downloadstring",
        "-windowstyle hidden"
    ]

    for event in events:

        event_id = event["event_id"]

        channel = event["channel"]

        message = event.get(
            "message", ""
        ).lower()

        # RULE 1: Failed login monitoring

        if channel == "Security" and event_id == 4625:

            ip = event.get("source_ip")

            if ip not in (
                None, "", "-", "Unknown"
            ):

                timestamp = datetime.fromisoformat(
                    event["timestamp"].replace(
                        "Z", "+00:00"
                    )
                )

                bucket = int(
                    timestamp.timestamp()
                ) // 300

                key = (
                    event.get("computer"),
                    ip,
                    bucket
                )

                failed_logins[key].append(event)

        # RULE 2: Security log cleared

        if channel == "Security" and event_id == 1102:

            alerts.append(
                create_alert(
                    event,
                    "Windows Security Log Cleared",
                    "High"
                )
            )

        # RULE 3: Suspicious PowerShell

        is_powershell = (
            event_id == 4104
            or "powershell" in message
            or "pwsh.exe" in message
        )

        if is_powershell:

            matched_patterns = [
                pattern
                for pattern in suspicious_patterns
                if pattern in message
            ]

            if matched_patterns:

                alert = create_alert(
                    event,
                    "Live Suspicious PowerShell Activity",
                    "High"
                )

                alert["matched_patterns"] = (
                    matched_patterns
                )

                alerts.append(alert)

        # RULE 4: Sysmon file monitoring

        if "Sysmon" in channel:

            if event_id in (11, 26):

                file_path = event.get(
                    "file_path", ""
                )

                if file_path.lower().startswith(
                    "c:\\soc-lab\\"
                ):

                    action = (
                        "Created"
                        if event_id == 11
                        else "Deleted"
                    )

                    alert = create_alert(
                        event,
                        f"Monitored File {action}",
                        "Medium"
                    )

                    alert["file_path"] = file_path

                    alerts.append(alert)

    # RULE 5: Potential brute force attack

    for key, attempts in failed_logins.items():

        if len(attempts) >= 5:

            attempts.sort(
                key=lambda event: (
                    event["timestamp"],
                    int(event["record_id"])
                )
            )

            event = attempts[4]

            alert = create_alert(
                event,
                "Live Potential Brute Force Attack",
                "High"
            )

            alert["failed_attempts"] = 5

            alert["window"] = "5 minutes"

            alerts.append(alert)

    return alerts


if __name__ == "__main__":

    print("Windows detection engine loaded successfully.")
