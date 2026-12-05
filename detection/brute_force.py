
from collections import defaultdict, deque
from datetime import datetime, timedelta


def detect_brute_force(events, threshold=5, minutes=5):
    attempts = defaultdict(deque)
    alerts = []
    alerted_ips = set()

    failed_events = [
        event for event in events
        if str(event.get("event_id")) == "4625"
    ]

    failed_events.sort(key=lambda event: event["timestamp"])

    for event in failed_events:
        ip = event.get("source_ip")

        if not ip or ip == "Unknown":
            continue

        timestamp = datetime.fromisoformat(event["timestamp"])

        attempts[ip].append(timestamp)

        while attempts[ip] and (
            timestamp - attempts[ip][0]
            > timedelta(minutes=minutes)
        ):
            attempts[ip].popleft()

        if len(attempts[ip]) >= threshold and ip not in alerted_ips:
            alerts.append({
                "alert_type": "Potential Brute Force Attack",
                "source_ip": ip,
                "failed_attempts": len(attempts[ip]),
                "severity": "High",
                "timestamp": event["timestamp"],
                "status": "Open"
            })

            alerted_ips.add(ip)

    return alerts
