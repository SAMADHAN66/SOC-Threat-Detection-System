
from collections import defaultdict, deque
from datetime import datetime, timedelta


def detect_port_scan(events, threshold=5, seconds=60):
    connections = defaultdict(deque)
    alerts = []
    alerted_hosts = set()

    network_events = [
        event for event in events
        if event.get("event_type") == "Network Connection"
    ]

    network_events.sort(
        key=lambda event: event["timestamp"]
    )

    for event in network_events:
        source_ip = event.get("source_ip")
        destination_ip = event.get("destination_ip")
        port = event.get("destination_port")

        if not source_ip or not destination_ip or port is None:
            continue

        timestamp = datetime.fromisoformat(
            event["timestamp"]
        )

        key = (source_ip, destination_ip)

        connections[key].append((timestamp, port))

        while connections[key] and (
            timestamp - connections[key][0][0]
            > timedelta(seconds=seconds)
        ):
            connections[key].popleft()

        unique_ports = {
            item[1] for item in connections[key]
        }

        if len(unique_ports) >= threshold and key not in alerted_hosts:
            alerts.append({
                "alert_type": "Potential Port Scan",
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "ports_scanned": sorted(unique_ports),
                "total_ports": len(unique_ports),
                "severity": "Medium",
                "timestamp": event["timestamp"],
                "status": "Open"
            })

            alerted_hosts.add(key)

    return alerts
