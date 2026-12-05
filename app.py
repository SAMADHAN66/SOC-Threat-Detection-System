
from pathlib import Path
from collector.log_parser import parse_logs
from detection.brute_force import detect_brute_force
from detection.powershell_detection import detect_powershell
from detection.port_scan import detect_port_scan
from detection.file_integrity import detect_file_integrity
from database.db_manager import initialize_database, save_alerts, get_all_alerts

print("SOC Threat Detection System")
print("=" * 40)

# Initialize database
initialize_database()

# Load security logs
log_file = Path(__file__).resolve().parent / "tests" / "sample_logs.json"

events = parse_logs(log_file)

print(f"Total events: {len(events)}")

# Run detection modules
brute_force_alerts = detect_brute_force(events)
powershell_alerts = detect_powershell(events)
port_scan_alerts = detect_port_scan(events)
file_integrity_alerts = detect_file_integrity(events)

# Display detection summary
print(f"Brute Force Alerts: {len(brute_force_alerts)}")
print(f"PowerShell Alerts: {len(powershell_alerts)}")
print(f"Port Scan Alerts: {len(port_scan_alerts)}")
print(f"File Integrity Alerts: {len(file_integrity_alerts)}")

# Combine all alerts
alerts = []

alerts.extend(brute_force_alerts)
alerts.extend(powershell_alerts)
alerts.extend(port_scan_alerts)
alerts.extend(file_integrity_alerts)

print("=" * 40)
print(f"Total threats detected: {len(alerts)}")

# Save alerts to SQLite
saved_count = save_alerts(alerts)

print(f"New alerts saved to database: {saved_count}")

# Retrieve stored alerts
stored_alerts = get_all_alerts()

print(f"Total alerts in database: {len(stored_alerts)}")

print("=" * 40)

# Display alerts
if alerts:
    for alert in alerts:
        print(alert)
else:
    print("No threats detected.")
