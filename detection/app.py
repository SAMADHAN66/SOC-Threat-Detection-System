
from pathlib import Path
from collector.log_parser import parse_logs
from detection.brute_force import detect_brute_force

print("SOC Threat Detection System")
print("=" * 40)

log_file = Path(__file__).resolve().parent / "tests" / "sample_logs.json"

events = parse_logs(log_file)

print(f"Total events: {len(events)}")

alerts = detect_brute_force(events)

print(f"Total threats detected: {len(alerts)}")

if alerts:
    for alert in alerts:
        print(alert)
else:
    print("No brute force threats detected.")
