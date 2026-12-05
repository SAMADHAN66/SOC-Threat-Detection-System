
from datetime import datetime
from database.db_manager import (
    initialize_database,
    save_alerts
)

initialize_database()

test_alert = {
    "alert_type": "Email Integration Test",
    "source_ip": "192.168.1.250",
    "severity": "High",
    "timestamp": datetime.now().isoformat(),
    "status": "Open",
    "message": "Simulated automatic email alert"
}

saved = save_alerts([test_alert])

print(f"New alerts saved: {saved}")

duplicate = save_alerts([test_alert])

print(f"Duplicate alerts saved: {duplicate}")
