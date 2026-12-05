
import sqlite3

from pathlib import Path
from datetime import datetime, timezone


DB_PATH = Path(__file__).resolve().parent / "soc_alerts.db"

HEARTBEAT_TIMEOUT = 120
SCAN_INTERVAL = 10


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def initialize_health_database():

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        conn.execute("""

            CREATE TABLE IF NOT EXISTS monitoring_health (

                service TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                last_heartbeat TEXT,
                last_success TEXT,
                collected_events INTEGER DEFAULT 0,
                new_events INTEGER DEFAULT 0,
                new_alerts INTEGER DEFAULT 0,
                total_events INTEGER DEFAULT 0,
                error_message TEXT

            )

        """)

    print("Monitoring health database initialized.")


def update_health(
    status,
    collected_events=0,
    new_events=0,
    new_alerts=0,
    total_events=0,
    error_message=None
):

    now = utc_now()

    last_success = now if status == "ONLINE" else None

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        conn.execute("""

            INSERT INTO monitoring_health (
                service,
                status,
                last_heartbeat,
                last_success,
                collected_events,
                new_events,
                new_alerts,
                total_events,
                error_message
            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)

            ON CONFLICT(service) DO UPDATE SET

                status = excluded.status,

                last_heartbeat = excluded.last_heartbeat,

                last_success = COALESCE(
                    excluded.last_success,
                    monitoring_health.last_success
                ),

                collected_events = excluded.collected_events,

                new_events = excluded.new_events,

                new_alerts = excluded.new_alerts,

                total_events = excluded.total_events,

                error_message = excluded.error_message

        """, (

            "monitor",
            status,
            now,
            last_success,
            collected_events,
            new_events,
            new_alerts,
            total_events,
            error_message

        ))


def get_monitoring_health():

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        conn.row_factory = sqlite3.Row

        row = conn.execute("""

            SELECT *
            FROM monitoring_health
            WHERE service = ?

        """, ("monitor",)).fetchone()

    if row is None:

        return {
            "status": "OFFLINE",
            "last_heartbeat": None,
            "last_success": None,
            "heartbeat_age": None,
            "collected_events": 0,
            "new_events": 0,
            "new_alerts": 0,
            "total_events": 0,
            "scan_interval": SCAN_INTERVAL,
            "error_message": None
        }

    health = dict(row)

    heartbeat = datetime.fromisoformat(
        health["last_heartbeat"]
    )

    age = max(
        0,
        int(
            (
                datetime.now(timezone.utc) - heartbeat
            ).total_seconds()
        )
    )

    health["heartbeat_age"] = age
    health["scan_interval"] = SCAN_INTERVAL

    if age > HEARTBEAT_TIMEOUT:
        health["status"] = "OFFLINE"

    return health


if __name__ == "__main__":

    initialize_health_database()

    print(get_monitoring_health())
