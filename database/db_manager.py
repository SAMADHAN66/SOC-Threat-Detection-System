
import sqlite3
import json
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "soc_alerts.db"


def initialize_database():

    with sqlite3.connect(DB_PATH) as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_type TEXT NOT NULL,
                source_ip TEXT,
                severity TEXT,
                timestamp TEXT,
                status TEXT DEFAULT 'Open',
                details TEXT UNIQUE
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS email_notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL UNIQUE,
                alert_type TEXT,
                severity TEXT,
                status TEXT DEFAULT 'Pending',
                attempts INTEGER DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                last_attempt TEXT,
                sent_at TEXT,
                error_message TEXT,
                FOREIGN KEY (alert_id) REFERENCES alerts(id)
            )
        """)

    print("Database initialized successfully.")


def save_alerts(alerts):

    saved_count = 0

    with sqlite3.connect(DB_PATH) as conn:

        for alert in alerts:

            cursor = conn.execute("""
                INSERT OR IGNORE INTO alerts
                (alert_type, source_ip, severity,
                 timestamp, status, details)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                alert.get("alert_type"),
                alert.get("source_ip", "Unknown"),
                alert.get("severity"),
                alert.get("timestamp"),
                alert.get("status", "Open"),
                json.dumps(alert, sort_keys=True)
            ))

            if cursor.rowcount > 0:

                alert_id = cursor.lastrowid

                conn.execute("""
                    INSERT INTO email_notifications
                    (alert_id, alert_type, severity)
                    VALUES (?, ?, ?)
                """, (
                    alert_id,
                    alert.get("alert_type"),
                    alert.get("severity")
                ))

                saved_count += 1

                print(
                    f"Alert {alert_id}: Email queued."
                )

    return saved_count


def get_all_alerts():

    with sqlite3.connect(DB_PATH) as conn:

        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT * FROM alerts
            ORDER BY timestamp DESC
        """).fetchall()

    return [dict(row) for row in rows]


def update_alert_status(alert_id, status):

    allowed_statuses = [
        "Open",
        "Investigating",
        "Resolved"
    ]

    if status not in allowed_statuses:
        return False

    with sqlite3.connect(DB_PATH) as conn:

        cursor = conn.execute("""
            UPDATE alerts
            SET status = ?
            WHERE id = ?
        """, (status, alert_id))

        return cursor.rowcount > 0


if __name__ == "__main__":

    initialize_database()

    print(f"Database location: {DB_PATH}")
