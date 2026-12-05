
import sqlite3

from pathlib import Path

DB_PATH = (
    Path(__file__).resolve().parent
    / "soc_alerts.db"
)


def initialize_event_database():

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS windows_events (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                record_id TEXT NOT NULL,

                event_id INTEGER NOT NULL,

                channel TEXT NOT NULL,

                timestamp TEXT NOT NULL,

                computer TEXT NOT NULL,

                username TEXT,

                source_ip TEXT,

                destination_ip TEXT,

                destination_port TEXT,

                image TEXT,

                file_path TEXT,

                collected_at TEXT
                    DEFAULT CURRENT_TIMESTAMP,

                UNIQUE(
                    computer,
                    channel,
                    record_id,
                    timestamp
                )
            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_windows_event_id
            ON windows_events(event_id)
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_windows_timestamp
            ON windows_events(timestamp)
        """)

    print("Windows event database initialized.")


def save_windows_events(events):

    saved_count = 0

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        for event in events:

            cursor = conn.execute("""

                INSERT OR IGNORE INTO windows_events (

                    record_id,
                    event_id,
                    channel,
                    timestamp,
                    computer,
                    username,
                    source_ip,
                    destination_ip,
                    destination_port,
                    image,
                    file_path

                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

            """, (

                event["record_id"],
                event["event_id"],
                event["channel"],
                event["timestamp"],
                event.get("computer", "Unknown"),
                event.get("username"),
                event.get("source_ip"),
                event.get("destination_ip"),
                event.get("destination_port"),
                event.get("image"),
                event.get("file_path")

            ))

            if cursor.rowcount > 0:

                saved_count += 1

    return saved_count


def get_event_stats():

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        total = conn.execute(
            "SELECT COUNT(*) FROM windows_events"
        ).fetchone()[0]

        security = conn.execute("""
            SELECT COUNT(*) FROM windows_events
            WHERE channel = 'Security'
        """).fetchone()[0]

        powershell = conn.execute("""
            SELECT COUNT(*) FROM windows_events
            WHERE channel LIKE '%PowerShell%'
        """).fetchone()[0]

        sysmon = conn.execute("""
            SELECT COUNT(*) FROM windows_events
            WHERE channel LIKE '%Sysmon%'
        """).fetchone()[0]

    return {

        "total": total,
        "security": security,
        "powershell": powershell,
        "sysmon": sysmon
    }


def get_recent_events(limit=100):

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        conn.row_factory = sqlite3.Row

        rows = conn.execute("""

            SELECT * FROM windows_events

            ORDER BY timestamp DESC

            LIMIT ?

        """, (limit,)).fetchall()

    return [dict(row) for row in rows]


if __name__ == "__main__":

    initialize_event_database()

    print(get_event_stats())
