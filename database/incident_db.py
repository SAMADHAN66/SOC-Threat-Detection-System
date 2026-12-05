
import sqlite3
import json

from pathlib import Path

from detection.mitre_mapping import get_mitre_mapping


DB_PATH = Path(__file__).resolve().parent / "soc_alerts.db"


def initialize_incident_database():

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        conn.execute("PRAGMA foreign_keys = ON")

        conn.execute("""

            CREATE TABLE IF NOT EXISTS incident_notes (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                alert_id INTEGER NOT NULL,

                analyst TEXT NOT NULL,

                note TEXT NOT NULL,

                created_at TEXT DEFAULT CURRENT_TIMESTAMP,

                FOREIGN KEY(alert_id)
                    REFERENCES alerts(id)

            )

        """)

    print("Incident investigation database initialized.")


def enrich_alert(alert):

    try:

        details = json.loads(
            alert.get("details") or "{}"
        )

    except (ValueError, TypeError):

        details = {}

    if not isinstance(details, dict):
        details = {}

    alert["evidence"] = details

    alert["mitre"] = get_mitre_mapping(
        alert["alert_type"]
    )

    if details.get("source") == "Live Windows Event":

        alert["origin"] = "Live Windows Event"

    elif alert["alert_type"] == "Email Integration Test":

        alert["origin"] = "Integration Test"

    else:

        alert["origin"] = "Legacy / Unverified"

    return alert


def get_all_incidents():

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        conn.row_factory = sqlite3.Row

        rows = conn.execute("""

            SELECT *
            FROM alerts
            ORDER BY id DESC

        """).fetchall()

    return [
        enrich_alert(dict(row))
        for row in rows
    ]


def get_incident(alert_id):

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        conn.row_factory = sqlite3.Row

        row = conn.execute("""

            SELECT *
            FROM alerts
            WHERE id = ?

        """, (alert_id,)).fetchone()

    if row is None:

        return None

    return enrich_alert(dict(row))


def get_incident_notes(alert_id):

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        conn.row_factory = sqlite3.Row

        rows = conn.execute("""

            SELECT *
            FROM incident_notes
            WHERE alert_id = ?
            ORDER BY id DESC

        """, (alert_id,)).fetchall()

    return [dict(row) for row in rows]


def add_incident_note(alert_id, analyst, note):

    analyst = analyst.strip()
    note = note.strip()

    if not analyst or not note:
        return False

    if len(analyst) > 100 or len(note) > 4000:
        return False

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        conn.execute("PRAGMA foreign_keys = ON")

        exists = conn.execute(
            "SELECT id FROM alerts WHERE id = ?",
            (alert_id,)
        ).fetchone()

        if exists is None:
            return False

        conn.execute("""

            INSERT INTO incident_notes
            (alert_id, analyst, note)

            VALUES (?, ?, ?)

        """, (alert_id, analyst, note))

    return True


def get_related_events(incident):

    evidence = incident.get("evidence", {})

    record_id = evidence.get("record_id")
    channel = evidence.get("channel")
    computer = evidence.get("computer")
    timestamp = evidence.get("timestamp")

    if not all([
        record_id is not None,
        channel,
        computer,
        timestamp
    ]):
        return []

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        conn.row_factory = sqlite3.Row

        rows = conn.execute("""

            SELECT *
            FROM windows_events

            WHERE record_id = ?
            AND channel = ?
            AND computer = ?
            AND timestamp = ?

            LIMIT 20

        """, (
            str(record_id),
            channel,
            computer,
            timestamp
        )).fetchall()

    return [dict(row) for row in rows]


if __name__ == "__main__":

    initialize_incident_database()

    incidents = get_all_incidents()

    print("Total incidents:", len(incidents))

    for incident in incidents:

        print(
            incident["id"],
            incident["alert_type"],
            incident["mitre"]["technique_id"]
        )

