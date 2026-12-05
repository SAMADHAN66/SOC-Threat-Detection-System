
import sqlite3

from pathlib import Path
from datetime import datetime, timezone


DB_PATH = Path(__file__).resolve().parent / "soc_alerts.db"

VALID_CLASSIFICATIONS = (
    "Unclassified",
    "True Positive",
    "False Positive"
)


def initialize_classification_database():

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        conn.execute("PRAGMA foreign_keys = ON")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS alert_classifications (

                alert_id INTEGER PRIMARY KEY,

                classification TEXT NOT NULL CHECK (
                    classification IN (
                        'Unclassified',
                        'True Positive',
                        'False Positive'
                    )
                ),

                analyst TEXT NOT NULL,

                reason TEXT NOT NULL,

                updated_at TEXT NOT NULL,

                FOREIGN KEY(alert_id) REFERENCES alerts(id)

            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS classification_history (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                alert_id INTEGER NOT NULL,

                old_classification TEXT NOT NULL,

                new_classification TEXT NOT NULL,

                analyst TEXT NOT NULL,

                reason TEXT NOT NULL,

                created_at TEXT NOT NULL,

                FOREIGN KEY(alert_id) REFERENCES alerts(id)

            )
        """)

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_classification_history
            ON classification_history(alert_id)
        """)

    print("Alert classification database initialized.")


def classify_alert(
    alert_id,
    classification,
    analyst,
    reason
):

    analyst = analyst.strip()
    reason = reason.strip()

    if classification not in VALID_CLASSIFICATIONS:
        return False

    if not analyst or len(analyst) > 100:
        return False

    if not reason or len(reason) > 2000:
        return False

    now = datetime.now(timezone.utc).isoformat()

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        conn.execute("PRAGMA foreign_keys = ON")

        conn.execute("BEGIN IMMEDIATE")

        alert = conn.execute(
            "SELECT id FROM alerts WHERE id = ?",
            (alert_id,)
        ).fetchone()

        if alert is None:
            return False

        previous = conn.execute("""
            SELECT classification
            FROM alert_classifications
            WHERE alert_id = ?
        """, (alert_id,)).fetchone()

        old_classification = (
            previous[0]
            if previous
            else "Unclassified"
        )

        conn.execute("""
            INSERT INTO alert_classifications (
                alert_id,
                classification,
                analyst,
                reason,
                updated_at
            )

            VALUES (?, ?, ?, ?, ?)

            ON CONFLICT(alert_id) DO UPDATE SET

                classification = excluded.classification,
                analyst = excluded.analyst,
                reason = excluded.reason,
                updated_at = excluded.updated_at

        """, (
            alert_id,
            classification,
            analyst,
            reason,
            now
        ))

        conn.execute("""
            INSERT INTO classification_history (
                alert_id,
                old_classification,
                new_classification,
                analyst,
                reason,
                created_at
            )

            VALUES (?, ?, ?, ?, ?, ?)

        """, (
            alert_id,
            old_classification,
            classification,
            analyst,
            reason,
            now
        ))

    return True


def get_classified_alerts():

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT

                a.id,
                a.alert_type,
                a.source_ip,
                a.severity,
                a.timestamp,
                a.status,

                COALESCE(
                    c.classification,
                    'Unclassified'
                ) AS classification,

                c.analyst,
                c.reason,
                c.updated_at

            FROM alerts a

            LEFT JOIN alert_classifications c
                ON a.id = c.alert_id

            ORDER BY a.id DESC

        """).fetchall()

    return [dict(row) for row in rows]


def get_classification_stats():

    alerts = get_classified_alerts()

    total = len(alerts)

    true_positive = sum(
        1 for alert in alerts
        if alert["classification"] == "True Positive"
    )

    false_positive = sum(
        1 for alert in alerts
        if alert["classification"] == "False Positive"
    )

    classified = true_positive + false_positive

    unclassified = total - classified

    false_positive_percentage = (
        round(false_positive / classified * 100, 2)
        if classified
        else None
    )

    return {

        "total": total,

        "true_positive": true_positive,

        "false_positive": false_positive,

        "unclassified": unclassified,

        "classified": classified,

        "false_positive_percentage":
            false_positive_percentage

    }


def get_classification_history():

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT
                h.*,
                a.alert_type

            FROM classification_history h

            JOIN alerts a
                ON h.alert_id = a.id

            ORDER BY h.id DESC

        """).fetchall()

    return [dict(row) for row in rows]


if __name__ == "__main__":

    initialize_classification_database()

    print(get_classification_stats())
