
import sqlite3
import json

from database.db_manager import DB_PATH
from notifications.email_alert import send_email_alert

MAX_ATTEMPTS = 3
RETRY_INTERVAL = 60


def get_notification_history():

    with sqlite3.connect(DB_PATH) as conn:

        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT * FROM email_notifications
            ORDER BY id DESC
        """).fetchall()

    return [dict(row) for row in rows]


def get_notification_stats():

    notifications = get_notification_history()

    return {
        "total": len(notifications),

        "sent": sum(
            n["status"] == "Sent"
            for n in notifications
        ),

        "failed": sum(
            n["status"] == "Failed"
            for n in notifications
        ),

        "pending": sum(
            n["status"] == "Pending"
            for n in notifications
        ),

        "sending": sum(
            n["status"] == "Sending"
            for n in notifications
        )
    }


def claim_next_notification():

    with sqlite3.connect(DB_PATH) as conn:

        conn.row_factory = sqlite3.Row

        conn.execute("BEGIN IMMEDIATE")

        notification = conn.execute("""
            SELECT
                n.id,
                n.attempts,
                a.details,
                a.status AS alert_status
            FROM email_notifications n
            JOIN alerts a ON n.alert_id = a.id
            WHERE n.attempts < ?
            AND (
                n.status = 'Pending'
                OR (
                    n.status = 'Failed'
                    AND n.last_attempt <=
                        datetime('now', ?)
                )
            )
            ORDER BY n.id
            LIMIT 1
        """, (
            MAX_ATTEMPTS,
            f"-{RETRY_INTERVAL} seconds"
        )).fetchone()

        if notification is None:
            return None

        conn.execute("""
            UPDATE email_notifications
            SET status = 'Sending',
                attempts = attempts + 1,
                last_attempt = CURRENT_TIMESTAMP
            WHERE id = ?
        """, (notification["id"],))

        return dict(notification)


def process_notification():

    notification = claim_next_notification()

    if notification is None:
        return False

    notification_id = notification["id"]
    attempt = notification["attempts"] + 1

    print(
        f"Notification {notification_id}: "
        f"Attempt {attempt}/{MAX_ATTEMPTS}"
    )

    try:

        alert = json.loads(notification["details"])

        alert["status"] = notification["alert_status"]

        success = send_email_alert(alert)

    except Exception:
        success = False

    with sqlite3.connect(DB_PATH) as conn:

        if success:

            conn.execute("""
                UPDATE email_notifications
                SET status = 'Sent',
                    sent_at = CURRENT_TIMESTAMP,
                    error_message = NULL
                WHERE id = ?
            """, (notification_id,))

            print("Notification status: Sent")

        else:

            conn.execute("""
                UPDATE email_notifications
                SET status = 'Failed',
                    error_message = 'SMTP submission failed'
                WHERE id = ?
            """, (notification_id,))

            print("Notification status: Failed")

            if attempt < MAX_ATTEMPTS:

                print(
                    f"Retry eligible after "
                    f"{RETRY_INTERVAL} seconds."
                )

            else:
                print("Maximum retry limit reached.")

    return True


def process_pending_notifications():

    processed = 0

    while process_notification():
        processed += 1

    return processed

