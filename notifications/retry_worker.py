
import time
import sqlite3

from database.db_manager import initialize_database

from notifications.notification_manager import (
    process_pending_notifications
)

CHECK_INTERVAL = 5


def start_worker():

    initialize_database()

    print("=" * 45)
    print("SOC EMAIL NOTIFICATION WORKER")
    print("=" * 45)
    print("Automatic email processing: Enabled")
    print("Automatic retry: Enabled")
    print("Maximum attempts: 3")
    print("Retry interval: 60 seconds")
    print("Press Ctrl+C to stop.")
    print("=" * 45)

    try:

        while True:

            try:

                processed = process_pending_notifications()

                if processed > 0:

                    print(
                        f"Notifications processed: "
                        f"{processed}"
                    )

            except sqlite3.Error as error:

                print(f"Database error: {error}")

            time.sleep(CHECK_INTERVAL)

    except KeyboardInterrupt:

        print("\nNotification worker stopped.")


if __name__ == "__main__":

    start_worker()
