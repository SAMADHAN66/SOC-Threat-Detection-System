
import time
import logging

from pathlib import Path
from logging.handlers import RotatingFileHandler

from collector.windows_collector import (
    collect_windows_events
)

from detection.windows_detection import (
    detect_windows_threats
)

from database.db_manager import (
    initialize_database,
    save_alerts
)

from database.windows_event_db import (
    initialize_event_database,
    save_windows_events,
    get_event_stats
)

from database.health_db import (
    initialize_health_database,
    update_health,
    SCAN_INTERVAL
)


BASE_DIR = Path(__file__).resolve().parent

REPORT_DIR = BASE_DIR / "reports"

REPORT_DIR.mkdir(exist_ok=True)


logging.basicConfig(

    level=logging.INFO,

    format="%(asctime)s | %(levelname)s | %(message)s",

    handlers=[

        RotatingFileHandler(
            REPORT_DIR / "monitoring.log",
            maxBytes=5_000_000,
            backupCount=3,
            encoding="utf-8"
        ),

        logging.StreamHandler()

    ]

)

logger = logging.getLogger("SOC-Monitor")


# SECURITY EVENT MONITORING

def scan_security_logs():

    events = collect_windows_events(minutes=15)

    if events is None:

        raise RuntimeError(
            "Windows event collector returned no result."
        )

    new_events = save_windows_events(events)

    alerts = detect_windows_threats(events)

    new_alerts = save_alerts(alerts)

    stats = get_event_stats()

    total_events = stats["total"]

    update_health(

        status="ONLINE" if events else "DEGRADED",

        collected_events=len(events),

        new_events=new_events,

        new_alerts=new_alerts,

        total_events=total_events,

        error_message=None if events else (
            "No events returned. Check collector permissions."
        )

    )

    logger.info(
        "Collected: %s | New events: %s | "
        "Detected alerts: %s | New alerts: %s",
        len(events),
        new_events,
        len(alerts),
        new_alerts
    )

    logger.info(
        "Total stored events: %s",
        total_events
    )

    logger.info(
        "Monitoring heartbeat updated: %s",
        "ONLINE" if events else "DEGRADED"
    )

    if new_alerts > 0:

        logger.warning(
            "%s new security alerts detected.",
            new_alerts
        )

        logger.info(
            "Email notifications added to queue."
        )


# CONTINUOUS MONITORING ENGINE

def start_monitoring():

    initialize_database()

    initialize_event_database()

    initialize_health_database()

    update_health(status="STARTING")

    logger.info("=" * 60)

    logger.info(
        "ADVANCED SOC MONITORING ENGINE"
    )

    logger.info("=" * 60)

    logger.info(
        "Monitoring mode: Live Windows Events"
    )

    logger.info(
        "Scan interval: %s seconds",
        SCAN_INTERVAL
    )

    logger.info(
        "Sources: Security, PowerShell, Sysmon"
    )

    logger.info(
        "SQLite event storage enabled."
    )

    logger.info(
        "Email notification queue enabled."
    )

    logger.info(
        "Monitoring health tracking enabled."
    )

    try:

        while True:

            try:

                scan_security_logs()

            except Exception as error:

                logger.exception(
                    "Monitoring error: %s",
                    error
                )

                try:

                    update_health(
                        status="DEGRADED",
                        error_message=str(error)[:1000]
                    )

                except Exception:

                    logger.exception(
                        "Unable to update monitoring health."
                    )

            time.sleep(SCAN_INTERVAL)

    except KeyboardInterrupt:

        logger.info(
            "Monitoring shutdown requested."
        )

    finally:

        try:

            update_health(status="OFFLINE")

        except Exception:

            logger.exception(
                "Unable to record shutdown status."
            )

        logger.info(
            "Monitoring engine stopped."
        )


if __name__ == "__main__":

    start_monitoring()
