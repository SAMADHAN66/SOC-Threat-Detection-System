
import sqlite3
import json

from pathlib import Path
from collections import Counter
from contextlib import closing

from threat_intelligence.mitre_mapping import (
    map_all_alerts
)


ROOT = Path(__file__).resolve().parents[1]

DB_PATH = ROOT / "database" / "soc_alerts.db"


def load_alerts():

    if not DB_PATH.is_file():
        raise FileNotFoundError(
            "SOC alerts database not found."
        )

    with closing(sqlite3.connect(
        DB_PATH.as_uri() + "?mode=ro",
        uri=True
    )) as conn:

        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT *
            FROM alerts
            ORDER BY id DESC
        """).fetchall()

        alerts = []

        for row in rows:

            alert = dict(row)

            # Support both database column names
            alert["threat_type"] = (
                alert.get("threat_type")
                or alert.get("alert_type")
                or "Unknown Alert"
            )

            alerts.append(alert)

        return alerts


def get_mitre_alerts():

    alerts = load_alerts()

    enriched = map_all_alerts(alerts)

    allowed_fields = [
        "id",
        "timestamp",
        "threat_type",
        "severity",
        "technique_id",
        "technique_name",
        "tactic",
        "mapping_status",
        "mapping_confidence",
        "url"
    ]

    return [
        {
            key: alert.get(key)
            for key in allowed_fields
        }
        for alert in enriched
    ]


def get_mitre_statistics():

    alerts = get_mitre_alerts()

    mapped = [
        alert for alert in alerts
        if alert["mapping_status"] == "Mapped"
    ]

    techniques = Counter(
        alert["technique_id"]
        for alert in mapped
    )

    tactics = Counter(
        alert["tactic"]
        for alert in mapped
    )

    total = len(alerts)

    return {
        "total_alerts": total,

        "mapped_alerts": len(mapped),

        "unmapped_alerts": total - len(mapped),

        "unique_techniques": len(techniques),

        "mapping_coverage": round(
            len(mapped) / total * 100, 2
        ) if total else 0,

        "technique_distribution": dict(techniques),

        "tactic_distribution": dict(tactics)
    }


if __name__ == "__main__":

    print("=" * 55)
    print("MITRE ATT&CK INTELLIGENCE SERVICE")
    print("=" * 55)

    print(json.dumps(
        get_mitre_statistics(),
        indent=4
    ))

    print("=" * 55)
    print("MITRE database integration successful.")
