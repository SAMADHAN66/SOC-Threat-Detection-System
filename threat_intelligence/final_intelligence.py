
import os
import json
import sqlite3
import ipaddress
import argparse
import requests

from pathlib import Path
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timezone, timedelta

from dotenv import load_dotenv


ROOT = Path(__file__).resolve().parents[1]

load_dotenv(ROOT / ".env")

ALERT_DB = ROOT / "database" / "soc_alerts.db"

INTEL_DB = ROOT / "database" / "final_intelligence.db"

API_URL = "https://api.abuseipdb.com/api/v2/check"

CACHE_HOURS = 24

MAX_API_REQUESTS = 10


# ==========================================
# IP ADDRESS VALIDATION
# ==========================================

def normalize_ip(value):

    try:

        ip = ipaddress.ip_address(
            str(value).strip()
        )

        if getattr(ip, "scope_id", None):
            return None

        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped

        return str(ip)

    except ValueError:

        return None


def is_public_ip(value):

    normalized = normalize_ip(value)

    if normalized is None:
        return False

    ip = ipaddress.ip_address(normalized)

    return (
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_reserved
        and not ip.is_multicast
        and not ip.is_link_local
        and not ip.is_unspecified
        and not getattr(ip, "is_site_local", False)
    )


# ==========================================
# INTELLIGENCE DATABASE
# ==========================================

def init_database():

    INTEL_DB.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with closing(sqlite3.connect(INTEL_DB)) as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS reputation (
                ip TEXT PRIMARY KEY,
                abuse_score INTEGER NOT NULL,
                country TEXT,
                isp TEXT,
                reports INTEGER,
                checked_at TEXT NOT NULL
            )
        """)

        conn.commit()


def get_cached_ip(ip):

    init_database()

    with closing(sqlite3.connect(INTEL_DB)) as conn:

        conn.row_factory = sqlite3.Row

        row = conn.execute("""
            SELECT *
            FROM reputation
            WHERE ip = ?
        """, (ip,)).fetchone()

    if row is None:
        return None

    result = dict(row)

    checked = datetime.fromisoformat(
        result["checked_at"]
    )

    age = datetime.now(timezone.utc) - checked

    if age >= timedelta(hours=CACHE_HOURS):
        return None

    result["status"] = "Cached"

    return result


def save_reputation(result):

    init_database()

    with closing(sqlite3.connect(INTEL_DB)) as conn:

        conn.execute("""
            INSERT INTO reputation (
                ip,
                abuse_score,
                country,
                isp,
                reports,
                checked_at
            )
            VALUES (?, ?, ?, ?, ?, ?)

            ON CONFLICT(ip) DO UPDATE SET
                abuse_score = excluded.abuse_score,
                country = excluded.country,
                isp = excluded.isp,
                reports = excluded.reports,
                checked_at = excluded.checked_at
        """, (
            result["ip"],
            result["abuse_score"],
            result["country"],
            result["isp"],
            result["reports"],
            result["checked_at"]
        ))

        conn.commit()


# ==========================================
# ABUSEIPDB INTEGRATION
# ==========================================

def check_ip(ip, allow_network=False):

    ip = normalize_ip(ip)

    if not is_public_ip(ip):

        return {
            "ip": ip,
            "status": "Non-public IP",
            "abuse_score": None
        }

    cached = get_cached_ip(ip)

    if cached:
        return cached

    if not allow_network:

        return {
            "ip": ip,
            "status": "Not checked",
            "abuse_score": None
        }

    api_key = os.getenv(
        "ABUSEIPDB_API_KEY", ""
    ).strip()

    if not api_key or api_key == "YOUR_ACTUAL_API_KEY":

        return {
            "ip": ip,
            "status": "API key missing",
            "abuse_score": None
        }

    try:

        response = requests.get(
            API_URL,
            headers={
                "Key": api_key,
                "Accept": "application/json"
            },
            params={
                "ipAddress": ip,
                "maxAgeInDays": 90
            },
            timeout=8,
            allow_redirects=False
        )

        if response.status_code == 429:

            return {
                "ip": ip,
                "status": "Rate limited",
                "abuse_score": None
            }

        if response.status_code != 200:

            return {
                "ip": ip,
                "status": f"HTTP {response.status_code}",
                "abuse_score": None
            }

        data = response.json()["data"]

        score = int(data["abuseConfidenceScore"])

        if not 0 <= score <= 100:
            raise ValueError("Invalid score")

        if normalize_ip(data["ipAddress"]) != ip:
            raise ValueError("Invalid response IP")

        reports = int(data.get("totalReports", 0))

        if reports < 0:
            raise ValueError("Invalid reports")

        result = {
            "ip": ip,
            "abuse_score": score,
            "country": data.get("countryCode") or "Unknown",
            "isp": data.get("isp") or "Unknown",
            "reports": reports,
            "checked_at": datetime.now(
                timezone.utc
            ).isoformat(),
            "status": "Checked"
        }

        save_reputation(result)

        return result

    except (
        requests.RequestException,
        ValueError,
        KeyError,
        TypeError
    ):

        return {
            "ip": ip,
            "status": "API error",
            "abuse_score": None
        }


# ==========================================
# READ EXISTING SOC ALERTS
# ==========================================

def load_soc_alerts():

    if not ALERT_DB.exists():

        raise FileNotFoundError(
            "Existing SOC alert database not found."
        )

    uri = ALERT_DB.as_uri() + "?mode=ro"

    with closing(
        sqlite3.connect(uri, uri=True)
    ) as conn:

        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT *
            FROM alerts
            ORDER BY id DESC
        """).fetchall()

    return [dict(row) for row in rows]


# ==========================================
# AUTOMATED RISK SCORING
# ==========================================

def calculate_risk(
    severity,
    alert_count=1,
    abuse_score=None,
    attack_types=1
):

    severity_weights = {
        "critical": 85,
        "high": 65,
        "medium": 40,
        "low": 15,
        "informational": 5
    }

    base = severity_weights.get(
        str(severity).lower().strip(),
        10
    )

    frequency = min(
        max(alert_count - 1, 0) * 3,
        15
    )

    diversity = min(
        max(attack_types - 1, 0) * 5,
        10
    )

    reputation = (
        int(abuse_score * 0.25)
        if abuse_score is not None
        else 0
    )

    return min(
        base + frequency + diversity + reputation,
        100
    )


def risk_level(score):

    if score >= 85:
        return "Critical"

    if score >= 65:
        return "High"

    if score >= 35:
        return "Medium"

    return "Low"


# ==========================================
# IOC IDENTIFICATION
# ==========================================

def extract_iocs(alerts):

    indicators = defaultdict(list)

    for alert in alerts:

        ip = normalize_ip(
            alert.get("source_ip")
        )

        if ip is not None:

            indicators[ip].append(alert)

    return indicators


def alert_type(alert):

    return (
        alert.get("alert_type")
        or alert.get("threat_type")
        or "Unknown"
    )


# ==========================================
# BASIC EVENT CORRELATION
# ==========================================

def correlate_alerts(alerts):

    groups = extract_iocs(alerts)

    correlations = []

    for ip, records in groups.items():

        types = sorted({
            alert_type(record)
            for record in records
        })

        if len(records) < 2:
            continue

        correlations.append({
            "source_ip": ip,
            "alert_count": len(records),
            "attack_types": types,
            "type_count": len(types),
            "correlation": (
                "Multiple alert types"
                if len(types) > 1
                else "Repeated alerts"
            )
        })

    return sorted(
        correlations,
        key=lambda item: item["alert_count"],
        reverse=True
    )


# ==========================================
# THREAT INTELLIGENCE ANALYSIS
# ==========================================

def analyze_threats():

    alerts = load_soc_alerts()

    groups = extract_iocs(alerts)

    severity_order = {
        "critical": 4,
        "high": 3,
        "medium": 2,
        "low": 1,
        "informational": 0
    }

    results = []

    for ip, records in groups.items():

        reputation = check_ip(
            ip,
            allow_network=False
        )

        types = sorted({
            alert_type(record)
            for record in records
        })

        highest_severity = max(
            [
                str(record.get("severity") or "Unknown")
                for record in records
            ],
            key=lambda value: severity_order.get(
                value.lower().strip(), -1
            )
        )

        score = calculate_risk(
            highest_severity,
            len(records),
            reputation.get("abuse_score"),
            len(types)
        )

        results.append({
            "ip": ip,
            "ip_type": (
                "Public"
                if is_public_ip(ip)
                else "Non-public"
            ),
            "alert_count": len(records),
            "attack_types": types,
            "severity": highest_severity,
            "abuse_score": reputation.get("abuse_score"),
            "reputation_status": reputation["status"],
            "country": reputation.get("country", "-"),
            "isp": reputation.get("isp", "-"),
            "risk_score": score,
            "risk_level": risk_level(score)
        })

    results.sort(
        key=lambda item: item["risk_score"],
        reverse=True
    )

    risks = Counter(
        item["risk_level"]
        for item in results
    )

    correlations = correlate_alerts(alerts)

    stats = {
        "total_alerts": len(alerts),
        "total_iocs": len(results),
        "public_ips": sum(
            item["ip_type"] == "Public"
            for item in results
        ),
        "critical_risk": risks["Critical"],
        "high_risk": risks["High"],
        "medium_risk": risks["Medium"],
        "low_risk": risks["Low"],
        "correlations": len(correlations),
        "reputation_checked": sum(
            item["abuse_score"] is not None
            for item in results
        )
    }

    return {
        "statistics": stats,
        "indicators": results,
        "correlations": correlations
    }


# ==========================================
# OPTIONAL EXTERNAL IP ENRICHMENT
# ==========================================

def enrich_public_ips():

    alerts = load_soc_alerts()

    groups = extract_iocs(alerts)

    requests_used = 0

    results = []

    for ip in sorted(groups):

        if not is_public_ip(ip):
            continue

        cached = get_cached_ip(ip)

        if cached:

            results.append(cached)
            continue

        if requests_used >= MAX_API_REQUESTS:
            break

        requests_used += 1

        result = check_ip(
            ip,
            allow_network=True
        )

        results.append(result)

        if result["status"] != "Checked":
            break

    return {
        "attempted_checks": requests_used,
        "results": results
    }


# ==========================================
# COMMAND LINE INTERFACE
# ==========================================

if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="SOC Threat Intelligence"
    )

    group = parser.add_mutually_exclusive_group()

    group.add_argument("--ip")

    group.add_argument(
        "--enrich",
        action="store_true"
    )

    args = parser.parse_args()

    init_database()

    if args.ip:

        output = check_ip(
            args.ip,
            allow_network=True
        )

    elif args.enrich:

        output = enrich_public_ips()

    else:

        output = analyze_threats()

    print(json.dumps(output, indent=4))
