
import sqlite3
import pytest

from unittest.mock import Mock
from datetime import datetime, timezone

from threat_intelligence import final_intelligence as intel


@pytest.fixture(autouse=True)
def isolated_database(tmp_path, monkeypatch):

    monkeypatch.setattr(
        intel,
        "INTEL_DB",
        tmp_path / "test_intelligence.db"
    )

    monkeypatch.setattr(
        intel.requests,
        "get",
        Mock(side_effect=AssertionError(
            "Unexpected external API request"
        ))
    )


@pytest.mark.parametrize("ip", [
    "192.168.1.1",
    "10.0.0.1",
    "127.0.0.1",
    "224.0.0.1",
    "203.0.113.10",
    "invalid"
])
def test_non_public_ip(ip):

    assert intel.is_public_ip(ip) is False


def test_public_ip():

    assert intel.is_public_ip("8.8.8.8") is True


def test_private_ip_skipped():

    result = intel.check_ip(
        "192.168.1.1",
        allow_network=True
    )

    assert result["status"] == "Non-public IP"

    assert result["abuse_score"] is None


def test_risk_score():

    score = intel.calculate_risk(
        "high", 5, 80, 2
    )

    assert score == 100


def test_risk_limit():

    assert intel.calculate_risk(
        "critical", 100, 100, 20
    ) == 100


def test_risk_levels():

    assert intel.risk_level(90) == "Critical"

    assert intel.risk_level(70) == "High"

    assert intel.risk_level(40) == "Medium"

    assert intel.risk_level(10) == "Low"


def test_ioc_extraction():

    alerts = [
        {"source_ip": "192.168.1.1"},
        {"source_ip": "192.168.1.1"},
        {"source_ip": "invalid"}
    ]

    groups = intel.extract_iocs(alerts)

    assert len(groups) == 1

    assert len(groups["192.168.1.1"]) == 2


def test_correlation():

    alerts = [
        {
            "source_ip": "192.168.1.1",
            "alert_type": "Brute Force"
        },
        {
            "source_ip": "192.168.1.1",
            "alert_type": "Port Scan"
        }
    ]

    results = intel.correlate_alerts(alerts)

    assert len(results) == 1

    assert results[0]["type_count"] == 2

    assert results[0]["alert_count"] == 2


def test_reputation_cache():

    intel.save_reputation({
        "ip": "8.8.8.8",
        "abuse_score": 20,
        "country": "US",
        "isp": "Test ISP",
        "reports": 1,
        "checked_at": datetime.now(
            timezone.utc
        ).isoformat()
    })

    result = intel.get_cached_ip("8.8.8.8")

    assert result["status"] == "Cached"

    assert result["abuse_score"] == 20


def test_api_success(monkeypatch):

    monkeypatch.setenv(
        "ABUSEIPDB_API_KEY",
        "fake-test-key"
    )

    response = Mock()

    response.status_code = 200

    response.json.return_value = {
        "data": {
            "ipAddress": "8.8.8.8",
            "abuseConfidenceScore": 80,
            "countryCode": "US",
            "isp": "Test ISP",
            "totalReports": 5
        }
    }

    monkeypatch.setattr(
        intel.requests,
        "get",
        Mock(return_value=response)
    )

    result = intel.check_ip(
        "8.8.8.8",
        allow_network=True
    )

    assert result["abuse_score"] == 80

    assert result["status"] == "Checked"


def test_rate_limit(monkeypatch):

    monkeypatch.setenv(
        "ABUSEIPDB_API_KEY",
        "fake-test-key"
    )

    response = Mock()

    response.status_code = 429

    monkeypatch.setattr(
        intel.requests,
        "get",
        Mock(return_value=response)
    )

    result = intel.check_ip(
        "8.8.8.8",
        allow_network=True
    )

    assert result["status"] == "Rate limited"

    assert result["abuse_score"] is None


def test_no_external_request_by_default():

    result = intel.check_ip("8.8.8.8")

    assert result["status"] == "Not checked"


def test_database_integration(tmp_path, monkeypatch):

    db = tmp_path / "test_alerts.db"

    with sqlite3.connect(db) as conn:

        conn.execute("""
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY,
                alert_type TEXT,
                source_ip TEXT,
                severity TEXT
            )
        """)

        conn.execute("""
            INSERT INTO alerts
            VALUES (
                1,
                'Brute Force',
                '192.168.1.1',
                'High'
            )
        """)

    monkeypatch.setattr(
        intel,
        "ALERT_DB",
        db
    )

    result = intel.analyze_threats()

    assert result["statistics"]["total_alerts"] == 1

    assert result["statistics"]["total_iocs"] == 1

    assert result["statistics"]["high_risk"] == 1
