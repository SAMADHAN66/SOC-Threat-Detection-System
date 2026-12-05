
import sqlite3

from threat_intelligence.mitre_mapping import (
    map_alert,
    map_all_alerts
)

from threat_intelligence import mitre_service


def test_brute_force_mapping():

    result = map_alert({
        "threat_type": "Potential Brute Force Attack"
    })

    assert result["technique_id"] == "T1110"
    assert result["tactic"] == "Credential Access"


def test_powershell_mapping():

    result = map_alert({
        "threat_type": "Suspicious PowerShell Activity"
    })

    assert result["technique_id"] == "T1059.001"
    assert result["tactic"] == "Execution"


def test_live_powershell_mapping():

    result = map_alert({
        "threat_type": "Live Suspicious PowerShell Activity"
    })

    assert result["technique_id"] == "T1059.001"
    assert result["mapping_status"] == "Mapped"


def test_port_scan_mapping():

    result = map_alert({
        "threat_type": "Potential Port Scan"
    })

    assert result["technique_id"] == "T1046"
    assert result["tactic"] == "Discovery"


def test_file_integrity_unmapped():

    result = map_alert({
        "threat_type": "File Integrity Alert"
    })

    assert result["technique_id"] is None
    assert result["mapping_status"] == "Unmapped"


def test_monitored_file_created():

    result = map_alert({
        "threat_type": "Monitored File Created"
    })

    assert result["mapping_status"] == "Unmapped"


def test_email_integration_unmapped():

    result = map_alert({
        "threat_type": "Email Integration Test"
    })

    assert result["mapping_status"] == "Unmapped"


def test_unknown_alert():

    result = map_alert({
        "threat_type": "Unknown Security Event"
    })

    assert result["mapping_status"] == "Unmapped"


def test_case_insensitive_mapping():

    result = map_alert({
        "threat_type": "POTENTIAL BRUTE FORCE ATTACK"
    })

    assert result["technique_id"] == "T1110"


def test_empty_alert():

    result = map_alert({})

    assert result["mapping_status"] == "Unmapped"


def test_original_alert_preserved():

    original = {
        "id": 1,
        "threat_type": "Potential Port Scan",
        "severity": "Medium"
    }

    result = map_alert(original)

    assert result["id"] == 1
    assert result["severity"] == "Medium"
    assert "technique_id" not in original


def test_multiple_alerts():

    alerts = [
        {"threat_type": "Potential Brute Force Attack"},
        {"threat_type": "Suspicious PowerShell Activity"},
        {"threat_type": "Live Suspicious PowerShell Activity"},
        {"threat_type": "Potential Port Scan"},
        {"threat_type": "File Integrity Alert"}
    ]

    results = map_all_alerts(alerts)

    mapped = [
        alert for alert in results
        if alert["mapping_status"] == "Mapped"
    ]

    assert len(results) == 5
    assert len(mapped) == 4


def test_database_integration(tmp_path, monkeypatch):

    db_path = tmp_path / "test_alerts.db"

    conn = sqlite3.connect(db_path)

    try:

        conn.execute("""
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY,
                alert_type TEXT,
                source_ip TEXT,
                severity TEXT,
                timestamp TEXT,
                status TEXT,
                details TEXT
            )
        """)

        conn.executemany("""
            INSERT INTO alerts
            (alert_type, severity)
            VALUES (?, ?)
        """, [
            ("Potential Brute Force Attack", "High"),
            ("Suspicious PowerShell Activity", "High"),
            ("Live Suspicious PowerShell Activity", "High"),
            ("Potential Port Scan", "Medium"),
            ("File Integrity Alert", "Medium"),
            ("Email Integration Test", "High")
        ])

        conn.commit()

    finally:
        conn.close()

    monkeypatch.setattr(
        mitre_service,
        "DB_PATH",
        db_path
    )

    stats = mitre_service.get_mitre_statistics()

    assert stats["total_alerts"] == 6
    assert stats["mapped_alerts"] == 4
    assert stats["unmapped_alerts"] == 2
    assert stats["unique_techniques"] == 3
    assert stats["mapping_coverage"] == 66.67

    assert stats["technique_distribution"] == {
        "T1110": 1,
        "T1059.001": 2,
        "T1046": 1
    }


def test_empty_database(tmp_path, monkeypatch):

    db_path = tmp_path / "empty_alerts.db"

    conn = sqlite3.connect(db_path)

    try:

        conn.execute("""
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY,
                alert_type TEXT,
                severity TEXT
            )
        """)

        conn.commit()

    finally:
        conn.close()

    monkeypatch.setattr(
        mitre_service,
        "DB_PATH",
        db_path
    )

    stats = mitre_service.get_mitre_statistics()

    assert stats["total_alerts"] == 0
    assert stats["mapped_alerts"] == 0
    assert stats["mapping_coverage"] == 0
