
MITRE_TECHNIQUES = {
    "T1110": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "description": (
            "Repeated authentication attempts "
            "to obtain access to an account."
        ),
        "url": "https://attack.mitre.org/techniques/T1110/"
    },

    "T1059.001": {
        "technique_id": "T1059.001",
        "technique_name": "PowerShell",
        "tactic": "Execution",
        "description": (
            "Potential abuse of PowerShell "
            "to execute commands or scripts."
        ),
        "url": "https://attack.mitre.org/techniques/T1059/001/"
    },

    "T1046": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "description": (
            "Potential discovery of available "
            "network services and ports."
        ),
        "url": "https://attack.mitre.org/techniques/T1046/"
    }
}


RULE_MAPPING = {
    "potential brute force attack": "T1110",
    "brute force attack": "T1110",
    "brute force": "T1110",

    "suspicious powershell activity": "T1059.001",
    "live suspicious powershell activity": "T1059.001",
    "suspicious powershell": "T1059.001",
    "powershell attack": "T1059.001",

    "potential port scan": "T1046",
    "port scan": "T1046",
    "port scanning": "T1046"
}


def map_alert(alert):

    threat_type = str(
        alert.get("threat_type") or ""
    ).strip().casefold()

    technique_id = RULE_MAPPING.get(threat_type)

    enriched = dict(alert)

    if technique_id:
        enriched.update(
            MITRE_TECHNIQUES[technique_id]
        )

        enriched["mapping_status"] = "Mapped"
        enriched["mapping_confidence"] = "Rule-based"

    else:
        enriched.update({
            "technique_id": None,
            "technique_name": "Unmapped",
            "tactic": "Undetermined",
            "description": (
                "Additional investigation required."
            ),
            "url": None,
            "mapping_status": "Unmapped",
            "mapping_confidence": "Unknown"
        })

    return enriched


def map_all_alerts(alerts):

    return [
        map_alert(alert)
        for alert in alerts
    ]


if __name__ == "__main__":

    sample = {
        "threat_type": "Potential Brute Force Attack",
        "severity": "High"
    }

    result = map_alert(sample)

    print("=" * 50)
    print("MITRE ATT&CK MAPPING ENGINE")
    print("=" * 50)

    for key, value in result.items():
        print(f"{key}: {value}")

    print("=" * 50)
    print("MITRE mapping completed successfully.")
