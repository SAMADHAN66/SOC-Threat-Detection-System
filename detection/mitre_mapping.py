
MITRE_MAPPING = {

    "Potential Brute Force Attack": {
        "technique_id": "T1110",
        "technique": "Brute Force",
        "tactic": "Credential Access",
        "description": (
            "Repeated authentication failures "
            "may indicate password guessing."
        ),
        "url": "https://attack.mitre.org/techniques/T1110/"
    },

    "Suspicious PowerShell Activity": {
        "technique_id": "T1059.001",
        "technique": "PowerShell",
        "tactic": "Execution",
        "description": (
            "Suspicious PowerShell command patterns "
            "may indicate script-based execution."
        ),
        "url": "https://attack.mitre.org/techniques/T1059/001/"
    },

    "Potential Port Scan": {
        "technique_id": "T1046",
        "technique": "Network Service Discovery",
        "tactic": "Discovery",
        "description": (
            "Connections to multiple ports may "
            "indicate network service discovery."
        ),
        "url": "https://attack.mitre.org/techniques/T1046/"
    },

    "Windows Security Log Cleared": {
        "technique_id": "T1070.001",
        "technique": "Clear Windows Event Logs",
        "tactic": "Defense Evasion",
        "description": (
            "Security event log clearing may "
            "indicate removal of forensic evidence."
        ),
        "url": "https://attack.mitre.org/techniques/T1070/001/"
    }
}


MITRE_MAPPING["Live Potential Brute Force Attack"] = (
    MITRE_MAPPING["Potential Brute Force Attack"]
)

MITRE_MAPPING["Live Suspicious PowerShell Activity"] = (
    MITRE_MAPPING["Suspicious PowerShell Activity"]
)


def get_mitre_mapping(alert_type):

    mapping = MITRE_MAPPING.get(alert_type)

    if mapping:
        return {
            **mapping,
            "confidence": "Potential technique"
        }

    return {
        "technique_id": "Unmapped",
        "technique": "Unclassified",
        "tactic": "Unclassified",
        "description": (
            "Additional evidence is required "
            "to identify an ATT&CK technique."
        ),
        "confidence": "Not classified",
        "url": None
    }


if __name__ == "__main__":

    for alert_type in MITRE_MAPPING:

        mapping = get_mitre_mapping(alert_type)

        print(
            alert_type,
            "|",
            mapping["technique_id"],
            "|",
            mapping["tactic"]
        )

    print("MITRE ATT&CK mapping loaded successfully.")
