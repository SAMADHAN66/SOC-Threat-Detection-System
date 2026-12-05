# Advanced SOC Threat Detection & Incident Monitoring System

![Python](https://img.shields.io/badge/Python-3.13-blue)
![Flask](https://img.shields.io/badge/Framework-Flask-green)
![SQLite](https://img.shields.io/badge/Database-SQLite-blue)
![Tests](https://img.shields.io/badge/Tests-32%20Passed-brightgreen)
![Version](https://img.shields.io/badge/Version-1.0-orange)

## Project Overview

A Python-based Security Operations Center (SOC) prototype designed for real-time security monitoring, threat detection, incident investigation and threat intelligence analysis.

The system collects Windows Security, PowerShell and Sysmon events, applies rule-based detection techniques and provides a centralized dashboard for security alert management.

## Key Features

### Security Monitoring
- Live Windows Security event monitoring
- PowerShell and Sysmon log collection
- Continuous background monitoring
- System health monitoring
- Automatic dashboard refresh

### Threat Detection
- Brute force attack detection
- Suspicious PowerShell activity detection
- Port scan detection
- File integrity monitoring

### Threat Intelligence
- MITRE ATT&CK technique mapping
- Optional AbuseIPDB IP reputation integration
- IP indicator identification
- Automated heuristic risk scoring
- Source IP-based event correlation
- IP reputation caching

### Incident Management
- Security alert classification
- False positive management
- Incident investigation
- Gmail SMTP notifications
- Email delivery history and retry management

## Technologies Used

| Category | Technology |
|---|---|
| Programming | Python |
| Web Framework | Flask |
| Database | SQLite |
| Frontend | HTML, CSS, JavaScript |
| Security Monitoring | Windows Event Logs, Sysmon |
| Threat Intelligence | MITRE ATT&CK, AbuseIPDB |
| Notifications | Gmail SMTP |
| Testing | Pytest |
| Version Control | Git and GitHub |

## System Architecture

```mermaid
flowchart TD
    A[Windows Security Logs] --> D[Log Collector]
    B[PowerShell Logs] --> D
    C[Sysmon Logs] --> D
    D --> E[Threat Detection Engine]
    E --> F[SQLite Database]
    F --> G[MITRE ATT&CK Mapping]
    F --> H[Threat Intelligence]
    H --> I[Risk Scoring]
    H --> J[Event Correlation]
    F --> K[Incident Investigation]
    F --> L[Email Notification Worker]
    G --> M[SOC Dashboard]
    I --> M
    J --> M
    K --> M
```

## Project Structure

```text
SOC-Threat-Detection-System/
├── collector/
├── detection/
├── database/
├── dashboard/
├── threat_intelligence/
├── tests/
├── docs/
├── start_soc.py
├── monitor.py
├── web_app.py
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

## Installation

### Prerequisites

- Windows 10 or Windows 11
- Python 3.13
- Git
- Sysmon for Sysmon event collection
- Appropriate Windows event log permissions
- Optional AbuseIPDB API key
- Optional Gmail SMTP credentials

### Create Virtual Environment

```cmd
python -m venv venv
venv\Scripts\activate.bat
```

### Install Dependencies

```cmd
python -m pip install -r requirements.txt
```

### Environment Configuration

```cmd
copy .env.example .env
```

Configure the required environment variables locally. Never publish real credentials.

### Start the SOC System

Open an appropriately authorized Windows CMD session and execute:

```cmd
python start_soc.py
```

## Dashboard

Main dashboard:

http://127.0.0.1:5000/

MITRE ATT&CK:

http://127.0.0.1:5000/mitre

Threat Intelligence:

http://127.0.0.1:5000/threat-intelligence

Alert Classification:

http://127.0.0.1:5000/classification

Email Notifications:

http://127.0.0.1:5000/notifications

## Automated Testing

```cmd
python -m pytest tests/test_mitre.py tests/test_final_intelligence.py -v
```

| Testing Module | Passed |
|---|---:|
| MITRE ATT&CK | 14 |
| Threat Intelligence | 18 |
| Total | 32 |

Recorded test execution: 32 passed in 2.79 seconds.

External API responses are mocked in automated tests. Live API connectivity requires separate verification.

## Security Considerations

- Credentials are stored locally and excluded from version control.
- Private IP addresses are excluded from external reputation lookups.
- External enrichment requires explicit initiation.
- Threat intelligence scores require analyst validation.
- Local databases and sensitive event logs are excluded from public distribution.

## Project Limitations

This project is an educational SOC prototype rather than a production-grade SIEM. Risk scoring is heuristic, and event correlation groups historical alerts by source IP.

## Future Enhancements

- VirusTotal integration
- Wazuh SIEM integration
- Advanced SOAR automation
- Time-based attack correlation
- Role-based access control
- Advanced detection engineering

## Disclaimer

This project is intended for educational purposes, authorized security monitoring and cybersecurity research.

## Release

Version 1.0.0