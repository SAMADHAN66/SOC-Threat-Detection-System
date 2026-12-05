from threat_intelligence.final_intelligence import (
    analyze_threats
)
from flask import render_template, jsonify
from threat_intelligence.mitre_service import (
    get_mitre_alerts,
    get_mitre_statistics
)
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    Response
)

from pathlib import Path
from collections import Counter

import csv
import io

from incident_routes import register_incident_routes
from health_routes import register_health_routes
from classification_routes import register_classification_routes

from database.db_manager import (
    initialize_database,
    get_all_alerts,
    update_alert_status
)

from notifications.notification_manager import (
    get_notification_history,
    get_notification_stats
)

from database.windows_event_db import (
    initialize_event_database,
    get_event_stats,
    get_recent_events
)


BASE_DIR = Path(__file__).resolve().parent


app = Flask(
    __name__,
    template_folder=str(
        BASE_DIR / "dashboard" / "templates"
    ),
    static_folder=str(
        BASE_DIR / "dashboard" / "static"
    )
)


initialize_database()

initialize_event_database()


# MAIN DASHBOARD

@app.route("/")
def dashboard():

    alerts = get_all_alerts()

    threat_counts = Counter(
        alert["alert_type"] for alert in alerts
    )

    severity_counts = Counter(
        alert["severity"] for alert in alerts
    )

    return render_template(

        "index.html",

        alerts=alerts,

        total_alerts=len(alerts),

        high_alerts=severity_counts.get("High", 0),

        medium_alerts=severity_counts.get("Medium", 0),

        open_alerts=sum(
            1 for alert in alerts
            if alert["status"] == "Open"
        ),

        threat_labels=list(threat_counts.keys()),

        threat_values=list(threat_counts.values()),

        severity_labels=list(severity_counts.keys()),

        severity_values=list(severity_counts.values())

    )


# ALERT STATUS UPDATE

@app.route(
    "/update-status/<int:alert_id>",
    methods=["POST"]
)
def update_status(alert_id):

    status = request.form.get("status")

    if status not in [
        "Open",
        "Investigating",
        "Resolved"
    ]:

        return "Invalid status", 400

    if not update_alert_status(alert_id, status):

        return "Alert not found", 404

    return redirect(url_for("dashboard"))


# EXPORT SECURITY REPORT

@app.route("/export")
def export_report():

    alerts = get_all_alerts()

    output = io.StringIO()

    writer = csv.writer(output)

    writer.writerow([

        "ID",
        "Alert Type",
        "Source IP",
        "Severity",
        "Timestamp",
        "Status"

    ])

    def safe_cell(value):

        if isinstance(value, str):

            if value.lstrip().startswith(
                ("=", "+", "-", "@")
            ):

                return "'" + value

        return value

    for alert in alerts:

        writer.writerow([

            safe_cell(alert[key])

            for key in [

                "id",
                "alert_type",
                "source_ip",
                "severity",
                "timestamp",
                "status"

            ]

        ])

    return Response(

        output.getvalue(),

        mimetype="text/csv",

        headers={

            "Content-Disposition":
            "attachment; filename=soc_security_report.csv"

        }

    )


# EMAIL NOTIFICATIONS

@app.route("/notifications")
def notifications():

    return render_template(

        "notifications.html",

        history=get_notification_history(),

        stats=get_notification_stats()

    )


# LIVE WINDOWS EVENTS

@app.route("/live-events")
def live_events():

    return render_template(

        "live_events.html",

        stats=get_event_stats(),

        events=get_recent_events(100)

    )


# REGISTER INCIDENT INVESTIGATION

register_incident_routes(app)


# REGISTER MONITORING HEALTH API

register_health_routes(app)
register_classification_routes(app)


# START FLASK APPLICATION


# ==========================================
# MITRE ATT&CK Intelligence Routes
# ==========================================

@app.route("/mitre")
def mitre_dashboard():

    return render_template(
        "mitre.html",
        stats=get_mitre_statistics(),
        alerts=get_mitre_alerts()
    )


@app.route("/api/mitre/alerts")
def mitre_alerts_api():

    return jsonify(
        get_mitre_alerts()
    )


@app.route("/api/mitre/statistics")
def mitre_statistics_api():

    return jsonify(
        get_mitre_statistics()
    )
# ==========================================
# FINAL THREAT INTELLIGENCE DASHBOARD
# ==========================================

@app.route("/threat-intelligence")
def final_intelligence_dashboard():

    data = analyze_threats()

    return render_template(
        "final_intelligence.html",
        data=data
    )


@app.route("/api/threat-intelligence")
def final_intelligence_api():

    return jsonify(analyze_threats())
if __name__ == "__main__":
    

    app.run(

        host="127.0.0.1",

        port=5000,

        debug=False

    )
