
from flask import Blueprint, jsonify

from database.health_db import (
    initialize_health_database,
    get_monitoring_health
)

from database.windows_event_db import (
    get_event_stats
)


health_bp = Blueprint(
    "health",
    __name__
)


@health_bp.route("/api/health")
def monitoring_health():

    health = get_monitoring_health()

    stats = get_event_stats()

    health["total_events"] = stats["total"]

    health["windows_security_events"] = stats["security"]

    health["powershell_events"] = stats["powershell"]

    health["sysmon_events"] = stats["sysmon"]

    health["dashboard_status"] = "ONLINE"

    response = jsonify(health)

    response.headers["Cache-Control"] = "no-store"

    return response


def register_health_routes(app):

    initialize_health_database()

    app.register_blueprint(health_bp)

