
from flask import (
    Blueprint,
    render_template,
    request,
    redirect,
    url_for,
    abort
)

from database.incident_db import (
    initialize_incident_database,
    get_all_incidents,
    get_incident,
    get_incident_notes,
    add_incident_note,
    get_related_events
)

from database.db_manager import update_alert_status


incident_bp = Blueprint(
    "incidents",
    __name__
)


@incident_bp.route("/incidents")
def incident_list():

    incidents = get_all_incidents()

    total = len(incidents)

    mapped = sum(
        item["mitre"]["technique_id"] != "Unmapped"
        for item in incidents
    )

    live = sum(
        item["origin"] == "Live Windows Event"
        for item in incidents
    )

    investigating = sum(
        item["status"] == "Investigating"
        for item in incidents
    )

    return render_template(

        "incidents.html",

        incidents=incidents,

        total=total,

        mapped=mapped,

        live=live,

        investigating=investigating

    )


@incident_bp.route("/incidents/<int:alert_id>")
def incident_detail(alert_id):

    incident = get_incident(alert_id)

    if incident is None:
        abort(404)

    notes = get_incident_notes(alert_id)

    related_events = get_related_events(incident)

    return render_template(

        "incident_detail.html",

        incident=incident,

        notes=notes,

        related_events=related_events

    )


@incident_bp.route(
    "/incidents/<int:alert_id>/note",
    methods=["POST"]
)
def save_note(alert_id):

    if get_incident(alert_id) is None:
        abort(404)

    analyst = request.form.get("analyst", "")
    note = request.form.get("note", "")

    success = add_incident_note(
        alert_id,
        analyst,
        note
    )

    if not success:
        abort(400, "Invalid investigation note.")

    return redirect(
        url_for(
            "incidents.incident_detail",
            alert_id=alert_id
        )
    )


@incident_bp.route(
    "/incidents/<int:alert_id>/status",
    methods=["POST"]
)
def change_incident_status(alert_id):

    if get_incident(alert_id) is None:
        abort(404)

    status = request.form.get("status")

    if status not in [
        "Open",
        "Investigating",
        "Resolved"
    ]:
        abort(400, "Invalid incident status.")

    update_alert_status(alert_id, status)

    return redirect(
        url_for(
            "incidents.incident_detail",
            alert_id=alert_id
        )
    )


def register_incident_routes(app):

    initialize_incident_database()

    app.register_blueprint(incident_bp)
