
from flask import (
    Blueprint,
    render_template,
    request,
    redirect,
    url_for,
    jsonify,
    abort
)

from database.classification_db import (
    initialize_classification_database,
    classify_alert,
    get_classified_alerts,
    get_classification_stats,
    get_classification_history
)


classification_bp = Blueprint(
    "classification",
    __name__
)


@classification_bp.route("/classification")
def classification_dashboard():

    return render_template(

        "classification.html",

        alerts=get_classified_alerts(),

        stats=get_classification_stats(),

        history=get_classification_history()

    )


@classification_bp.route(
    "/classification/<int:alert_id>",
    methods=["POST"]
)
def update_classification(alert_id):

    classification = request.form.get(
        "classification", ""
    )

    analyst = request.form.get(
        "analyst", ""
    )

    reason = request.form.get(
        "reason", ""
    )

    success = classify_alert(

        alert_id,

        classification,

        analyst,

        reason

    )

    if not success:

        abort(
            400,
            description="Invalid classification data."
        )

    return redirect(

        url_for(
            "classification.classification_dashboard"
        )

    )


@classification_bp.route("/api/classification")
def classification_api():

    response = jsonify(
        get_classification_stats()
    )

    response.headers["Cache-Control"] = "no-store"

    return response


def register_classification_routes(app):

    initialize_classification_database()

    app.register_blueprint(classification_bp)
