from flask import Blueprint, jsonify, redirect, render_template, request, session, url_for

from blueprints import login_required
from config import get_db_connection, log_scan
from services.posture_engine import (
    build_posture_summary,
    fetch_assessments,
    fetch_scan_history,
)
from utils.recommendation_engine import get_recommendations
from utils.risk_calculator import calculate_risk


dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/dashboard")
@login_required
def dashboard():
    posture = build_posture_summary(session["user_id"])
    return render_template(
        "dashboard/index.html",
        name=session.get("name", "Analyst"),
        posture=posture,
    )


@dashboard_bp.route("/api/posture")
@login_required
def api_posture():
    return jsonify(build_posture_summary(session["user_id"]))


@dashboard_bp.route("/assessment", methods=["GET", "POST"])
@login_required
def assessment():
    if request.method == "POST":
        data = {
            "password_reuse": request.form.get("password_reuse", "No"),
            "two_factor_auth": request.form.get("two_factor_auth", "Yes"),
            "public_social_media": request.form.get("public_social_media", "No"),
            "unknown_links": request.form.get("unknown_links", "No"),
            "public_phone": request.form.get("public_phone", "No"),
        }
        score, level = calculate_risk(data)

        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO assessments
            (user_id, password_reuse, two_factor_auth, public_social_media, unknown_links, public_phone, risk_score, risk_level)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session["user_id"],
                data["password_reuse"],
                data["two_factor_auth"],
                data["public_social_media"],
                data["unknown_links"],
                data["public_phone"],
                score,
                level,
            ),
        )
        conn.commit()
        conn.close()

        log_scan(
            session["user_id"],
            "assessment",
            "Personal Risk Profile",
            100 - score,
            level,
            f"Risk score {score}/100 ({level})",
            data,
        )

        session["last_assessment"] = {**data, "risk_score": score, "risk_level": level}
        return redirect(url_for("dashboard.result", score=score, level=level))

    return render_template("dashboard/assessment.html")


@dashboard_bp.route("/result/<int:score>/<level>")
@login_required
def result(score, level):
    assessments = fetch_assessments(session["user_id"], limit=1)
    data = session.get("last_assessment") or (assessments[0] if assessments else None)
    recommendations = get_recommendations(data) if data else []
    return render_template(
        "dashboard/result.html",
        score=score,
        level=level,
        recommendations=recommendations,
        assessment=data,
    )


@dashboard_bp.route("/analysis")
@login_required
def analysis():
    posture = build_posture_summary(session["user_id"])
    history = fetch_assessments(session["user_id"], limit=12)
    return render_template(
        "dashboard/analysis.html",
        posture=posture,
        history=history,
        latest_assessment=history[0] if history else None,
    )


@dashboard_bp.route("/history")
@login_required
def history():
    assessments = fetch_assessments(session["user_id"], limit=50)
    scans = fetch_scan_history(session["user_id"], limit=50)
    return render_template(
        "dashboard/history.html",
        history=assessments,
        scans=scans,
    )
