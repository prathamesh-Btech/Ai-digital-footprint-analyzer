import os
from flask import Blueprint, render_template, send_file, session, url_for

from blueprints import login_required
from services.pdf_report import generate_executive_pdf
from services.posture_engine import build_posture_summary


reports_bp = Blueprint("reports", __name__)


@reports_bp.route("/report")
@login_required
def report():
    posture = build_posture_summary(session["user_id"])
    return render_template(
        "reports/report.html",
        posture=posture,
        download_url=url_for("reports.download_report"),
    )


@reports_bp.route("/download-report")
@login_required
def download_report():
    posture = build_posture_summary(session["user_id"])
    file_path = generate_executive_pdf(session.get("name", "Analyst"), posture)
    return send_file(
        file_path,
        as_attachment=True,
        download_name=os.path.basename(file_path),
    )
