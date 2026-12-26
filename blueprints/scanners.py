from flask import Blueprint, jsonify, render_template, request, session

from blueprints import login_required
from config import get_db_connection, log_scan
from services.footprint_scanner import (
    check_domain_email_posture,
    check_email_breach,
    scan_username_footprint,
)
from services.password_auditor import audit_password, generate_strong_password
from services.phishing_analyzer import analyze_message
from services.posture_engine import fetch_url_checks
from services.url_scanner import URLScannerError, is_safe_browsing_configured, scan_url


scanners_bp = Blueprint("scanners", __name__)


def _save_url_check(user_id, input_url, normalized_url, is_threat, threat_type=None, platform_type=None, threat_entry_type=None, error_message=None):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO url_checks
        (user_id, input_url, normalized_url, is_threat, threat_type, platform_type, threat_entry_type, error_message)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            input_url,
            normalized_url,
            1 if is_threat else 0,
            threat_type,
            platform_type,
            threat_entry_type,
            error_message,
        ),
    )
    conn.commit()
    conn.close()


@scanners_bp.route("/url-check", methods=["GET", "POST"])
@login_required
def url_check():
    result = None
    error = None
    input_url = ""

    if request.method == "POST":
        input_url = (request.form.get("url") or "").strip()
        try:
            result = scan_url(input_url, inspect_network=True)
            _save_url_check(
                session["user_id"],
                input_url,
                result["normalized_url"],
                result["is_threat"],
                result.get("threat_type"),
                result.get("platform_type"),
                result.get("threat_entry_type"),
            )
            log_scan(
                session["user_id"],
                "url",
                result["normalized_url"],
                100 - result["risk_score"],
                result["severity"],
                f"{result['verdict']} (risk {result['risk_score']}/100)",
                {"engines": result["engines"], "headers_grade": result["headers"].get("grade")},
            )
        except URLScannerError as exc:
            error = str(exc)
            _save_url_check(session["user_id"], input_url, input_url, False, error_message=error)

    return render_template(
        "scanners/url_check.html",
        result=result,
        error=error,
        input_url=input_url,
        recent_checks=fetch_url_checks(session["user_id"], limit=8),
        gsb_configured=is_safe_browsing_configured(),
    )


@scanners_bp.route("/api/url-check", methods=["POST"])
@login_required
def api_url_check():
    payload = request.get_json(silent=True) or {}
    target = str(payload.get("url", "")).strip()
    try:
        res = scan_url(target, inspect_network=bool(payload.get("inspect_network", True)))
        return jsonify(res)
    except URLScannerError as exc:
        return jsonify({"error": str(exc)}), 400


@scanners_bp.route("/url-history")
@login_required
def url_history():
    return render_template(
        "scanners/url_history.html",
        checks=fetch_url_checks(session["user_id"], limit=50),
    )


@scanners_bp.route("/password-check", methods=["GET", "POST"])
def password_check():
    result = None
    error = None
    if request.method == "POST":
        password = request.form.get("password") or ""
        check_api = request.form.get("check_hibp", "1") == "1"
        if not password:
            error = "Please enter a password to audit."
        else:
            result = audit_password(password, check_breach_api=check_api)
            if "error" in result:
                error = result["error"]
                result = None
            elif "user_id" in session:
                log_scan(
                    session["user_id"],
                    "password",
                    f"Password ({result['length']} chars)",
                    result["score"],
                    result["severity"],
                    f"{result['strength']} — {result['entropy']} bits entropy",
                    {"pwned": result["hibp"].get("pwned", False)},
                )

    return render_template("scanners/password_check.html", result=result, error=error)


@scanners_bp.route("/api/password-generate")
def api_password_generate():
    try:
        length = int(request.args.get("length", 18))
    except ValueError:
        length = 18
    pw = generate_strong_password(length)
    return jsonify({"password": pw, "length": len(pw)})


@scanners_bp.route("/breach-check", methods=["GET", "POST"])
def breach_check():
    result = None
    checked = False
    email = ""
    error = None

    if request.method == "POST":
        email = (request.form.get("email") or "").strip()
        if not email:
            error = "Please enter an email address."
        else:
            checked = True
            result = check_email_breach(email)
            if "user_id" in session:
                if result:
                    log_scan(
                        session["user_id"],
                        "breach",
                        email.lower(),
                        max(10, 80 - result["breach_count"] * 15),
                        result["severity"],
                        f"Exposed in {result['breach_count']} breach(es) ({result['source']})",
                    )
                else:
                    log_scan(
                        session["user_id"],
                        "breach",
                        email.lower(),
                        95,
                        "Safe",
                        "No breaches found in checked sources.",
                    )

    return render_template(
        "scanners/breach_check.html",
        result=result,
        checked=checked,
        email=email,
        error=error,
    )


@scanners_bp.route("/footprint", methods=["GET", "POST"])
@login_required
def footprint():
    domain_result = None
    username_result = None
    domain_error = None
    username_error = None
    domain_input = ""
    username_input = ""
    active_tab = "domain"

    if request.method == "POST":
        mode = request.form.get("mode", "domain")
        active_tab = mode
        if mode == "domain":
            domain_input = (request.form.get("domain") or "").strip()
            res = check_domain_email_posture(domain_input)
            if "error" in res:
                domain_error = res["error"]
            else:
                domain_result = res
                log_scan(
                    session["user_id"],
                    "domain",
                    res["domain"],
                    res["score"],
                    res["severity"],
                    f"Email posture Grade {res['grade']} (DMARC: {res['dmarc_policy']})",
                )
        elif mode == "username":
            username_input = (request.form.get("username") or "").strip()
            res = scan_username_footprint(username_input)
            if "error" in res:
                username_error = res["error"]
            else:
                username_result = res
                log_scan(
                    session["user_id"],
                    "footprint",
                    f"@{res['username']}",
                    max(20, 100 - res["exposed_count"] * 10),
                    res["severity"],
                    f"Found on {res['exposed_count']}/{res['total_checked']} platforms",
                )

    return render_template(
        "scanners/footprint.html",
        active_tab=active_tab,
        domain_result=domain_result,
        domain_error=domain_error,
        domain_input=domain_input,
        username_result=username_result,
        username_error=username_error,
        username_input=username_input,
    )


@scanners_bp.route("/phishing-analyzer", methods=["GET", "POST"])
@login_required
def phishing_analyzer():
    result = None
    email_text = ""

    if request.method == "POST":
        email_text = request.form.get("email_text") or ""
        result = analyze_message(email_text)
        if result and "error" not in result:
            log_scan(
                session["user_id"],
                "phishing",
                (email_text.strip()[:48] + "...") if len(email_text.strip()) > 48 else email_text.strip(),
                int(round(100 - result["risk_score"])),
                result["severity"],
                f"{result['verdict']} ({result['confidence']}% confidence)",
            )

    return render_template(
        "scanners/phishing.html",
        result=result,
        email_text=email_text,
    )
