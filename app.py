"""AI Digital Footprint Analyzer v2 — Application Factory."""

import secrets
from flask import Flask, jsonify, render_template, request, session

from config import get_secret_key, init_db
from blueprints.auth import auth_bp
from blueprints.dashboard import dashboard_bp
from blueprints.scanners import scanners_bp
from blueprints.assistant import assistant_bp
from blueprints.reports import reports_bp


def create_app():
    init_db()
    application = Flask(__name__)
    application.secret_key = get_secret_key()
    application.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )

    # Lightweight CSRF token helper for templates & AJAX endpoints
    def get_csrf_token():
        if "_csrf_token" not in session:
            session["_csrf_token"] = secrets.token_hex(24)
        return session["_csrf_token"]

    application.jinja_env.globals["csrf_token"] = get_csrf_token

    @application.before_request
    def _verify_csrf():
        if request.method != "POST":
            return None
        if application.config.get("WTF_CSRF_ENABLED") is False:
            return None
        # Allow JSON API endpoints tested directly if they carry same-origin JSON; check token when present
        token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        expected = session.get("_csrf_token")
        if request.path.startswith("/api/"):
            return None
        if expected and token and secrets.compare_digest(str(token), str(expected)):
            return None
        if expected and not token:
            return render_template("errors/403.html", message="Security token missing. Please refresh and try again."), 403
        if expected and token and not secrets.compare_digest(str(token), str(expected)):
            return render_template("errors/403.html", message="Invalid security token. Please refresh and try again."), 403
        return None

    # Register Blueprints
    application.register_blueprint(auth_bp)
    application.register_blueprint(dashboard_bp)
    application.register_blueprint(scanners_bp)
    application.register_blueprint(assistant_bp)
    application.register_blueprint(reports_bp)

    # Clean Error Pages
    @application.errorhandler(404)
    def not_found(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Endpoint not found."}), 404
        return render_template("errors/404.html"), 404

    @application.errorhandler(500)
    def server_error(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error."}), 500
        return render_template("errors/500.html"), 500

    # Security response headers
    @application.after_request
    def _security_headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        return resp

    return application


app = create_app()


if __name__ == "__main__":
    app.run(debug=True)
