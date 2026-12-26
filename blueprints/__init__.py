"""Flask Blueprints for AI Digital Footprint Analyzer v2."""

from functools import wraps
from flask import redirect, session, url_for, jsonify, request


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required."}), 401
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapped
