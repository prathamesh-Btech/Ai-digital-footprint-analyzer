import os
from flask import Blueprint, jsonify, render_template, request, session

from blueprints import login_required
from services.assistant import get_assistant_reply
from services.posture_engine import build_posture_summary


assistant_bp = Blueprint("assistant", __name__)


@assistant_bp.route("/chat")
@login_required
def chat():
    posture = build_posture_summary(session["user_id"])
    gemini_enabled = bool((os.environ.get("GEMINI_API_KEY") or "").strip())
    return render_template(
        "assistant/chat.html",
        posture=posture,
        gemini_enabled=gemini_enabled,
    )


@assistant_bp.route("/api/chat", methods=["POST"])
@login_required
def api_chat():
    payload = request.get_json(silent=True) or {}
    user_message = str(payload.get("message", "")).strip()
    if not user_message:
        return jsonify({"error": "Message is required."}), 400
    reply = get_assistant_reply(user_message, user_id=session["user_id"])
    return jsonify({"response": reply})
