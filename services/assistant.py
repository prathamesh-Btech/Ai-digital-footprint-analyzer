"""Context-aware AI Security Assistant.

Reads the logged-in user's real security posture, recent scans, and action items
from SQLite so answers are personalized. Optionally supports GEMINI_API_KEY
if configured in .env.
"""

import os
import re

import requests

from services.posture_engine import build_posture_summary


def _try_gemini_reply(message: str, posture: dict) -> str:
    api_key = (os.environ.get("GEMINI_API_KEY") or "").strip()
    if not api_key:
        return ""
    context = (
        f"You are a concise, practical SOC Cybersecurity Assistant inside AI Digital Footprint Analyzer. "
        f"User's current posture score: {posture['posture_score']}/100 (Grade {posture['grade']}, {posture['status_label']}). "
        f"Flagged URLs: {posture['stats']['flagged_urls']}. Total assessments: {posture['stats']['total_assessments']}. "
        f"Top action items: {', '.join(a['title'] for a in posture['actions'][:3]) or 'None'}. "
        f"Answer clearly in 2-4 sentences."
    )
    try:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={api_key}"
        resp = requests.post(
            url,
            json={"contents": [{"parts": [{"text": f"{context}\n\nUser question: {message}"}]}]},
            timeout=10,
        )
        if resp.status_code == 200:
            data = resp.json()
            return data["candidates"][0]["content"]["parts"][0]["text"].strip()
    except Exception:
        pass
    return ""


def get_assistant_reply(message: str, user_id: int = None) -> str:
    if not message or not message.strip():
        return "Ask me about your security score, biggest risk, passwords, 2FA, phishing, URLs, or email breaches."

    posture = build_posture_summary(user_id) if user_id else None

    if posture:
        ai_reply = _try_gemini_reply(message, posture)
        if ai_reply:
            return ai_reply

    msg = message.lower().strip()

    if re.search(r"\b(my score|security score|score|posture|summary|status|overview|how am i|grade)\b", msg) and posture:
        cats = dict(zip(posture["categories"]["labels"], posture["categories"]["scores"]))
        weakest = min(cats, key=cats.get)
        strongest = max(cats, key=cats.get)
        return (
            f"Your current Security Posture Score is {posture['posture_score']}/100 (Grade {posture['grade']} — {posture['status_label']}). "
            f"Strongest area: {strongest} ({cats[strongest]}/100). Weakest area: {weakest} ({cats[weakest]}/100). "
            f"You have {posture['stats']['flagged_urls']} flagged URL(s) and {len(posture['actions'])} recommended action(s)."
        )

    if re.search(r"\b(biggest risk|top risk|fix first|priority|action|improve|what should i do)\b", msg) and posture:
        if posture["actions"]:
            top = posture["actions"][0]
            more = f" After that, focus on: {posture['actions'][1]['title']}." if len(posture["actions"]) > 1 else ""
            return (
                f"Your #1 priority ({top['priority']} Priority, +{top['points']} pts est.) is: "
                f"{top['title']}. {top['detail']}{more}"
            )
        return "Your baseline looks solid! Keep monitoring breaches, scanning unfamiliar links, and rotating critical passwords."

    if re.search(r"\b(url|link|website|ssl|tls|header|headers|safe browsing)\b", msg):
        extra = ""
        if posture and posture["recent_url_checks"]:
            latest = posture["recent_url_checks"][0]
            status = "FLAGGED" if latest["is_threat"] else ("ERROR" if latest.get("error_message") else "SAFE")
            extra = f" Your latest scanned URL was {latest['normalized_url']} ({status})."
        return (
            "Our URL Scanner inspects structural ML features, brand typosquatting, live DNS/SSL certificates, "
            "and HTTP security headers (HSTS, CSP, X-Frame-Options). Always avoid raw IP login links, "
            f"lookalike domains, and unencrypted HTTP pages.{extra}"
        )

    if re.search(r"\b(spf|dmarc|mx|dns|spoof|spoofing|domain)\b", msg):
        return (
            "MX routes email, SPF lists which servers may send mail for a domain, and DMARC tells receivers "
            "to quarantine or reject forged emails. Use the Footprint Hub to check any domain's live SPF and DMARC grade."
        )

    if re.search(r"\b(password|entropy|hibp|crack|passphrase)\b", msg):
        return (
            "Aim for 14+ character unique passwords (or 4-word passphrases) with mixed character types. "
            "Our Password Auditor calculates Shannon entropy, GPU crack-time estimates, and safely checks "
            "the Have I Been Pwned k-anonymity API (sending only the first 5 SHA-1 characters)."
        )

    if re.search(r"\b(2fa|mfa|two factor|authenticator|passkey)\b", msg):
        return (
            "Use an authenticator app (TOTP) or hardware passkey instead of SMS codes whenever possible. "
            "Enabling 2FA blocks over 99% of automated credential-stuffing attacks even if a password leaks."
        )

    if re.search(r"\b(phishing|scam|email|sms|smishing|social engineering)\b", msg):
        return (
            "Watch for artificial urgency, generic greetings, spoofed sender domains, and requests for OTPs or gift cards. "
            "Paste any suspicious message into our Explainable Phishing Analyzer — it highlights trigger phrases and auto-scans embedded links."
        )

    if re.search(r"\b(breach|leaked|hacked|compromised|exposed|pwned)\b", msg):
        return (
            "If an account is breached: (1) Change its password immediately and anywhere you reused it, "
            "(2) Enable app-based 2FA, (3) Revoke active sessions/tokens, and (4) Monitor for targeted phishing emails. "
            "Run an email scan in Breach Check to check live exposure."
        )

    if re.search(r"\b(hi|hello|hey|help)\b", msg):
        score_note = f" Your current posture score is {posture['posture_score']}/100 (Grade {posture['grade']})." if posture else ""
        return (
            f"Hello! I'm your context-aware SOC Security Assistant.{score_note} "
            "Try asking: 'What is my security score?', 'What should I fix first?', or 'Explain SPF and DMARC'."
        )

    return (
        "Good question! I can analyze your live dashboard posture, recommend what to fix first, "
        "explain URL/SSL/header risks, SPF/DMARC records, password entropy, 2FA, breaches, and phishing tactics."
    )
