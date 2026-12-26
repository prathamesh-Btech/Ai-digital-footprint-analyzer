"""Unified Digital Footprint Security Posture Engine.

Aggregates every module (Risk Assessments, URL Scans, Email Breaches,
Domain Posture, Phishing Analyses, Password Audits) into a single
actionable 0-100 Security Score, category breakdown, and prioritized Action Plan.
"""

from config import get_db_connection


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A+"
    if score >= 80:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def _score_to_label(score: int) -> str:
    if score >= 80:
        return "Strong"
    if score >= 60:
        return "Moderate"
    if score >= 40:
        return "At Risk"
    return "Critical"


def fetch_assessments(user_id: int, limit: int = None) -> list:
    conn = get_db_connection()
    cur = conn.cursor()
    q = (
        "SELECT assessment_id, risk_score, risk_level, assessment_date, "
        "password_reuse, two_factor_auth, public_social_media, unknown_links, public_phone "
        "FROM assessments WHERE user_id=? ORDER BY assessment_date DESC, assessment_id DESC"
    )
    params = [user_id]
    if limit is not None:
        q += " LIMIT ?"
        params.append(limit)
    cur.execute(q, params)
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def fetch_url_checks(user_id: int, limit: int = 10) -> list:
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT check_id, input_url, normalized_url, is_threat, threat_type,
               platform_type, threat_entry_type, checked_at, error_message
        FROM url_checks
        WHERE user_id=?
        ORDER BY checked_at DESC, check_id DESC
        LIMIT ?
        """,
        (user_id, limit),
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def fetch_scan_history(user_id: int, limit: int = 12, scan_type: str = None) -> list:
    conn = get_db_connection()
    cur = conn.cursor()
    if scan_type:
        cur.execute(
            """
            SELECT id, scan_type, target, score, severity, summary, created_at
            FROM scan_history
            WHERE user_id=? AND scan_type=?
            ORDER BY created_at DESC, id DESC
            LIMIT ?
            """,
            (user_id, scan_type, limit),
        )
    else:
        cur.execute(
            """
            SELECT id, scan_type, target, score, severity, summary, created_at
            FROM scan_history
            WHERE user_id=?
            ORDER BY created_at DESC, id DESC
            LIMIT ?
            """,
            (user_id, limit),
        )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def build_posture_summary(user_id: int) -> dict:
    assessments = fetch_assessments(user_id, limit=12)
    latest_assessment = assessments[0] if assessments else None
    url_checks = fetch_url_checks(user_id, limit=25)
    scans = fetch_scan_history(user_id, limit=25)

    # Category scores (0-100, higher = MORE secure)
    # 1. Habits / Assessment score
    if latest_assessment:
        habits_score = max(0, min(100, 100 - int(latest_assessment["risk_score"])))
    else:
        habits_score = 50

    # 2. Password hygiene score
    pw_scans = [s for s in scans if s["scan_type"] == "password"]
    if pw_scans:
        password_score = int(round(sum(s["score"] or 0 for s in pw_scans[:5]) / min(5, len(pw_scans))))
    elif latest_assessment:
        password_score = 35 if latest_assessment.get("password_reuse") == "Yes" else 85
    else:
        password_score = 55

    # 3. Link / URL Safety score
    valid_urls = [u for u in url_checks if not u.get("error_message")]
    flagged_urls = [u for u in valid_urls if u.get("is_threat")]
    if valid_urls:
        threat_ratio = len(flagged_urls) / len(valid_urls)
        url_score = max(15, int(round(100 - threat_ratio * 65)))
    else:
        url_score = 70

    # 4. Exposure / Breach score
    breach_scans = [s for s in scans if s["scan_type"] == "breach"]
    if breach_scans:
        breached_hits = sum(1 for s in breach_scans if s["severity"] in ("High", "Medium"))
        exposure_score = max(20, 100 - breached_hits * 30)
    elif latest_assessment:
        pen = (25 if latest_assessment.get("public_social_media") == "Yes" else 0) + (
            25 if latest_assessment.get("public_phone") == "Yes" else 0
        )
        exposure_score = 95 - pen
    else:
        exposure_score = 65

    # 5. Phishing Resilience score
    phish_scans = [s for s in scans if s["scan_type"] == "phishing"]
    if latest_assessment and latest_assessment.get("unknown_links") == "Yes":
        phishing_score = 35
    elif phish_scans:
        flagged_phish = sum(1 for s in phish_scans if s["severity"] == "High")
        phishing_score = max(45, 90 - flagged_phish * 10)
    else:
        phishing_score = 75

    # Weighted overall Security Posture Score (0-100, higher = safer)
    posture_score = int(
        round(
            0.30 * habits_score
            + 0.22 * password_score
            + 0.18 * url_score
            + 0.18 * exposure_score
            + 0.12 * phishing_score
        )
    )
    posture_score = max(0, min(100, posture_score))

    # Prioritized Action Plan
    actions = []
    if not latest_assessment:
        actions.append({
            "priority": "High",
            "title": "Run your first AI Risk Assessment",
            "detail": "Establish a baseline for password habits, 2FA, and public exposure.",
            "points": 12,
            "url": "/assessment",
        })
    else:
        if latest_assessment.get("password_reuse") == "Yes":
            actions.append({
                "priority": "High",
                "title": "Eliminate password reuse",
                "detail": "Use unique 14+ character passwords stored in a password manager.",
                "points": 15,
                "url": "/password-check",
            })
        if latest_assessment.get("two_factor_auth") == "No":
            actions.append({
                "priority": "High",
                "title": "Enable Two-Factor Authentication (2FA)",
                "detail": "Protect email, banking, and social accounts with an authenticator app.",
                "points": 14,
                "url": "/assessment",
            })
        if latest_assessment.get("unknown_links") == "Yes":
            actions.append({
                "priority": "High",
                "title": "Verify suspicious links before clicking",
                "detail": "Scan emails and links using the URL Scanner and Phishing NLP tool.",
                "points": 10,
                "url": "/url-check",
            })
        if latest_assessment.get("public_social_media") == "Yes":
            actions.append({
                "priority": "Medium",
                "title": "Lock down public social media profiles",
                "detail": "Restrict visibility of personal posts, friends, and location metadata.",
                "points": 8,
                "url": "/footprint",
            })
        if latest_assessment.get("public_phone") == "Yes":
            actions.append({
                "priority": "Medium",
                "title": "Remove phone number from public listings",
                "detail": "Reduces SIM-swap, smishing, and targeted social engineering risk.",
                "points": 7,
                "url": "/footprint",
            })

    if any(s["severity"] == "High" and s["scan_type"] == "breach" for s in breach_scans):
        actions.append({
            "priority": "High",
            "title": "Rotate breached account passwords",
            "detail": "Your email check detected exposure in one or more public data breaches.",
            "points": 12,
            "url": "/breach-check",
        })

    if not pw_scans:
        actions.append({
            "priority": "Low",
            "title": "Audit your primary password strength",
            "detail": "Test entropy and k-anonymity HIBP breach exposure safely.",
            "points": 5,
            "url": "/password-check",
        })

    if not breach_scans:
        actions.append({
            "priority": "Low",
            "title": "Run an email breach & domain posture check",
            "detail": "Check if your email is exposed and verify SPF/DMARC protection.",
            "points": 5,
            "url": "/footprint",
        })

    # Stats for charts & KPIs
    low_count = sum(1 for a in assessments if a["risk_level"] == "Low")
    med_count = sum(1 for a in assessments if a["risk_level"] == "Medium")
    high_count = sum(1 for a in assessments if a["risk_level"] == "High")
    avg_risk = round(sum(a["risk_score"] for a in assessments) / len(assessments), 1) if assessments else 0

    return {
        "posture_score": posture_score,
        "risk_equivalent": 100 - posture_score,
        "grade": _score_to_grade(posture_score),
        "status_label": _score_to_label(posture_score),
        "categories": {
            "labels": ["Security Habits", "Password Hygiene", "URL Safety", "Exposure Control", "Phishing Defense"],
            "scores": [habits_score, password_score, url_score, exposure_score, phishing_score],
        },
        "stats": {
            "total_assessments": len(assessments),
            "total_scans": len(scans) + len(url_checks),
            "average_risk": avg_risk,
            "flagged_urls": len(flagged_urls),
            "low_count": low_count,
            "medium_count": med_count,
            "high_count": high_count,
        },
        "trend": {
            "labels": [str(a["assessment_date"])[:10] for a in reversed(assessments)],
            "scores": [a["risk_score"] for a in reversed(assessments)],
        },
        "latest_assessment": latest_assessment,
        "recent_scans": scans[:8],
        "recent_url_checks": url_checks[:6],
        "actions": actions[:6],
    }
