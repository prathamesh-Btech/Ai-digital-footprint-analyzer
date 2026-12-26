"""Explainable AI Phishing & Social-Engineering Message Analyzer.

Combines:
1. Upgraded TF-IDF + LogisticRegression NLP classifier (models/phishing_nlp.pkl)
2. Tactic-level phrase explanations (Urgency, Credential Theft, Financial Lure, Threat, etc.)
3. Automatic extraction & fast multi-layer scanning of embedded URLs
"""

from pathlib import Path
import pickle
import re

from services.url_scanner import scan_url


BASE_DIR = Path(__file__).resolve().parent.parent
MODEL_PATH = BASE_DIR / "models" / "phishing_nlp.pkl"

URL_PATTERN = re.compile(r"https?://[^\s<>\"')]+|(?:www\.)[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}[^\s<>\"')]*", re.IGNORECASE)

TACTIC_PATTERNS = [
    ("Urgency", "high", r"\b(urgent|immediately|right now|within \d+ (?:hours?|minutes?)|expires? (?:today|tonight|soon)|final notice|action required|asap)\b"),
    ("Credential Theft", "high", r"\b(password|login|sign[- ]?in|verify (?:your )?(?:identity|account|email)|otp|verification code|pin|cvv|seed phrase|kyc|re-authenticate|credentials?)\b"),
    ("Account Threat", "high", r"\b(suspended|restricted|locked|deactivated|deleted|closure|banned|unauthorized|unusual login|security breach|compromised|violation)\b"),
    ("Financial Lure", "medium", r"\b(gift card|lottery|prize|won|refund|wire transfer|bitcoin|usdt|crypto|guaranteed return|inheritance|stimulus|overdue|invoice|payment failed)\b"),
    ("Malicious Payload", "high", r"\b(\.exe|\.apk|\.zip|\.scr|attached archive|enable macros|download the attached)\b"),
    ("Generic Greeting", "low", r"\b(dear user|dear customer|dear valued member|dear account holder)\b"),
]

_model = None


def _load_model():
    global _model
    if _model is None and MODEL_PATH.exists():
        try:
            with open(MODEL_PATH, "rb") as f:
                _model = pickle.load(f)
        except Exception:
            _model = False
    return _model if _model else None


def analyze_message(text: str) -> dict:
    if not text or not text.strip():
        return None

    model = _load_model()
    if not model:
        return {"error": "Phishing NLP model not found. Run scripts/train_phishing_v2.py first."}

    # 1. NLP probability
    pred = int(model.predict([text])[0])
    proba = model.predict_proba([text])[0]
    phishing_prob = round(float(proba[1]) * 100, 1)

    # 2. Explainable tactic matches
    tactics = []
    tactic_boost = 0
    for tactic_name, severity, pattern in TACTIC_PATTERNS:
        matches = sorted({m.group(0) for m in re.finditer(pattern, text, re.IGNORECASE)})
        if matches:
            tactics.append({
                "tactic": tactic_name,
                "severity": severity,
                "phrases": matches[:6],
            })
            tactic_boost += 12 if severity == "high" else (7 if severity == "medium" else 3)

    # 3. Extract & fast-scan embedded URLs
    raw_urls = list(dict.fromkeys(URL_PATTERN.findall(text)))[:5]
    scanned_urls = []
    max_url_risk = 0
    for raw_url in raw_urls:
        try:
            res = scan_url(raw_url.rstrip(".,;"), inspect_network=False)
            scanned_urls.append({
                "url": res["normalized_url"],
                "risk_score": res["risk_score"],
                "verdict": res["verdict"],
                "severity": res["severity"],
                "top_finding": res["findings"][0]["message"] if res["findings"] else "",
            })
            max_url_risk = max(max_url_risk, res["risk_score"])
        except Exception:
            continue

    # 4. Combined confidence / risk score
    combined_risk = phishing_prob
    if tactic_boost >= 20:
        combined_risk = max(combined_risk, min(96, 0.65 * phishing_prob + tactic_boost))
    if max_url_risk >= 40:
        combined_risk = max(combined_risk, min(98, 0.5 * combined_risk + 0.55 * max_url_risk))
    combined_risk = round(max(0, min(100, combined_risk)), 1)

    if combined_risk >= 65:
        verdict = "Phishing / Scam"
        severity = "High"
        is_phishing = True
    elif combined_risk >= 40:
        verdict = "Suspicious"
        severity = "Medium"
        is_phishing = True
    else:
        verdict = "Likely Safe"
        severity = "Safe"
        is_phishing = False

    confidence = combined_risk if is_phishing else round(100 - combined_risk, 1)

    recommendations = []
    if is_phishing:
        recommendations.append("Do not click any links, scan QR codes, or download attachments from this message.")
        recommendations.append("Verify directly via the organization's official website or app — never from the message link.")
        if any(t["tactic"] == "Credential Theft" for t in tactics):
            recommendations.append("Never share passwords, OTP codes, PINs, or wallet seed phrases over email/SMS.")
        if max_url_risk >= 35:
            recommendations.append("One or more embedded links show high-risk phishing indicators.")
    else:
        recommendations.append("No strong phishing indicators found, though you should still verify unexpected requests.")

    # Top influential TF-IDF terms present in text (if linear model)
    top_terms = []
    try:
        vec = model.named_steps["tfidf"]
        clf = model.named_steps["clf"]
        X_vec = vec.transform([text])
        feature_names = vec.get_feature_names_out()
        coefs = clf.coef_[0]
        nz_idx = X_vec.nonzero()[1]
        scored = [(feature_names[i], float(X_vec[0, i] * coefs[i])) for i in nz_idx]
        scored.sort(key=lambda x: x[1], reverse=True)
        top_terms = [{"term": t, "weight": round(w, 2)} for t, w in scored[:6] if w > 0.05]
    except Exception:
        pass

    return {
        "is_phishing": is_phishing,
        "verdict": verdict,
        "label": verdict,
        "severity": severity,
        "confidence": confidence,
        "risk_score": combined_risk,
        "nlp_probability": phishing_prob,
        "tactics": tactics,
        "urls": scanned_urls,
        "top_terms": top_terms,
        "recommendations": recommendations,
        "raw_prediction": pred,
    }
