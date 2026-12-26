"""Multi-layer URL & Website Security Scanner.

Combines:
1. Structural URL heuristics & brand typosquatting detection
2. Trained RandomForest ML phishing classifier (models/url_phishing_model.pkl)
3. Live DNS resolution & SSL/TLS certificate inspection
4. Live HTTP security headers audit (A-F grade)
5. Optional Google Safe Browsing v4 API check when GOOGLE_SAFE_BROWSING_API_KEY is set
"""

from collections import Counter
from datetime import datetime, timezone
from difflib import SequenceMatcher
import ipaddress
import math
import os
from pathlib import Path
import pickle
import re
import socket
import ssl
from urllib.parse import urlparse

import pandas as pd
import requests


BASE_DIR = Path(__file__).resolve().parent.parent
ML_MODEL_PATH = BASE_DIR / "models" / "url_phishing_model.pkl"
SAFE_BROWSING_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz",
    ".click", ".work", ".zip", ".mov", ".loan", ".rest", ".buzz", ".pw", ".cc",
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "is.gd", "ow.ly", "shorturl.at"}
PHISHING_WORDS = (
    "login", "signin", "verify", "secure", "account", "update", "password",
    "banking", "confirm", "wallet", "suspend", "billing", "invoice", "gift",
    "bonus", "claim", "unlock", "auth", "webmail", "support", "paypal", "bank",
)
DANGEROUS_EXT = (".exe", ".scr", ".apk", ".bat", ".cmd", ".vbs", ".msi", ".jar")

POPULAR_BRANDS = {
    "paypal": "paypal.com",
    "google": "google.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "netflix": "netflix.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "github": "github.com",
    "linkedin": "linkedin.com",
    "chase": "chase.com",
    "dropbox": "dropbox.com",
}

SECURITY_HEADERS = [
    ("Strict-Transport-Security", "HSTS", "Enforces HTTPS connections against downgrade attacks."),
    ("Content-Security-Policy", "CSP", "Mitigates XSS and unauthorized script injection."),
    ("X-Frame-Options", "X-Frame-Options", "Protects against clickjacking attacks."),
    ("X-Content-Type-Options", "X-Content-Type-Options", "Prevents MIME-type sniffing."),
    ("Referrer-Policy", "Referrer-Policy", "Controls referrer information leakage."),
    ("Permissions-Policy", "Permissions-Policy", "Restricts browser APIs like camera/location."),
]

_ml_bundle = None


class URLScannerError(Exception):
    pass


def _load_ml_model():
    global _ml_bundle
    if _ml_bundle is None and ML_MODEL_PATH.exists():
        try:
            with open(ML_MODEL_PATH, "rb") as f:
                _ml_bundle = pickle.load(f)
        except Exception:
            _ml_bundle = False
    return _ml_bundle if _ml_bundle else None


def is_safe_browsing_configured():
    return bool((os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY") or "").strip())


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _normalize_leet(text: str) -> str:
    return (
        text.replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("rn", "m")
    )


def normalize_url(input_url: str) -> str:
    if not input_url or not input_url.strip():
        raise URLScannerError("Please enter a URL to scan.")
    url = input_url.strip()
    parsed = urlparse(url)
    if not parsed.scheme:
        url = f"https://{url}"
        parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise URLScannerError("Enter a valid HTTP or HTTPS URL with a host name.")
    return url


def _extract_features(url: str) -> dict:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    full = url.lower()

    is_ip = 1 if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host) else 0
    digit_count = sum(ch.isdigit() for ch in full)
    special_count = sum(ch in "@?&=%_~-." for ch in full)
    keyword_count = sum(1 for kw in PHISHING_WORDS if kw in full)
    has_suspicious_tld = 1 if any(host.endswith(t) for t in SUSPICIOUS_TLDS) else 0
    is_shortener = 1 if host in SHORTENERS else 0
    has_dangerous_ext = 1 if any(path.lower().endswith(ext) for ext in DANGEROUS_EXT) else 0
    subdomain_depth = max(0, host.count(".") - 1) if not is_ip else 0

    return {
        "url_length": len(url),
        "host_length": len(host),
        "path_length": len(path),
        "dot_count": host.count("."),
        "hyphen_count": host.count("-"),
        "digit_count": digit_count,
        "digit_ratio": round(digit_count / max(1, len(full)), 4),
        "special_char_count": special_count,
        "has_ip": is_ip,
        "has_at": 1 if "@" in (parsed.netloc or "") else 0,
        "has_punycode": 1 if "xn--" in host else 0,
        "is_https": 1 if parsed.scheme == "https" else 0,
        "has_suspicious_tld": has_suspicious_tld,
        "is_shortener": is_shortener,
        "keyword_count": keyword_count,
        "has_dangerous_ext": has_dangerous_ext,
        "subdomain_depth": subdomain_depth,
        "entropy": round(_shannon_entropy(host + path), 4),
    }


def _check_typosquatting(host: str):
    findings = []
    if not host:
        return findings

    # Check exact brand substring on non-official domain
    for brand, official in POPULAR_BRANDS.items():
        if host == official or host.endswith(f".{official}"):
            return []
        if brand in host:
            findings.append(
                f"Brand impersonation indicator: host mentions '{brand}' outside official {official}."
            )
            return findings

    # Check edit similarity / leet-speak against main label
    labels = host.split(".")
    sld = labels[-2] if len(labels) >= 2 else labels[0]
    norm_sld = _normalize_leet(sld)
    for brand, official in POPULAR_BRANDS.items():
        if norm_sld == brand and sld != brand:
            findings.append(
                f"Homograph/typosquatting alert: '{host}' mimics '{official}' using character substitution."
            )
            break
        ratio = SequenceMatcher(None, norm_sld, brand).ratio()
        if 0.78 <= ratio < 1.0 and abs(len(norm_sld) - len(brand)) <= 2:
            findings.append(
                f"Possible typosquatting: '{sld}' closely resembles '{brand}' ({int(ratio * 100)}% match)."
            )
            break
    return findings


def _inspect_dns(host: str) -> dict:
    if not host:
        return {"resolved": False, "ips": [], "error": "No host"}
    try:
        ipaddress.ip_address(host)
        return {"resolved": True, "ips": [host], "is_raw_ip": True}
    except ValueError:
        pass

    try:
        socket.setdefaulttimeout(3)
        infos = socket.getaddrinfo(host, None)
        ips = sorted({info[4][0] for info in infos})[:4]
        return {"resolved": True, "ips": ips, "is_raw_ip": False}
    except Exception as exc:
        return {"resolved": False, "ips": [], "error": str(exc)}


def _inspect_ssl(host: str, port: int = 443) -> dict:
    if not host:
        return {"available": False, "status": "unavailable", "message": "No host provided."}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=3.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                not_after_str = cert.get("notAfter")
                issuer_dict = dict(x[0] for x in cert.get("issuer", []))
                issuer = issuer_dict.get("organizationName") or issuer_dict.get("commonName") or "Unknown CA"
                protocol = ssock.version() or "TLS"

                days_left = None
                expires = not_after_str
                if not_after_str:
                    dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (dt - datetime.now(timezone.utc)).days
                    expires = dt.strftime("%Y-%m-%d")

                return {
                    "available": True,
                    "valid": True,
                    "status": "expiring" if (days_left is not None and days_left < 21) else "valid",
                    "issuer": issuer,
                    "protocol": protocol,
                    "expires": expires,
                    "days_left": days_left,
                    "message": f"Valid {protocol} cert issued by {issuer} ({days_left} days left).",
                }
    except ssl.SSLCertVerificationError as exc:
        return {
            "available": True,
            "valid": False,
            "status": "invalid",
            "message": f"Certificate verification failed: {exc.verify_message}",
        }
    except Exception:
        return {
            "available": False,
            "valid": False,
            "status": "unavailable",
            "message": "Could not establish TLS/HTTPS connection on port 443.",
        }


def _inspect_headers(url: str) -> dict:
    try:
        resp = requests.get(
            url,
            timeout=4,
            allow_redirects=True,
            headers={"User-Agent": "AI-Digital-Footprint-Analyzer/2.0"},
        )
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
        checks = []
        present_count = 0
        for header_key, label, purpose in SECURITY_HEADERS:
            present = header_key.lower() in hdrs
            if present:
                present_count += 1
            checks.append({
                "name": label,
                "present": present,
                "value": (hdrs.get(header_key.lower()) or "")[:90],
                "purpose": purpose,
            })

        pct = int(round((present_count / len(SECURITY_HEADERS)) * 100))
        if pct >= 84:
            grade = "A"
        elif pct >= 66:
            grade = "B"
        elif pct >= 50:
            grade = "C"
        elif pct >= 33:
            grade = "D"
        else:
            grade = "F"

        return {
            "reachable": True,
            "status_code": resp.status_code,
            "final_url": resp.url,
            "redirect_count": len(resp.history),
            "server": hdrs.get("server", "Hidden"),
            "grade": grade,
            "score": pct,
            "present_count": present_count,
            "total_count": len(SECURITY_HEADERS),
            "checks": checks,
        }
    except requests.RequestException as exc:
        return {
            "reachable": False,
            "grade": "N/A",
            "score": None,
            "checks": [],
            "error": f"Site unreachable: {exc.__class__.__name__}",
        }


def _check_google_safe_browsing(url: str):
    api_key = (os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY") or "").strip()
    if not api_key:
        return {"configured": False, "checked": False, "is_threat": False}

    payload = {
        "client": {"clientId": "ai-digital-footprint-analyzer", "clientVersion": "2.0.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        resp = requests.post(f"{SAFE_BROWSING_ENDPOINT}?key={api_key}", json=payload, timeout=8)
        if resp.status_code != 200:
            return {"configured": True, "checked": False, "error": f"HTTP {resp.status_code}"}
        matches = (resp.json() or {}).get("matches", [])
        if matches:
            return {
                "configured": True,
                "checked": True,
                "is_threat": True,
                "threat_type": matches[0].get("threatType", "THREAT"),
            }
        return {"configured": True, "checked": True, "is_threat": False}
    except Exception as exc:
        return {"configured": True, "checked": False, "error": str(exc)}


def scan_url(input_url: str, inspect_network: bool = True) -> dict:
    normalized = normalize_url(input_url)
    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    features = _extract_features(normalized)

    findings = []
    heuristic_score = 0

    # Structural heuristics
    if features["has_ip"]:
        heuristic_score += 35
        findings.append({"severity": "high", "category": "Structure", "message": "Uses a raw IP address instead of a domain name."})
    if features["has_at"]:
        heuristic_score += 35
        findings.append({"severity": "high", "category": "Obfuscation", "message": "Contains '@' character, which can hide the real destination host."})
    if features["has_punycode"]:
        heuristic_score += 30
        findings.append({"severity": "high", "category": "Homograph", "message": "Uses punycode (xn--), often abused for lookalike phishing domains."})
    if features["has_suspicious_tld"]:
        heuristic_score += 20
        findings.append({"severity": "medium", "category": "Reputation", "message": "Top-level domain is frequently used in phishing campaigns."})
    if features["is_shortener"]:
        heuristic_score += 15
        findings.append({"severity": "medium", "category": "Obfuscation", "message": "Uses a URL shortener that masks the real destination."})
    if features["has_dangerous_ext"]:
        heuristic_score += 40
        findings.append({"severity": "high", "category": "Payload", "message": "Links directly to an executable or installer file."})
    if features["keyword_count"] >= 1:
        heuristic_score += min(25, 10 + 5 * (features["keyword_count"] - 1))
        findings.append({"severity": "medium", "category": "Social Engineering", "message": f"Contains {features['keyword_count']} sensitive/phishing keyword(s)."})
    if not features["is_https"]:
        heuristic_score += 15 if features["keyword_count"] else 10
        findings.append({"severity": "medium", "category": "Transport", "message": "Uses unencrypted HTTP instead of HTTPS."})
    if features["subdomain_depth"] >= 3:
        heuristic_score += 15
        findings.append({"severity": "medium", "category": "Structure", "message": f"Deep subdomain nesting ({features['subdomain_depth']} levels)."})
    if features["hyphen_count"] >= 3:
        heuristic_score += 12
        findings.append({"severity": "low", "category": "Structure", "message": "Multiple hyphens in domain name."})
    if features["url_length"] > 100:
        heuristic_score += 10
        findings.append({"severity": "low", "category": "Structure", "message": f"Unusually long URL ({features['url_length']} characters)."})

    # Typosquatting
    typo_alerts = _check_typosquatting(host)
    for alert in typo_alerts:
        heuristic_score += 35
        findings.append({"severity": "high", "category": "Typosquatting", "message": alert})

    # ML Model prediction
    ml_bundle = _load_ml_model()
    ml_probability = None
    ml_label = "Unavailable"
    ml_accuracy = None
    if ml_bundle:
        feat_order = ml_bundle["features"]
        X = pd.DataFrame([[features[f] for f in feat_order]], columns=feat_order)
        ml_probability = round(float(ml_bundle["model"].predict_proba(X)[0][1]) * 100, 1)
        ml_label = "Phishing" if ml_probability >= 50 else "Legitimate"
        ml_accuracy = ml_bundle.get("accuracy")

    # Optional live network inspections
    dns_info = {"resolved": False, "ips": []}
    ssl_info = {"available": False, "status": "skipped", "message": "Skipped in fast scan."}
    headers_info = {"reachable": False, "grade": "N/A", "score": None, "checks": []}
    gsb_info = {"configured": is_safe_browsing_configured(), "checked": False, "is_threat": False}

    if inspect_network:
        dns_info = _inspect_dns(host)
        if parsed.scheme == "https" or dns_info.get("resolved"):
            ssl_info = _inspect_ssl(host)
            if ssl_info.get("status") == "invalid":
                heuristic_score += 25
                findings.append({"severity": "high", "category": "TLS/SSL", "message": ssl_info["message"]})
            elif ssl_info.get("status") == "expiring":
                findings.append({"severity": "medium", "category": "TLS/SSL", "message": ssl_info["message"]})

        headers_info = _inspect_headers(normalized)
        if headers_info.get("reachable"):
            if headers_info.get("redirect_count", 0) >= 3:
                heuristic_score += 10
                findings.append({"severity": "medium", "category": "Redirects", "message": f"Redirected {headers_info['redirect_count']} times before final destination."})
            if headers_info.get("grade") in ("D", "F"):
                findings.append({"severity": "low", "category": "Headers", "message": f"Weak HTTP security headers (Grade {headers_info['grade']})."})

        gsb_info = _check_google_safe_browsing(normalized)
        if gsb_info.get("is_threat"):
            heuristic_score = 95
            findings.insert(0, {
                "severity": "high",
                "category": "Google Safe Browsing",
                "message": f"Flagged by Google Safe Browsing ({gsb_info.get('threat_type')}).",
            })

    heuristic_score = min(100, heuristic_score)

    # Combine ML + heuristic into unified risk score
    if gsb_info.get("is_threat"):
        risk_score = 95
    elif ml_probability is not None:
        risk_score = int(round(0.45 * ml_probability + 0.55 * heuristic_score))
        # Never let ML dilute strong heuristic triggers (typosquatting, IP, payload, @ obfuscation)
        if typo_alerts or heuristic_score >= 40:
            risk_score = max(risk_score, heuristic_score)
        if typo_alerts:
            risk_score = max(risk_score, 65)
    else:
        risk_score = heuristic_score

    risk_score = max(0, min(100, risk_score))

    if risk_score >= 65:
        verdict = "High Risk"
        severity = "High"
        is_threat = True
        threat_type = gsb_info.get("threat_type") or ("ML_PHISHING_MATCH" if (ml_probability or 0) >= 70 else "SUSPICIOUS_URL")
    elif risk_score >= 35:
        verdict = "Suspicious"
        severity = "Medium"
        is_threat = True
        threat_type = "SUSPICIOUS_URL"
    elif risk_score >= 15:
        verdict = "Low Risk"
        severity = "Low"
        is_threat = False
        threat_type = None
    else:
        verdict = "Safe"
        severity = "Safe"
        is_threat = False
        threat_type = None

    if not findings:
        findings.append({
            "severity": "safe",
            "category": "Clean",
            "message": "No phishing, typosquatting, or malicious URL indicators detected.",
        })

    engines = ["ML Classifier", "Heuristics & Typosquatting"]
    if inspect_network:
        engines.extend(["DNS/SSL", "HTTP Headers"])
    if gsb_info.get("checked"):
        engines.append("Google Safe Browsing")

    return {
        "normalized_url": normalized,
        "host": host,
        "scheme": parsed.scheme,
        "is_threat": is_threat,
        "risk_score": risk_score,
        "verdict": verdict,
        "severity": severity,
        "threat_type": threat_type,
        "platform_type": "MULTI_ENGINE_V2" if not gsb_info.get("checked") else "GSB_PLUS_V2",
        "threat_entry_type": "URL",
        "engines": engines,
        "ml": {
            "available": ml_bundle is not None,
            "probability": ml_probability,
            "label": ml_label,
            "accuracy": ml_accuracy,
        },
        "heuristic_score": heuristic_score,
        "features": features,
        "dns": dns_info,
        "ssl": ssl_info,
        "headers": headers_info,
        "gsb": gsb_info,
        "findings": findings,
    }
