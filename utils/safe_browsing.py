import ipaddress
import os
import re
from urllib.parse import urlparse

import requests


SAFE_BROWSING_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
SAFE_BROWSING_THREAT_TYPES = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"]
SAFE_BROWSING_PLATFORM_TYPES = ["ANY_PLATFORM"]
SAFE_BROWSING_ENTRY_TYPES = ["URL"]

SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz",
    ".click", ".work", ".zip", ".mov", ".loan", ".rest", ".buzz",
}
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "is.gd", "ow.ly", "shorturl.at",
}
PHISHING_KEYWORDS = {
    "login", "signin", "sign-in", "verify", "verification", "secure", "account",
    "update", "password", "banking", "confirm", "wallet", "suspend", "suspended",
    "unlock", "billing", "invoice", "gift", "bonus", "claim",
}
BRAND_DOMAINS = {
    "paypal": "paypal.com",
    "google": "google.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "netflix": "netflix.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
}
DANGEROUS_EXTENSIONS = (".exe", ".scr", ".apk", ".bat", ".cmd", ".vbs", ".msi", ".jar")


class SafeBrowsingError(Exception):
    pass


def is_safe_browsing_configured(api_key=None):
    return bool((api_key or os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY") or "").strip())


def normalize_url(input_url):
    if not input_url:
        raise SafeBrowsingError("A URL is required.")

    url = input_url.strip()
    if not url:
        raise SafeBrowsingError("A URL is required.")

    parsed = urlparse(url)
    if not parsed.scheme:
        url = f"https://{url}"
        parsed = urlparse(url)

    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise SafeBrowsingError("Enter a valid HTTP or HTTPS URL with a host name.")

    return url


def analyze_url_heuristic(normalized_url):
    parsed = urlparse(normalized_url)
    host = (parsed.hostname or "").lower()
    full_lower = normalized_url.lower()

    findings = []
    score = 0

    # 1. Raw IP address host
    try:
        ipaddress.ip_address(host)
        score += 40
        findings.append("URL uses a raw IP address instead of a domain name.")
    except ValueError:
        pass

    # 2. '@' credential obfuscation
    if "@" in (parsed.netloc or ""):
        score += 35
        findings.append("URL contains '@' which can mask the real destination host.")

    # 3. Punycode / homograph attack indicator
    if "xn--" in host:
        score += 30
        findings.append("Domain uses punycode (xn--), which is sometimes used for lookalike domains.")

    # 4. Suspicious TLD
    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            score += 20
            findings.append(f"Domain uses a commonly abused top-level domain ({tld}).")
            break

    # 5. URL shortener
    if host in URL_SHORTENERS:
        score += 15
        findings.append("URL uses a link shortener, hiding the final destination.")

    # 6. Brand impersonation heuristic
    for brand, official_domain in BRAND_DOMAINS.items():
        if brand in host and host != official_domain and not host.endswith(f".{official_domain}"):
            score += 35
            findings.append(f"Domain references '{brand}' but is not an official {official_domain} domain.")
            break

    # 7. Phishing keywords
    matched_keywords = sorted({kw for kw in PHISHING_KEYWORDS if kw in full_lower})
    if matched_keywords:
        keyword_points = min(25, 10 + 5 * (len(matched_keywords) - 1))
        score += keyword_points
        findings.append(f"Contains sensitive/phishing keywords: {', '.join(matched_keywords[:5])}.")

    # 8. Unencrypted HTTP with sensitive terms
    if parsed.scheme == "http":
        if matched_keywords:
            score += 20
            findings.append("Uses unencrypted HTTP with account/login keywords.")
        else:
            score += 10
            findings.append("Uses unencrypted HTTP instead of HTTPS.")

    # 9. Excessive subdomains or hyphens
    if host.count(".") >= 4:
        score += 15
        findings.append("Domain has many subdomains, which is common in phishing URLs.")
    if host.count("-") >= 3:
        score += 15
        findings.append("Domain contains multiple hyphens.")

    # 10. Very long URL
    if len(normalized_url) > 100:
        score += 10
        findings.append("URL is unusually long (>100 characters).")

    # 11. Potentially dangerous downloadable file
    if any(re.search(rf"{re.escape(ext)}(\?|$|/)", parsed.path.lower()) for ext in DANGEROUS_EXTENSIONS):
        score += 40
        findings.append("URL points directly to an executable or installer file.")

    # 12. Explicit phishing test marker
    if "phishing" in full_lower or "malware" in full_lower:
        score += 15
        findings.append("URL text references phishing or malware.")

    score = min(100, score)
    is_threat = score >= 40

    if not findings:
        findings.append("No common heuristic phishing or malware indicators detected.")

    return {
        "is_threat": is_threat,
        "normalized_url": normalized_url,
        "matches": [],
        "threat_type": "SUSPICIOUS_HEURISTIC" if is_threat else None,
        "platform_type": "LOCAL_HEURISTIC",
        "threat_entry_type": "URL",
        "cache_duration": None,
        "source": "local_heuristic",
        "risk_score": score,
        "findings": findings,
    }


def check_url_threat(input_url, api_key=None, session=None, allow_heuristic_fallback=True):
    normalized_url = normalize_url(input_url)
    api_key = (api_key or os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY") or "").strip()
    if not api_key:
        if allow_heuristic_fallback:
            return analyze_url_heuristic(normalized_url)
        raise SafeBrowsingError("Google Safe Browsing API key is not configured.")

    request_session = session or requests
    payload = {
        "client": {
            "clientId": "ai-digital-footprint-analyzer",
            "clientVersion": "1.0.0",
        },
        "threatInfo": {
            "threatTypes": SAFE_BROWSING_THREAT_TYPES,
            "platformTypes": SAFE_BROWSING_PLATFORM_TYPES,
            "threatEntryTypes": SAFE_BROWSING_ENTRY_TYPES,
            "threatEntries": [{"url": normalized_url}],
        },
    }

    try:
        response = request_session.post(
            f"{SAFE_BROWSING_ENDPOINT}?key={api_key}",
            json=payload,
            timeout=12,
        )
    except requests.RequestException as exc:
        raise SafeBrowsingError(f"Safe Browsing request failed: {exc}") from exc

    if response.status_code != 200:
        raise SafeBrowsingError(f"Safe Browsing request failed with status {response.status_code}.")

    try:
        data = response.json() or {}
    except ValueError as exc:
        raise SafeBrowsingError("Safe Browsing returned an invalid JSON response.") from exc

    matches = data.get("matches", [])
    if not matches:
        return {
            "is_threat": False,
            "normalized_url": normalized_url,
            "matches": [],
            "platform_type": "GOOGLE_SAFE_BROWSING",
            "threat_entry_type": "URL",
            "source": "google_safe_browsing",
        }

    first_match = matches[0]
    threat_type = first_match.get("threatType")
    platform_type = first_match.get("platformType")
    threat_entry_type = first_match.get("threatEntryType")

    return {
        "is_threat": True,
        "normalized_url": normalized_url,
        "matches": matches,
        "threat_type": threat_type,
        "platform_type": platform_type,
        "threat_entry_type": threat_entry_type,
        "cache_duration": first_match.get("cacheDuration"),
        "source": "google_safe_browsing",
    }
