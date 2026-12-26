"""Digital Footprint Scanner: Email Breach Check, DNS MX/SPF/DMARC Posture & Passive Username Scan."""

from concurrent.futures import ThreadPoolExecutor, as_completed
import re
from urllib.parse import quote

import requests

from config import get_db_connection


DOH_ENDPOINT = "https://dns.google/resolve"

USERNAME_PLATFORMS = [
    ("GitHub", "https://github.com/{u}", "https://api.github.com/users/{u}"),
    ("GitLab", "https://gitlab.com/{u}", "https://gitlab.com/api/v4/users?username={u}"),
    ("Reddit", "https://www.reddit.com/user/{u}", "https://www.reddit.com/user/{u}/about.json"),
    ("PyPI", "https://pypi.org/user/{u}/", "https://pypi.org/user/{u}/"),
    ("Dev.to", "https://dev.to/{u}", "https://dev.to/api/users/by_username?url={u}"),
    ("DockerHub", "https://hub.docker.com/u/{u}", "https://hub.docker.com/v2/users/{u}/"),
    ("HackerNews", "https://news.ycombinator.com/user?id={u}", "https://hacker-news.firebaseio.com/v0/user/{u}.json"),
    ("Keybase", "https://keybase.io/{u}", "https://keybase.io/_/api/1.0/user/lookup.json?username={u}"),
]


def check_email_breach(email: str):
    if not email or not email.strip():
        return None

    normalized = email.strip().lower()

    # 1. Live XposedOrNot API lookup
    try:
        url = f"https://api.xposedornot.com/v1/check-email/{quote(normalized, safe='')}"
        resp = requests.get(url, timeout=6, headers={"User-Agent": "AI-Digital-Footprint-Analyzer/2.0"})
        if resp.status_code == 200:
            data = resp.json()
            if isinstance(data, dict) and data.get("breaches"):
                breaches = data["breaches"]
                if isinstance(breaches, list) and len(breaches) > 0:
                    blist = breaches[0] if isinstance(breaches[0], list) else breaches
                    if isinstance(blist, list) and len(blist) > 0:
                        return {
                            "email": normalized,
                            "breached": True,
                            "breach_count": len(blist),
                            "breaches": [str(b) for b in blist[:12]],
                            "breach_source": ", ".join(str(b) for b in blist[:5]) + ("..." if len(blist) > 5 else ""),
                            "breach_date": "Multiple dates",
                            "severity": "High" if len(blist) >= 3 else "Medium",
                            "source": "XposedOrNot Live API",
                            "notes": f"Exposed in {len(blist)} known data breach(es).",
                            "actions": [
                                "Change passwords immediately on the affected services and any site reusing them.",
                                "Enable app-based Two-Factor Authentication (2FA) on your email account first.",
                                "Watch out for targeted phishing emails referencing these leaked services.",
                            ],
                        }
    except Exception:
        pass

    # 2. Local SQLite breach database fallback
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        """
        SELECT email, breach_source, breach_date, severity, notes
        FROM breach_records
        WHERE LOWER(email) = LOWER(?)
        LIMIT 1
        """,
        (normalized,),
    )
    record = cur.fetchone()
    conn.close()

    if record:
        r = dict(record)
        return {
            "email": r["email"],
            "breached": True,
            "breach_count": 1,
            "breaches": [r["breach_source"]],
            "breach_source": r["breach_source"],
            "breach_date": r["breach_date"],
            "severity": r["severity"],
            "source": "Local Breach Archive",
            "notes": r["notes"],
            "actions": [
                "Rotate passwords for this email address and enable 2FA.",
                "Audit recent logins and connected third-party apps.",
            ],
        }

    return None


def _doh_query(name: str, record_type: str) -> list:
    try:
        resp = requests.get(
            DOH_ENDPOINT,
            params={"name": name, "type": record_type},
            timeout=5,
            headers={"Accept": "application/dns-json"},
        )
        if resp.status_code != 200:
            return []
        data = resp.json() or {}
        answers = data.get("Answer") or []
        return [a.get("data", "").strip('"') for a in answers if a.get("data")]
    except Exception:
        return []


def check_domain_email_posture(target: str) -> dict:
    """Inspect real DNS MX, SPF, and DMARC records via DNS-over-HTTPS."""
    if not target or not target.strip():
        return {"error": "Please enter a domain name or email address."}

    cleaned = target.strip().lower()
    if "@" in cleaned:
        domain = cleaned.split("@", 1)[1]
    else:
        domain = re.sub(r"^https?://", "", cleaned).split("/")[0].split(":")[0]

    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", domain):
        return {"error": "Enter a valid domain name (e.g., example.com)."}

    mx_records = _doh_query(domain, "MX")
    txt_records = _doh_query(domain, "TXT")
    dmarc_records = _doh_query(f"_dmarc.{domain}", "TXT")

    spf_record = next((r for r in txt_records if r.lower().startswith("v=spf1")), None)
    dmarc_record = next((r for r in dmarc_records if r.lower().startswith("v=dmarc1")), None)

    dmarc_policy = "None"
    if dmarc_record:
        m = re.search(r"p=(none|quarantine|reject)", dmarc_record.lower())
        dmarc_policy = m.group(1).capitalize() if m else "Unknown"

    score = 0
    findings = []

    if mx_records:
        score += 25
        findings.append({"status": "pass", "label": "MX Records", "detail": f"Found {len(mx_records)} mail exchange server(s)."})
    else:
        findings.append({"status": "warn", "label": "MX Records", "detail": "No MX records found (domain may not receive email)."})

    if spf_record:
        if "-all" in spf_record:
            score += 35
            findings.append({"status": "pass", "label": "SPF Policy", "detail": "Strict SPF (-all) blocks unauthorized senders."})
        elif "~all" in spf_record:
            score += 25
            findings.append({"status": "warn", "label": "SPF Policy", "detail": "SoftFail SPF (~all) detected; consider enforcing -all."})
        else:
            score += 15
            findings.append({"status": "warn", "label": "SPF Policy", "detail": "SPF record exists but lacks a strict -all rule."})
    else:
        findings.append({"status": "fail", "label": "SPF Policy", "detail": "Missing SPF record — attackers can spoof emails from this domain."})

    if dmarc_record:
        if dmarc_policy == "Reject":
            score += 40
            findings.append({"status": "pass", "label": "DMARC Policy", "detail": "Enforced (p=reject) provides strong spoofing protection."})
        elif dmarc_policy == "Quarantine":
            score += 30
            findings.append({"status": "warn", "label": "DMARC Policy", "detail": "Partial enforcement (p=quarantine)."})
        else:
            score += 15
            findings.append({"status": "warn", "label": "DMARC Policy", "detail": "Monitoring only (p=none); spoofed mail is still delivered."})
    else:
        findings.append({"status": "fail", "label": "DMARC Policy", "detail": "Missing DMARC record — high risk of email spoofing/phishing."})

    if score >= 85:
        grade, severity = "A", "Safe"
    elif score >= 65:
        grade, severity = "B", "Low"
    elif score >= 45:
        grade, severity = "C", "Medium"
    else:
        grade, severity = "D", "High"

    return {
        "domain": domain,
        "score": score,
        "grade": grade,
        "severity": severity,
        "mx_records": mx_records[:5],
        "spf_record": spf_record,
        "dmarc_record": dmarc_record,
        "dmarc_policy": dmarc_policy,
        "findings": findings,
    }


def _check_single_platform(platform_tuple, username: str) -> dict:
    name, profile_tpl, api_tpl = platform_tuple
    profile_url = profile_tpl.format(u=quote(username, safe=""))
    check_url = api_tpl.format(u=quote(username, safe=""))
    try:
        resp = requests.get(
            check_url,
            timeout=5,
            headers={"User-Agent": "AI-Digital-Footprint-Analyzer/2.0"},
        )
        found = False
        if name == "GitLab":
            found = resp.status_code == 200 and isinstance(resp.json(), list) and len(resp.json()) > 0
        elif name == "HackerNews":
            found = resp.status_code == 200 and resp.json() is not None
        elif name == "Keybase":
            data = resp.json() if resp.status_code == 200 else {}
            found = bool(data.get("them"))
        else:
            found = resp.status_code == 200

        return {
            "platform": name,
            "found": found,
            "url": profile_url,
            "status": "Exposed" if found else "Not Found",
        }
    except Exception:
        return {
            "platform": name,
            "found": False,
            "url": profile_url,
            "status": "Unreachable",
        }


def scan_username_footprint(username: str) -> dict:
    """Passively check where a public username handle is exposed."""
    if not username or not username.strip():
        return {"error": "Please enter a username handle."}

    clean = username.strip().lstrip("@")
    if not re.fullmatch(r"[A-Za-z0-9._-]{2,39}", clean):
        return {"error": "Username must be 2–39 characters (letters, numbers, '.', '_', '-')."}

    results = []
    with ThreadPoolExecutor(max_workers=6) as executor:
        futures = [executor.submit(_check_single_platform, p, clean) for p in USERNAME_PLATFORMS]
        for fut in as_completed(futures):
            results.append(fut.result())

    results.sort(key=lambda x: (not x["found"], x["platform"]))
    exposed_count = sum(1 for r in results if r["found"])

    if exposed_count >= 5:
        severity = "High"
        exposure_level = "High Public Footprint"
    elif exposed_count >= 3:
        severity = "Medium"
        exposure_level = "Moderate Public Footprint"
    elif exposed_count >= 1:
        severity = "Low"
        exposure_level = "Low Public Footprint"
    else:
        severity = "Safe"
        exposure_level = "Minimal Public Footprint"

    return {
        "username": clean,
        "exposed_count": exposed_count,
        "total_checked": len(results),
        "severity": severity,
        "exposure_level": exposure_level,
        "results": results,
    }
