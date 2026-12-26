"""Advanced Password Auditor with entropy, crack-time estimate, k-anonymity HIBP check & generator."""

import hashlib
import math
import re
import secrets
import string

import requests


COMMON_PASSWORDS = {
    "password", "123456", "12345678", "123456789", "qwerty", "abc123",
    "letmein", "welcome", "admin", "iloveyou", "monkey", "dragon",
    "password1", "password123", "qwerty123", "passw0rd", "master",
    "sunshine", "football", "shadow", "superman", "india123",
}

KEYBOARD_RUNS = ("qwerty", "asdfgh", "zxcvbn", "123456", "654321", "abcdef", "987654")


def _estimate_charset_size(password: str) -> int:
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"\d", password):
        pool += 10
    if re.search(r"[^A-Za-z0-9\s]", password):
        pool += 32
    if re.search(r"\s", password):
        pool += 1
    return max(pool, 1)


def _format_crack_time(seconds: float) -> str:
    if seconds < 1:
        return "Instant (< 1 second)"
    if seconds < 60:
        return f"{int(seconds)} seconds"
    minutes = seconds / 60
    if minutes < 60:
        return f"{int(minutes)} minutes"
    hours = minutes / 60
    if hours < 24:
        return f"{int(hours)} hours"
    days = hours / 24
    if days < 365:
        return f"{int(days)} days"
    years = days / 365.25
    if years < 1000:
        return f"{int(years):,} years"
    if years < 1e6:
        return f"{years / 1e3:,.1f}K years"
    if years < 1e9:
        return f"{years / 1e6:,.1f}M years"
    if years < 1e12:
        return f"{years / 1e9:,.1f}B years"
    return "Centuries (Practically uncrackable)"


def check_hibp_pwned(password: str) -> dict:
    """Privacy-preserving k-anonymity lookup via HIBP Pwned Passwords API.

    Only the first 5 characters of the SHA-1 hash are sent over the network.
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    try:
        resp = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            timeout=5,
            headers={"Add-Padding": "true", "User-Agent": "AI-Digital-Footprint-Analyzer/2.0"},
        )
        if resp.status_code != 200:
            return {"checked": False, "pwned": False, "count": 0, "error": f"API returned HTTP {resp.status_code}"}

        for line in resp.text.splitlines():
            if ":" not in line:
                continue
            h_suffix, count_str = line.split(":", 1)
            if h_suffix.strip().upper() == suffix:
                count = int(count_str.strip())
                if count > 0:
                    return {"checked": True, "pwned": True, "count": count}
        return {"checked": True, "pwned": False, "count": 0}
    except Exception:
        return {"checked": False, "pwned": False, "count": 0, "error": "Breach API unreachable (offline)."}


def audit_password(password: str, check_breach_api: bool = True) -> dict:
    if not password:
        return {"error": "Password cannot be empty."}

    lower = password.lower()
    length = len(password)
    pool = _estimate_charset_size(password)
    entropy = round(length * math.log2(pool), 1)

    # Assume modern GPU offline cracking at 10 billion guesses/sec
    avg_guesses = 0.5 * (2 ** min(entropy, 120))
    crack_seconds = avg_guesses / 1e10
    crack_time = _format_crack_time(crack_seconds)

    checks = {
        "length_12": length >= 12,
        "uppercase": bool(re.search(r"[A-Z]", password)),
        "lowercase": bool(re.search(r"[a-z]", password)),
        "digits": bool(re.search(r"\d", password)),
        "symbols": bool(re.search(r"[^A-Za-z0-9\s]", password)),
        "no_repeats": not bool(re.search(r"(.)\1{2,}", password)),
        "no_common": lower not in COMMON_PASSWORDS,
    }

    warnings = []
    suggestions = []

    if lower in COMMON_PASSWORDS:
        warnings.append("This is a widely known compromised/common password.")
    if any(run in lower for run in KEYBOARD_RUNS):
        warnings.append("Contains a predictable keyboard or sequential pattern.")
    if re.search(r"(.)\1{2,}", password):
        warnings.append("Contains 3+ repeated identical characters.")
    if re.search(r"(19|20)\d{2}", password):
        warnings.append("Contains a year pattern, which attackers guess early.")

    if length < 12:
        suggestions.append("Increase length to at least 12–16 characters (use a passphrase).")
    if not checks["uppercase"]:
        suggestions.append("Add uppercase letters (A–Z).")
    if not checks["lowercase"]:
        suggestions.append("Add lowercase letters (a–z).")
    if not checks["digits"]:
        suggestions.append("Add digits (0–9).")
    if not checks["symbols"]:
        suggestions.append("Add special symbols (!, #, $, %, &, *, _).")

    hibp = check_hibp_pwned(password) if check_breach_api else {"checked": False, "pwned": False, "count": 0}
    if hibp.get("pwned"):
        warnings.insert(0, f"Found {hibp['count']:,} times in real public data breaches!")
        suggestions.insert(0, "Stop using this password immediately and replace it on every account.")

    # Compute 0-100 score
    score = min(65, int(entropy * 0.85))
    score += 10 if checks["uppercase"] and checks["lowercase"] else 0
    score += 10 if checks["digits"] else 0
    score += 15 if checks["symbols"] else 0
    if lower in COMMON_PASSWORDS:
        score = min(score, 10)
    if any(run in lower for run in KEYBOARD_RUNS):
        score = max(0, score - 15)
    if not checks["no_repeats"]:
        score = max(0, score - 10)
    if hibp.get("pwned"):
        score = min(score, 15)

    score = max(0, min(100, score))

    if hibp.get("pwned") or score < 35:
        strength = "Critical" if hibp.get("pwned") else "Weak"
        severity = "High"
    elif score < 60:
        strength = "Fair"
        severity = "Medium"
    elif score < 80:
        strength = "Strong"
        severity = "Low"
    else:
        strength = "Excellent"
        severity = "Safe"

    if not suggestions:
        suggestions.append("Great password! Store it in a reputable password manager and enable 2FA.")

    return {
        "score": score,
        "strength": strength,
        "severity": severity,
        "length": length,
        "entropy": entropy,
        "charset_size": pool,
        "crack_time": crack_time,
        "checks": checks,
        "warnings": warnings,
        "suggestions": suggestions,
        "hibp": hibp,
    }


def generate_strong_password(length: int = 18) -> str:
    length = max(12, min(64, int(length)))
    symbols = "!@#$%^&*-_+="
    alphabet = string.ascii_lowercase + string.ascii_uppercase + string.digits + symbols

    required = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(symbols),
    ]
    rest = [secrets.choice(alphabet) for _ in range(length - len(required))]
    chars = required + rest
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)
