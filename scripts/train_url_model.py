"""Train a RandomForest URL phishing classifier on structural URL features."""

from pathlib import Path
import pickle
import math
import re
from collections import Counter
from urllib.parse import urlparse

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split


BASE_DIR = Path(__file__).resolve().parent.parent
MODELS_DIR = BASE_DIR / "models"

SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz",
    ".click", ".work", ".zip", ".mov", ".loan", ".rest", ".buzz", ".pw", ".cc",
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "rb.gy", "is.gd", "ow.ly"}
PHISHING_WORDS = (
    "login", "signin", "verify", "secure", "account", "update", "password",
    "banking", "confirm", "wallet", "suspend", "billing", "invoice", "gift",
    "bonus", "claim", "unlock", "auth", "webmail", "support", "paypal", "bank",
)
DANGEROUS_EXT = (".exe", ".scr", ".apk", ".bat", ".cmd", ".vbs", ".msi", ".jar")

FEATURE_NAMES = [
    "url_length",
    "host_length",
    "path_length",
    "dot_count",
    "hyphen_count",
    "digit_count",
    "digit_ratio",
    "special_char_count",
    "has_ip",
    "has_at",
    "has_punycode",
    "is_https",
    "has_suspicious_tld",
    "is_shortener",
    "keyword_count",
    "has_dangerous_ext",
    "subdomain_depth",
    "entropy",
]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_url_features(url: str) -> dict:
    parsed = urlparse(url if "://" in url else f"https://{url}")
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
        "entropy": round(shannon_entropy(host + path), 4),
    }


def _generate_dataset(n_per_class: int = 1200, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)

    safe_domains = [
        "google.com", "github.com", "microsoft.com", "wikipedia.org", "python.org",
        "stackoverflow.com", "mozilla.org", "cloudflare.com", "openai.com", "linkedin.com",
        "apple.com", "amazon.com", "nytimes.com", "bbc.co.uk", "mit.edu", "reddit.com",
        "stripe.com", "netlify.app", "vercel.com", "docs.python.org", "learn.microsoft.com",
    ]
    safe_paths = [
        "", "/", "/about", "/docs", "/blog/2026/update", "/products/security",
        "/en/articles/overview", "/search?q=cybersecurity", "/help/center",
        "/repositories/sample-project", "/account/settings", "/login",
    ]
    brands = ["paypal", "google", "microsoft", "apple", "amazon", "chase", "netflix", "bank", "meta"]
    bad_tlds = list(SUSPICIOUS_TLDS)
    bad_paths = [
        "/verify/account/login", "/secure-signin?id=89342", "/update/password/now",
        "/billing/invoice/confirm", "/auth/token/session-expired", "/wallet/unlock",
        "/download/security-patch.exe", "/free/gift/claim.apk", "/webmail/quota/upgrade",
    ]

    rows = []

    for _ in range(n_per_class):
        scheme = "https" if rng.random() < 0.92 else "http"
        domain = str(rng.choice(safe_domains))
        if rng.random() < 0.2:
            sub = str(rng.choice(["www", "docs", "blog", "api", "support", "dev"]))
            domain = f"{sub}.{domain}"
        path = str(rng.choice(safe_paths))
        if rng.random() < 0.15:
            slug = "".join(rng.choice(list("abcdefghijklmnopqrstuvwxyz0123456789-"), size=int(rng.integers(5, 16))))
            path = f"{path.rstrip('/')}/{slug}"
        url = f"{scheme}://{domain}{path}"
        feats = extract_url_features(url)
        feats["label"] = 0
        rows.append(feats)

    for _ in range(n_per_class):
        pattern = int(rng.integers(0, 6))
        if pattern == 0:
            # Raw IP phishing
            ip = ".".join(str(int(rng.integers(10, 240))) for _ in range(4))
            url = f"http://{ip}{rng.choice(bad_paths)}"
        elif pattern == 1:
            # Brand impersonation with hyphens & bad TLD
            brand = str(rng.choice(brands))
            word = str(rng.choice(["secure", "login", "verify", "update", "auth", "portal", "support"]))
            tld = str(rng.choice(bad_tlds))
            num = int(rng.integers(1, 999)) if rng.random() < 0.5 else ""
            host = f"{brand}-{word}-{num}{tld}".replace("--", "-").strip("-")
            scheme = "http" if rng.random() < 0.65 else "https"
            url = f"{scheme}://{host}{rng.choice(bad_paths)}"
        elif pattern == 2:
            # Deep subdomain spoof
            brand = str(rng.choice(brands))
            rand = "".join(rng.choice(list("abcdefghjkmnpqrstuvwxyz0123456789"), size=int(rng.integers(6, 14))))
            tld = str(rng.choice(bad_tlds + [".com", ".net"]))
            url = f"https://{brand}.com.security-check.verify-{rand}{tld}{rng.choice(bad_paths)}"
        elif pattern == 3:
            # '@' obfuscation or punycode
            brand = str(rng.choice(brands))
            if rng.random() < 0.5:
                url = f"https://www.{brand}.com@xn--{brand}-9za{rng.choice(bad_tlds)}/login"
            else:
                url = f"http://xn--pple-43d{rng.choice(bad_tlds)}{rng.choice(bad_paths)}"
        elif pattern == 4:
            # Malicious download or shortener
            if rng.random() < 0.5:
                short = str(rng.choice(list(SHORTENERS)))
                code = "".join(rng.choice(list("abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ0123456789"), size=7))
                url = f"http://{short}/{code}?verify=1&login=true"
            else:
                rand = "".join(rng.choice(list("abcdefghijklmnopqrstuvwxyz0123456789"), size=12))
                ext = str(rng.choice(DANGEROUS_EXT))
                url = f"http://update-{rand}{rng.choice(bad_tlds)}/patch/setup{ext}"
        else:
            # Long obfuscated query string phishing
            brand = str(rng.choice(brands))
            tok = "".join(rng.choice(list("abcdef0123456789"), size=40))
            url = f"http://secure-{brand}-verify{rng.choice(bad_tlds)}/auth/login?session={tok}&redirect=account"

        feats = extract_url_features(url)
        feats["label"] = 1
        rows.append(feats)

    return pd.DataFrame(rows)


def train():
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    df = _generate_dataset(n_per_class=1200, seed=42)
    X = df[FEATURE_NAMES]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    model = RandomForestClassifier(
        n_estimators=180,
        max_depth=14,
        min_samples_leaf=2,
        random_state=42,
    )
    model.fit(X_train, y_train)

    preds = model.predict(X_test)
    acc = accuracy_score(y_test, preds)
    print(f"URL Phishing ML Model Accuracy: {acc * 100:.2f}%")
    print(classification_report(y_test, preds, target_names=["Legitimate", "Phishing"]))

    out_path = MODELS_DIR / "url_phishing_model.pkl"
    with open(out_path, "wb") as f:
        pickle.dump({"model": model, "features": FEATURE_NAMES, "accuracy": round(acc * 100, 1)}, f)
    print(f"Saved -> {out_path}")


if __name__ == "__main__":
    train()
