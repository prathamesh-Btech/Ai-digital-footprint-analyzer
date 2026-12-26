import json
import os
from pathlib import Path
import sqlite3
from datetime import datetime, timedelta


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "database" / "database.db"


def _load_env_file():
    env_path = BASE_DIR / ".env"
    if not env_path.exists():
        return

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, value)


_load_env_file()


def get_secret_key():
    return os.environ.get("FLASK_SECRET") or "cybersecurity_v2_dev_secret_change_me"


def get_db_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def log_scan(user_id, scan_type, target, score, severity, summary, details=None):
    """Persist any scanner result to the unified scan_history table."""
    if not user_id:
        return
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO scan_history (user_id, scan_type, target, score, severity, summary, details_json)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            scan_type,
            str(target)[:255],
            int(score) if score is not None else None,
            severity,
            str(summary)[:500],
            json.dumps(details or {}),
        ),
    )
    conn.commit()
    conn.close()


def init_db():
    connection = get_db_connection()
    cursor = connection.cursor()

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS users(
            user_id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS assessments(
            assessment_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            password_reuse TEXT,
            two_factor_auth TEXT,
            public_social_media TEXT,
            unknown_links TEXT,
            public_phone TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            assessment_date DATETIME DEFAULT CURRENT_TIMESTAMP
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS breach_records(
            breach_id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            breach_source TEXT NOT NULL,
            breach_date TEXT NOT NULL,
            severity TEXT NOT NULL,
            notes TEXT
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS url_checks(
            check_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            input_url TEXT NOT NULL,
            normalized_url TEXT NOT NULL,
            is_threat INTEGER NOT NULL,
            threat_type TEXT,
            platform_type TEXT,
            threat_entry_type TEXT,
            checked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            error_message TEXT
        )
        """
    )

    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS scan_history(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            scan_type TEXT NOT NULL,
            target TEXT NOT NULL,
            score INTEGER,
            severity TEXT NOT NULL,
            summary TEXT NOT NULL,
            details_json TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
        """
    )

    cursor.execute(
        "CREATE INDEX IF NOT EXISTS idx_breach_records_email ON breach_records(email)"
    )
    cursor.execute(
        "CREATE INDEX IF NOT EXISTS idx_url_checks_user_id ON url_checks(user_id)"
    )
    cursor.execute(
        "CREATE INDEX IF NOT EXISTS idx_scan_history_user_id ON scan_history(user_id, created_at DESC)"
    )

    cursor.execute("SELECT COUNT(*) AS count FROM breach_records")
    existing_count = cursor.fetchone()["count"]

    if existing_count < 100:
        seed_breach_records(cursor)

    connection.commit()
    connection.close()


def seed_breach_records(cursor):
    first_names = [
        "alex", "sam", "jordan", "taylor", "morgan", "casey", "riley", "drew",
        "jamie", "cameron", "miles", "bailey", "quinn", "avery", "skyler", "emerson",
        "hayden", "rowan", "reese", "sage"
    ]
    last_names = [
        "smith", "johnson", "brown", "jones", "miller", "wilson", "moore", "taylor",
        "anderson", "thomas", "jackson", "white", "harris", "martin", "lee", "walker"
    ]
    domains = ["gmail.com", "yahoo.com", "outlook.com", "proton.me", "hotmail.com", "icloud.com"]
    sources = ["SocialLeak", "RetailLeak", "ForumDump", "CloudLeak", "ServiceExposure", "DataBroker"]
    severities = ["Low", "Medium", "High"]

    records = []
    base_date = datetime(2019, 1, 1)

    for index, first_name in enumerate(first_names):
        for domain_index, domain in enumerate(domains):
            for number in range(1, 3):
                last_name = last_names[(index + domain_index + number) % len(last_names)]
                email = f"{first_name}.{last_name}{number}@{domain}"
                breach_date = (base_date + timedelta(days=(index * 17 + domain_index * 23 + number * 29))).strftime("%Y-%m-%d")
                source = sources[(index + domain_index + number) % len(sources)]
                severity = severities[(index + number) % len(severities)]
                notes = f"Sample record from {source} affecting public email exposure."
                records.append((email, source, breach_date, severity, notes))

    cursor.executemany(
        """
        INSERT OR IGNORE INTO breach_records
        (email, breach_source, breach_date, severity, notes)
        VALUES (?, ?, ?, ?, ?)
        """,
        records
    )


init_db()
