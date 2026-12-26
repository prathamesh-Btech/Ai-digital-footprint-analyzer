from urllib.parse import quote
from config import get_db_connection
import requests


def check_breach(email):
    if not email or not email.strip():
        return None

    normalized_email = email.strip().lower()

    # Try external XposedOrNot API
    try:
        url = f"https://api.xposedornot.com/v1/check-email/{quote(normalized_email, safe='')}"
        response = requests.get(url, timeout=5)
        if response.status_code == 200:
            data = response.json()
            if isinstance(data, dict) and data.get("breaches"):
                breaches = data["breaches"]
                if isinstance(breaches, list) and len(breaches) > 0:
                    breaches_list = breaches[0] if isinstance(breaches[0], list) else breaches
                    if isinstance(breaches_list, list) and len(breaches_list) > 0:
                        return {
                            "email": normalized_email,
                            "breach_source": ", ".join(str(b) for b in breaches_list[:5]) + ("..." if len(breaches_list) > 5 else ""),
                            "breach_date": "Various",
                            "severity": "High" if len(breaches_list) > 3 else "Medium",
                            "notes": f"Found in {len(breaches_list)} total data breaches."
                        }
    except Exception as e:
        print(f"API Error: {e}")

    # Fallback to local DB
    connection = get_db_connection()
    cursor = connection.cursor()
    cursor.execute(
        """
        SELECT email, breach_source, breach_date, severity, notes
        FROM breach_records
        WHERE LOWER(email) = LOWER(?)
        LIMIT 1
        """,
        (normalized_email,)
    )
    record = cursor.fetchone()
    connection.close()

    if not record:
        return None

    return dict(record)