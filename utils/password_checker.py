import re


def check_password_strength(password):
    if not password:
        return "Weak"

    score = 0

    if len(password) >= 8:
        score += 1

    if re.search(r'[A-Z]', password):
        score += 1

    if re.search(r'[a-z]', password):
        score += 1

    if re.search(r'\d', password):
        score += 1

    if re.search(r'[^A-Za-z0-9\s]', password):
        score += 1

    if score <= 2:
        return "Weak"
    elif score <= 4:
        return "Medium"
    return "Strong"