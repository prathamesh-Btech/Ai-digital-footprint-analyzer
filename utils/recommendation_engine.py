def get_recommendations(data):
    if not data:
        return []

    recommendations = []

    if data.get("password_reuse") == "Yes":
        recommendations.append(
            "Use unique passwords for every account."
        )

    if data.get("two_factor_auth") == "No":
        recommendations.append(
            "Enable Two-Factor Authentication."
        )

    if data.get("unknown_links") == "Yes":
        recommendations.append(
            "Avoid clicking unknown links."
        )

    if data.get("public_social_media") == "Yes":
        recommendations.append(
            "Make social media accounts private."
        )

    if data.get("public_phone") == "Yes":
        recommendations.append(
            "Hide personal phone number from public profiles."
        )

    return recommendations