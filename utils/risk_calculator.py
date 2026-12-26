import pickle
import os
import pandas as pd

# Load models at module level to avoid loading them on every request
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REGRESSOR_PATH = os.path.join(BASE_DIR, "models", "risk_regressor.pkl")
CLASSIFIER_PATH = os.path.join(BASE_DIR, "models", "risk_classifier.pkl")

# We use global variables so they can be loaded once
_regressor = None
_classifier = None

def load_models():
    global _regressor, _classifier
    if _regressor is None or _classifier is None:
        if os.path.exists(REGRESSOR_PATH) and os.path.exists(CLASSIFIER_PATH):
            with open(REGRESSOR_PATH, "rb") as f:
                _regressor = pickle.load(f)
            with open(CLASSIFIER_PATH, "rb") as f:
                _classifier = pickle.load(f)
        else:
            print("Models not found! Please run train_model.py first.")

def calculate_risk(data):
    load_models()
    
    # Map 'Yes' / 'No' to 1 / 0
    mapped_data = {
        'password_reuse': 1 if data.get("password_reuse") == "Yes" else 0,
        'two_factor_auth': 1 if data.get("two_factor_auth") == "Yes" else 0,
        'public_social_media': 1 if data.get("public_social_media") == "Yes" else 0,
        'unknown_links': 1 if data.get("unknown_links") == "Yes" else 0,
        'public_phone': 1 if data.get("public_phone") == "Yes" else 0,
    }
    
    if _regressor is None or _classifier is None:
        # Fallback to simple rule-based approach if models fail to load
        score = 0
        score += mapped_data['password_reuse'] * 25
        score += (1 - mapped_data['two_factor_auth']) * 20
        score += mapped_data['public_social_media'] * 15
        score += mapped_data['unknown_links'] * 25
        score += mapped_data['public_phone'] * 15
        level = "Low"
        if score > 60:
            level = "High"
        elif score > 30:
            level = "Medium"
        return min(score, 100), level

    # Convert to DataFrame to match the format used during training
    df = pd.DataFrame([mapped_data])
    
    # Ensure correct column order
    X = df[['password_reuse', 'two_factor_auth', 'public_social_media', 'unknown_links', 'public_phone']]
    
    # Predict
    score_pred = _regressor.predict(X)[0]
    level_pred = _classifier.predict(X)[0]
    
    # Ensure score is within 0-100 and rounded to int
    final_score = int(max(0, min(100, round(float(score_pred)))))
    
    return final_score, str(level_pred)