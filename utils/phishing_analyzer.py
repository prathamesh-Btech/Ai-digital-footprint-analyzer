import pickle
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, "models", "phishing_nlp.pkl")

_model = None

def load_model():
    global _model
    if _model is None:
        if os.path.exists(MODEL_PATH):
            with open(MODEL_PATH, "rb") as f:
                _model = pickle.load(f)

def analyze_email(text):
    if not text or not text.strip():
        return None
        
    load_model()
    if _model is None:
        return {"error": "NLP model not found."}
        
    prediction = _model.predict([text])[0]
    prob = _model.predict_proba([text])[0]
    
    confidence = max(prob) * 100
    
    is_phishing = bool(prediction == 1)
    
    return {
        "is_phishing": is_phishing,
        "confidence": float(round(confidence, 1)),
        "label": "Phishing/Scam" if is_phishing else "Safe",
    }
