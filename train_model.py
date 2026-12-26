import pandas as pd
import numpy as np
import pickle
import os
from sklearn.ensemble import RandomForestClassifier, RandomForestRegressor
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, mean_absolute_error

def train_models():
    if not os.path.exists("models"):
        os.makedirs("models")

    # Load dataset
    print("Loading data...")
    data = pd.read_csv("dataset.csv")

    # Features (X)
    X = data[['password_reuse', 'two_factor_auth', 'public_social_media', 'unknown_links', 'public_phone']]
    
    # Targets (y_score for regression, y_level for classification)
    y_score = data['risk_score']
    y_level = data['risk_level']

    # Train/Test Split
    X_train, X_test, y_score_train, y_score_test, y_level_train, y_level_test = train_test_split(
        X, y_score, y_level, test_size=0.2, random_state=42
    )

    print("Training Random Forest Regressor for Risk Score...")
    regressor = RandomForestRegressor(n_estimators=100, random_state=42)
    regressor.fit(X_train, y_score_train)

    print("Training Random Forest Classifier for Risk Level...")
    classifier = RandomForestClassifier(n_estimators=100, random_state=42)
    classifier.fit(X_train, y_level_train)

    # Evaluate
    score_preds = regressor.predict(X_test)
    level_preds = classifier.predict(X_test)

    print(f"Regressor Mean Absolute Error: {mean_absolute_error(y_score_test, score_preds):.2f}")
    print(f"Classifier Accuracy: {accuracy_score(y_level_test, level_preds):.2f}")

    # Save Models
    with open("models/risk_regressor.pkl", "wb") as f:
        pickle.dump(regressor, f)
    with open("models/risk_classifier.pkl", "wb") as f:
        pickle.dump(classifier, f)

    print("Models saved successfully to models/")

if __name__ == "__main__":
    train_models()