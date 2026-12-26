import pandas as pd
import numpy as np

np.random.seed(42)
num_samples = 5000

data = {
    'password_reuse': np.random.choice([0, 1], size=num_samples, p=[0.4, 0.6]),
    'two_factor_auth': np.random.choice([0, 1], size=num_samples, p=[0.7, 0.3]),
    'public_social_media': np.random.choice([0, 1], size=num_samples, p=[0.5, 0.5]),
    'unknown_links': np.random.choice([0, 1], size=num_samples, p=[0.8, 0.2]),
    'public_phone': np.random.choice([0, 1], size=num_samples, p=[0.6, 0.4])
}

df = pd.DataFrame(data)

# Advanced non-linear risk calculation for the dataset
def calc_risk(row):
    score = 0
    # Base linear weights
    score += row['password_reuse'] * 25
    score += (1 - row['two_factor_auth']) * 20  # lack of 2FA
    score += row['public_social_media'] * 15
    score += row['unknown_links'] * 25
    score += row['public_phone'] * 15
    
    # Synergistic (non-linear) risks
    if row['password_reuse'] == 1 and row['two_factor_auth'] == 0:
        score += 15 # High risk combo
        
    if row['unknown_links'] == 1 and row['two_factor_auth'] == 0:
        score += 10 # Phishing without 2FA
        
    if row['public_social_media'] == 1 and row['public_phone'] == 1:
        score += 5 # High exposure
        
    # Cap score at 100
    score = min(score, 100)
    
    # Add slight random noise to make the ML problem more interesting
    noise = np.random.randint(-3, 4)
    score = max(0, min(100, score + noise))
    
    return score

df['risk_score'] = df.apply(calc_risk, axis=1)

def calc_level(score):
    if score <= 35:
        return 'Low'
    elif score <= 65:
        return 'Medium'
    else:
        return 'High'

df['risk_level'] = df['risk_score'].apply(calc_level)

# Save the dataset
df.to_csv('dataset.csv', index=False)
print("Dataset generated and saved to dataset.csv")
