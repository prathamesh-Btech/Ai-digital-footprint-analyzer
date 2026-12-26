import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import make_pipeline
import pickle
import os

def train_phishing_model():
    # Small synthetic dataset for NLP
    data = [
        ("Urgent: Your bank account has been suspended. Click here to verify.", 1),
        ("Hey John, are we still on for lunch tomorrow?", 0),
        ("Claim your $1000 Amazon gift card now! Limited time offer.", 1),
        ("Please find attached the quarterly report for your review.", 0),
        ("Your password expires in 24 hours. Update immediately at this link.", 1),
        ("The team meeting has been rescheduled to 3 PM.", 0),
        ("WARNING: Unusual login attempt detected. Secure your account now.", 1),
        ("Can you send me the latest metrics when you get a chance?", 0),
        ("Congratulations! You've won the international lottery. Reply with details.", 1),
        ("Happy birthday! Hope you have a great day.", 0),
        ("Invoice #4928 is due. Please pay via the provided link to avoid fees.", 1),
        ("Let's sync up on the project requirements next week.", 0),
        ("Your PayPal account is restricted. Verify your identity.", 1),
        ("Thanks for your purchase. Here is your receipt.", 0),
        ("Final notice: Your webmail quota is exceeded. Click to upgrade free.", 1),
        ("Are you available for a quick call?", 0),
    ]

    df = pd.DataFrame(data, columns=['text', 'label'])
    
    # Create NLP pipeline (TF-IDF + Naive Bayes)
    model = make_pipeline(TfidfVectorizer(stop_words='english'), MultinomialNB())
    
    model.fit(df['text'], df['label'])
    
    if not os.path.exists('models'):
        os.makedirs('models')
        
    with open('models/phishing_nlp.pkl', 'wb') as f:
        pickle.dump(model, f)
        
    print("Phishing NLP model trained successfully.")

if __name__ == '__main__':
    train_phishing_model()
