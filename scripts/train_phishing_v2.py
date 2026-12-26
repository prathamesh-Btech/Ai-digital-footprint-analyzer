"""Train an upgraded explainable TF-IDF + LogisticRegression phishing NLP model."""

from pathlib import Path
import pickle

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline


BASE_DIR = Path(__file__).resolve().parent.parent
MODELS_DIR = BASE_DIR / "models"


PHISHING_SAMPLES = [
    "Urgent: Your bank account has been suspended. Click here immediately to verify your identity.",
    "WARNING: Unusual login attempt detected from Russia. Secure your account now or lose access.",
    "Your password expires in 24 hours. Update it immediately using this link to avoid lockout.",
    "Claim your $1000 Amazon gift card now! Limited time offer expires tonight.",
    "Congratulations! You won the international lottery prize of $500,000. Send your bank details.",
    "Final notice: Your PayPal account is restricted. Confirm your credit card to restore service.",
    "Invoice #4928 is overdue. Pay immediately via the attached link to avoid late penalties and legal action.",
    "Your Netflix payment failed. Update billing information now to prevent subscription cancellation.",
    "Dear customer, we detected unauthorized activity on your Apple ID. Verify your password immediately.",
    "IRS Tax Refund Alert: You are eligible for a $1,420 refund. Submit your SSN and bank routing number.",
    "Your webmail storage quota is 99% full. Click here to upgrade free before emails are deleted.",
    "Microsoft Security Alert: Your Office 365 login will be deactivated within 2 hours. Re-authenticate now.",
    "Wire transfer urgent request from CEO: Please process $14,500 confidentially before end of day.",
    "Package delivery failed: Pay a $2.99 redelivery fee at http://usps-track-parcel.xyz/pay.",
    "Verify your cryptocurrency wallet seed phrase immediately to prevent permanent fund freeze.",
    "Meta Business Notice: Your page violates policy and will be deleted in 12 hours. Appeal here now.",
    "Your Chase debit card has been temporarily locked. Confirm PIN and OTP code to unlock.",
    "Action Required: Download the attached invoice.exe document to view your overdue balance.",
    "HR Urgent: Review the updated payroll bonus sheet and sign in with your work credentials.",
    "Free iPhone 16 giveaway! Complete this quick survey and enter your card details for shipping.",
    "You have 1 new encrypted voicemail. Open the secure portal and enter your email password.",
    "Your domain registration expires today! Renew immediately or lose your website permanently.",
    "Google Account Recovery: Someone requested a password reset. Cancel this now by logging in here.",
    "Exclusive crypto investment guaranteed 300% return in 7 days. Deposit USDT to activate.",
    "Suspension warning: Verify your UPI / KYC details immediately to keep your bank account active.",
    "Dear user, your electricity bill is unpaid and service will be disconnected tonight. Pay now.",
    "Zoom Missed Meeting: Enter your corporate email password to view the confidential recording.",
    "We could not verify your billing address. Re-enter card number, expiry, and CVV immediately.",
    "IT Helpdesk: Mandatory MFA reset required. Share your 6-digit verification code to continue.",
    "Dropbox: Someone shared a confidential salary spreadsheet. Sign in to view before link expires.",
    "Security breach detected in your mailbox! Click the verification link to protect your contacts.",
    "Claim your unclaimed inheritance funds. Reply with full name, phone, and banking information.",
    "Your Steam account received a trade ban report. Contact our admin immediately and share password.",
    "Limited offer: Earn $500 daily working from home. Register with your bank account today.",
    "Bank alert: Suspicious transaction of $2,899 approved. Click here immediately to cancel charge.",
    "Verify your SSN and date of birth to unlock your government stimulus benefit payment.",
    "DocuSign Urgent: Review and sign pending legal notice immediately at http://docu-sign-verify.tk.",
    "Your Instagram account will receive a blue tick! Confirm password within 24 hours.",
    "Adobe Cloud billing declined. Avoid losing all stored files by updating payment details now.",
    "Notice of court summons: Open the attached archive to confirm your hearing date.",
    "Final reminder: Your WhatsApp backup cannot be verified. Send your 6-digit code to keep chats.",
    "LinkedIn security alert: Someone accessed your profile. Reset password on our verification portal.",
    "Your flight booking was canceled. Claim immediate refund by entering your debit card details.",
    "Urgent IT migration: All employees must re-enter email password at the link below today.",
    "Bitcoin wallet alert: 0.45 BTC pending withdrawal. Click cancel now to secure your account.",
    "Gift card request: I am in a meeting, buy 5 Apple gift cards and send me the codes ASAP.",
    "Account closure notice: Confirm your identity in the next 30 minutes to stop permanent deletion.",
    "Your antivirus license expired! Your PC is infected with 14 viruses. Click here to renew now.",
    "One-time password verification required to release your pending courier shipment.",
    "Verify email ownership immediately or your university portal access will be revoked.",
]

SAFE_SAMPLES = [
    "Hey John, are we still on for lunch tomorrow at 12:30 PM?",
    "Please find attached the quarterly project report for your review before Friday.",
    "The weekly engineering team meeting has been rescheduled to 3 PM in Conference Room B.",
    "Can you send me the latest analytics metrics when you get a chance?",
    "Happy birthday! Hope you have a wonderful day filled with joy.",
    "Let's sync up on the project requirements and milestones next Tuesday morning.",
    "Thanks for your purchase from our store. Your order summary is included below for your records.",
    "Here are the notes from yesterday's sprint retrospective. Let me know if I missed anything.",
    "Reminder: Our book club meets this Saturday at the downtown library at 4 PM.",
    "Great presentation today! Everyone on the team appreciated the clear demo and Q&A.",
    "I pushed the bug fix to the staging branch. Could you review the pull request when free?",
    "Your dental appointment is confirmed for March 14 at 10:00 AM. Call the clinic to reschedule.",
    "Attached is the syllabus and reading list for next week's cybersecurity lecture.",
    "Mom called earlier asking if we are coming over for dinner on Sunday evening.",
    "The library books you reserved are ready for pickup during regular opening hours.",
    "Thank you for attending our webinar. Here is a summary of the topics we covered.",
    "Could you double-check the budget spreadsheet totals before I share it with the group?",
    "Weather looks sunny this weekend — want to go for a morning hike?",
    "Your monthly bank e-statement is available inside the official mobile app.",
    "FYI, office maintenance will happen on Saturday from 8 AM to noon, so Wi-Fi may restart.",
    "Welcome to the study group! We share practice problems and notes every Wednesday.",
    "I updated the documentation README with the new setup instructions for local development.",
    "Congrats on completing your internship! Wishing you the very best for next semester.",
    "Let me know which hotel options look best for the conference trip next month.",
    "Dinner reservations are confirmed under Alex for 7:30 PM at the Italian restaurant.",
    "Please review the draft slides and add your thoughts to slide 4 by tomorrow afternoon.",
    "The shipment for your recent book order left the warehouse and arrives on Wednesday.",
    "Quick question: did you get a chance to test the database backup script?",
    "Here is the recipe I promised to send you after last weekend's potluck.",
    "Community newsletter: Upcoming volunteer cleanup day and park festival schedule.",
    "Your gym membership renewal receipt is attached for your personal bookkeeping.",
    "Can we move our coffee chat to Thursday morning? I have a lab exam on Wednesday.",
    "Design review feedback looks positive — just a few spacing tweaks requested on the header.",
    "Thanks for helping debug the CSS layout issue earlier, really appreciate it!",
    "Flight itinerary update: Boarding begins 40 minutes before departure at Gate B12.",
    "Team lunch this Friday at noon — please reply with your sandwich preference.",
    "Just checking in to see how the semester project is coming along.",
    "Here are the high-resolution photos from the graduation ceremony.",
    "The vendor confirmed our hardware delivery is scheduled for next Monday morning.",
    "Friendly reminder to submit your availability for next week's shift schedule.",
    "Nice catch on the edge case! I'll add a unit test for it in the next commit.",
    "Your subscription receipt for April is recorded in your billing history.",
    "Let's grab tea after class and outline the architecture diagram together.",
    "Professor posted the final project rubric on the course portal this morning.",
    "Thank you for your feedback on the beta release. We'll include these improvements soon.",
    "Could you share the GitHub repo link for the workshop starter code?",
    "Hope you had a relaxing weekend! Ready to dive into the new sprint?",
    "Meeting agenda: 1) Status updates 2) Testing checklist 3) Release timeline.",
    "Please keep this invoice copy for your records — no payment action is needed.",
    "Your concert tickets are saved in your account wallet for entry on Friday night.",
]


def train():
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    texts = PHISHING_SAMPLES + SAFE_SAMPLES
    labels = [1] * len(PHISHING_SAMPLES) + [0] * len(SAFE_SAMPLES)

    df = pd.DataFrame({"text": texts, "label": labels})
    X_train, X_test, y_train, y_test = train_test_split(
        df["text"], df["label"], test_size=0.2, random_state=42, stratify=df["label"]
    )

    pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(stop_words="english", ngram_range=(1, 2), min_df=1, max_features=3000)),
        ("clf", LogisticRegression(C=2.5, max_iter=500, random_state=42)),
    ])
    pipeline.fit(X_train, y_train)
    acc = accuracy_score(y_test, pipeline.predict(X_test))

    # Refit on full corpus for best real-world generalization
    pipeline.fit(df["text"], df["label"])
    print(f"Phishing NLP v2 Holdout Accuracy: {acc * 100:.2f}% (corpus={len(df)} samples)")

    out_path = MODELS_DIR / "phishing_nlp.pkl"
    with open(out_path, "wb") as f:
        pickle.dump(pipeline, f)
    print(f"Saved -> {out_path}")


if __name__ == "__main__":
    train()
