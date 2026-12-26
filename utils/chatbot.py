import random
import re

def get_chat_response(message):
    if not message or not message.strip():
        return "Please type a cybersecurity question so I can help you."
    message = message.lower()
    
    if re.search(r'\b(hi|hello|hey)\b', message):
        return "Hello! I am your AI Cyber Security Assistant. How can I help you today?"
        
    if re.search(r'\b(hacked|compromised|stolen)\b', message):
        return "If you think you've been hacked, immediately change your passwords, enable Two-Factor Authentication, and review your recent login activity. Run a Breach Check on our dashboard to see if your data is exposed."
        
    if re.search(r'\b(password|passwords)\b', message):
        return "Always use strong, unique passwords for every account. A good password should be at least 12 characters long and include numbers, symbols, and mixed-case letters. Consider using a password manager."
        
    if re.search(r'\b(2fa|mfa|two factor)\b', message):
        return "Two-Factor Authentication (2FA) adds a critical layer of security. Even if a hacker steals your password, they can't access your account without your phone or authenticator app. Always enable it!"
        
    if re.search(r'\b(phishing|scam|email)\b', message):
        return "Phishing emails try to trick you into revealing sensitive info. Always check the sender's email address, don't click unknown links, and never download unexpected attachments. Use our Phishing Analyzer for help!"
        
    if re.search(r'\b(risk score|assessment)\b', message):
        return "Your risk score is calculated using an advanced Random Forest Machine Learning model based on your security habits. A higher score means you are at a higher risk of cyber attacks."
        
    responses = [
        "That's an interesting question. In cybersecurity, it's always best to err on the side of caution. Try running a full AI Assessment on our dashboard.",
        "I'm a specialized Cyber Security bot. Make sure your software is updated, avoid public Wi-Fi for banking, and stay vigilant!",
        "Security is a continuous process. Keep your passwords strong and never share your OTPs."
    ]
    return random.choice(responses)
