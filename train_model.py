import os
import joblib

from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "phishing_model.pkl")

# Educational training dataset
emails = [
    # Phishing
    "Your account is suspended click here to verify your password",
    "Urgent bank account verification required immediately",
    "Congratulations you won a lottery claim your prize now",
    "Your ATM card is blocked update your details immediately",
    "Click this link to reset your password now",
    "You have won a free gift claim reward",
    "Your account will be closed verify your identity",
    "Urgent payment required to avoid account suspension",
    "Dear customer verify your bank details immediately",
    "Free money offer claim your cash prize",
    "Your email account has been compromised click here",
    "Update your KYC immediately to avoid account blocking",
    "You are selected as a lucky draw winner",
    "Confirm your password and bank information now",
    "Suspicious login detected verify your account",
    "Click the link below to receive your refund",
    "Your payment failed update your card details",
    "Claim your reward before the offer expires",
    "Your account requires urgent security verification",
    "Send your OTP to complete the transaction",

    # Legitimate
    "Hello team please find the meeting agenda attached",
    "Your monthly bank statement is available",
    "Thank you for attending today's meeting",
    "Please review the project report before Friday",
    "Your order has been shipped successfully",
    "The lecture schedule has been updated",
    "Your appointment is confirmed for tomorrow",
    "Please submit your assignment by Monday",
    "Your payment receipt is attached",
    "The conference starts at ten in the morning",
    "Welcome to the company training program",
    "Your application has been received successfully",
    "Please find the invoice for your recent purchase",
    "The team meeting is scheduled for next week",
    "Your registration has been completed",
    "The requested document is attached",
    "Thank you for your feedback",
    "Your subscription renewal is confirmed",
    "Please contact the support team for assistance",
    "Your exam timetable is available on the portal",
]

labels = (
    ["phishing"] * 20
    + ["legitimate"] * 20
)

X_train, X_test, y_train, y_test = train_test_split(
    emails,
    labels,
    test_size=0.25,
    random_state=42,
    stratify=labels
)

model = Pipeline([
    (
        "tfidf",
        TfidfVectorizer(
            lowercase=True,
            ngram_range=(1, 2),
            max_features=5000
        )
    ),
    (
        "classifier",
        LogisticRegression(
            max_iter=1000,
            class_weight="balanced"
        )
    )
])

model.fit(X_train, y_train)

predictions = model.predict(X_test)

print("\nMODEL EVALUATION")
print("================")
print(classification_report(y_test, predictions))

joblib.dump(model, MODEL_PATH)

print("\nSUCCESS: MODEL TRAINED")
print("Model saved at:", MODEL_PATH)