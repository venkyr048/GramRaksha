from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
import re
from urllib.parse import urlparse

app = FastAPI(title="GramRaksha Cyber Safety API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def home():
    return FileResponse("index.html")


@app.get("/health")
def health():
    return {
        "status": "online",
        "app": "GramRaksha"
    }


@app.get("/check-message")
def check_message(message: str):

    text = message.lower()

    indicators = {
        "otp": "Message asks about OTP",
        "kyc": "KYC related message detected",
        "urgent": "Urgency language detected",
        "click": "Message asks you to click something",
        "blocked": "Account blocking threat detected",
        "upi": "UPI related content detected",
        "password": "Password related content detected",
        "bank": "Bank related content detected",
        "prize": "Prize related content detected",
        "winner": "Winner/lottery language detected",
        "job": "Job offer language detected",
        "fee": "Payment or fee request detected",
        "verify": "Verification request detected",
        "account": "Account related warning detected"
    }

    reasons = []

    for word, reason in indicators.items():
        if word in text:
            reasons.append(reason)

    score = min(len(reasons) * 15, 100)

    if score >= 60:
        risk = "HIGH"
    elif score >= 20:
        risk = "SUSPICIOUS"
    else:
        risk = "LOW"

    category = "General"

    if any(word in text for word in ["bank", "kyc", "upi", "otp"]):
        category = "Bank / KYC Scam"

    elif any(word in text for word in ["prize", "winner", "lottery"]):
        category = "Prize Scam"

    elif any(word in text for word in ["job", "fee", "salary"]):
        category = "Job Scam"

    elif any(word in text for word in ["password", "account", "blocked"]):
        category = "Account Scam"

    return {
        "risk": risk,
        "risk_score": score,
        "category": category,
        "reasons": reasons
    }


@app.get("/check-url")
def check_url(url: str):

    reasons = []
    score = 0

    value = url.strip().lower()

    try:
        parsed = urlparse(value)
        hostname = parsed.hostname or ""
    except Exception:
        hostname = ""

    if not value.startswith("https://"):
        reasons.append("Website does not use HTTPS")
        score += 25

    suspicious_words = [
        "verify",
        "kyc",
        "otp",
        "login",
        "account",
        "update",
        "urgent",
        "bank",
        "reward",
        "winner"
    ]

    for word in suspicious_words:
        if word in value:
            reasons.append(f"Suspicious keyword detected: {word}")
            score += 12

    ip_pattern = r"^(?:https?://)?(?:\d{1,3}\.){3}\d{1,3}"

    if re.search(ip_pattern, value):
        reasons.append("Website uses an IP address instead of a normal domain")
        score += 25

    if hostname.count("-") >= 3:
        reasons.append("Domain contains many hyphens")
        score += 15

    score = min(score, 100)

    if score >= 60:
        risk = "HIGH"
    elif score >= 20:
        risk = "SUSPICIOUS"
    else:
        risk = "LOW"

    return {
        "risk": risk,
        "risk_score": score,
        "category": "URL / Phishing",
        "reasons": reasons
    }


@app.get("/check-phone")
def check_phone(phone: str):

    reasons = []
    score = 0

    digits = re.sub(r"\D", "", phone)

    if len(digits) < 10:
        reasons.append("Phone number is shorter than expected")
        score += 40

    elif len(digits) > 13:
        reasons.append("Phone number is unusually long")
        score += 35

    if len(set(digits)) <= 2 and len(digits) >= 5:
        reasons.append("Phone number contains unusually repeated digits")
        score += 35

    if not digits:
        reasons.append("No valid digits detected")
        score = 70

    score = min(score, 100)

    if score >= 60:
        risk = "HIGH"
    elif score >= 20:
        risk = "SUSPICIOUS"
    else:
        risk = "LOW"

    return {
        "risk": risk,
        "risk_score": score,
        "category": "Phone Number",
        "reasons": reasons
    }