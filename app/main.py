from fastapi import FastAPI, Depends, HTTPException, status, File, UploadFile
from sqlalchemy.orm import Session
from fastapi.security import OAuth2PasswordBearer
from .database import SessionLocal, engine
from app.sms_service import send_otp_sms
from . import models, schemas, auth
from jose import JWTError, jwt
from .config import SECRET_KEY, ALGORITHM, TESSERACT_CMD
from sqlalchemy import desc
from datetime import datetime, timedelta
from urllib.parse import urlparse
from pydantic import BaseModel
from typing import List
from collections import defaultdict
import time
import hashlib
import Levenshtein
import os
import pickle
import re  
import cv2
import numpy as np
import whois
from transformers import pipeline
import pytesseract

REQUEST_LOG = defaultdict(list)

pytesseract.pytesseract.tesseract_cmd = TESSERACT_CMD

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

model_path = os.path.join(BASE_DIR, "models_ml", "scam_model.pkl")
vectorizer_path = os.path.join(BASE_DIR, "models_ml", "vectorizer.pkl")

with open(model_path, "rb") as f:
    scam_model = pickle.load(f)

with open(vectorizer_path, "rb") as f:
    scam_vectorizer = pickle.load(f)

def hash_otp(otp: str):
    return hashlib.sha256(otp.encode()).hexdigest()

# -----------------------
# Global regex patterns
# -----------------------
UPI_PATTERN = r'\b[\w.-]+@[\w.-]+\b'
PHONE_PATTERN = r'\b[6-9]\d{9}\b'
URL_PATTERN = r'(https?://\S+|www\.\S+)'

# -----------------------
# Global constants
# -----------------------
KEYWORD_WEIGHTS = {
    "urgent": 10,
    "account suspended": 30,
    "verify kyc": 30,
    "click here": 20,
    "lottery": 20,
    "free gift": 15,
    "upi": 10,
    "refund": 15,
    "bank": 10,
    "transfer": 15,
    "account": 10,
    "password": 25, 
    "otp": 20, 
    "verify your account": 20, 
    "click this link": 30, 
    "limited time": 25,    
    "update kyc": 30, 
    "reset password": 20
}

# Known legitimate domains for typosquatting comparison
LEGIT_BRANDS = {
    "amazon": ["amazon.com"],
    "google": ["google.com", "gmail.com"],
    "state bank of india": ["sbi.co.in", "onlinesbi.com"]
}

FREE_HOST_DOMAINS = ["000webhostapp.com", "github.io", "blogspot.com", "herokuapp.com"]

# ----------------------------
# Structured UPI Extraction
# ----------------------------
def extract_upi_fields(text):
    upi_id = None
    name = None
    amount = None

    # UPI ID
    upi_match = re.search(r'[\w\.-]+@[\w\.-]+', text)
    if upi_match:
        upi_id = upi_match.group()

    # Amount
    amt_match = re.search(r'(?:₹|rs\.?|inr)?\s?(\d{1,7})', text, re.IGNORECASE)
    if amt_match:
        amount = amt_match.group(1)

    # Name
    name_match = re.search(r'(?:name|pn)[:=]?\s?([a-zA-Z ]{3,30})', text, re.IGNORECASE)
    if name_match:
        name = name_match.group(1).strip()

    return {
        "upi_id": upi_id,
        "name": name,
        "amount": amount
    }

# ----------------------------
# App Branding Detection
# ----------------------------
def detect_app_brand(text):
    brands = ["phonepe", "google pay", "gpay", "paytm", "bhim"]
    for brand in brands:
        if brand in text.lower():
            return brand.title()
    return None

# -----------------------
# Load NLP Intent Model
# -----------------------
intent_classifier = pipeline(
    "zero-shot-classification",
    model="facebook/bart-large-mnli"
)

app = FastAPI(title="ScamShield API")

@app.middleware("http")
async def rate_limiter(request, call_next):
    client_ip = request.client.host
    current_time = time.time()

    window = 60  # 60 seconds window
    max_requests = 30  # allow 30 requests per minute

    # Clean old requests
    REQUEST_LOG[client_ip] = [
        t for t in REQUEST_LOG[client_ip]
        if current_time - t < window
    ]

    if len(REQUEST_LOG[client_ip]) >= max_requests:
        raise HTTPException(
            status_code=429,
            detail="Too many requests. Please slow down."
        )

    REQUEST_LOG[client_ip].append(current_time)

    response = await call_next(request)
    return response

# -----------------------
# Official Scam Assistance Knowledge Base
# -----------------------

OFFICIAL_RESOURCES = {

    "sbi": {
        "name": "State Bank of India",
        "official_website": "https://www.onlinesbi.com",
        "fraud_reporting_page": "https://sbi.co.in/web/customer-care/complaints-and-feedback",
        "customer_care_numbers": [
            "1800-11-2211",
            "1800-425-3800"
        ],
        "official_email": "customercare@sbi.co.in",
        "recommended_steps": [
            "Do NOT share OTP or password with anyone.",
            "Do NOT click unknown links.",
            "Call SBI customer care immediately.",
            "Change your net banking password.",
            "Report phishing at SBI official complaint portal."
        ]
    },

    "hdfc": {
        "name": "HDFC Bank",
        "official_website": "https://www.hdfcbank.com",
        "fraud_reporting_page": "https://www.hdfcbank.com/personal/useful-links/security",
        "customer_care_numbers": [
            "1800-1600",
            "1800-2600"
        ],
        "official_email": "support@hdfcbank.com",
        "recommended_steps": [
            "Do NOT share debit card or OTP.",
            "Block suspicious numbers.",
            "Report fraud via HDFC fraud reporting page.",
            "Reset your internet banking credentials."
        ]
    },

    "icici": {
        "name": "ICICI Bank",
        "official_website": "https://www.icicibank.com",
        "fraud_reporting_page": "https://www.icicibank.com/complaints",
        "customer_care_numbers": [
            "1800-1080"
        ],
        "official_email": "customer.care@icicibank.com",
        "recommended_steps": [
            "Immediately contact ICICI helpline.",
            "Do NOT respond to phishing emails.",
            "Block your card if details were shared.",
            "Change login credentials."
        ]
    },

    "upi": {
        "name": "UPI / NPCI",
        "official_website": "https://www.npci.org.in",
        "fraud_reporting_page": "https://www.npci.org.in/what-we-do/upi/dispute-redressal-mechanism",
        "customer_care_numbers": [
            "1800-120-1740"
        ],
        "official_email": "complaints@npci.org.in",
        "recommended_steps": [
            "Do NOT approve collect requests from unknown users.",
            "Never share UPI PIN.",
            "Report fraudulent transaction immediately.",
            "Contact your bank and NPCI helpline."
        ]
    },

    "cybercrime": {
        "name": "National Cyber Crime Portal (India)",
        "official_website": "https://cybercrime.gov.in",
        "customer_care_numbers": [
            "1930"
        ],
        "recommended_steps": [
            "Report financial fraud immediately at 1930.",
            "File complaint on cybercrime.gov.in.",
            "Keep transaction proof and screenshots."
        ]
    },
    "paytm": {
        "name": "Paytm Official Support",
        "official_website": "https://paytm.com",
        "customer_care_numbers": ["0120-4456-456"],
        "official_email": "care@paytm.com",
        "recommended_steps": [
            "Do NOT share OTP or Paytm PIN.",
            "Do NOT update KYC via unknown links.",
            "Contact Paytm support via official app.",
            "Report suspicious activity immediately."
        ]
    },

    "spotify": {
        "name": "Spotify Support",
        "official_website": "https://www.spotify.com",
        "customer_care_numbers": [],
        "official_email": "support@spotify.com",
        "recommended_steps": [
            "Check subscription status in official Spotify app.",
            "Do NOT enter credentials on unknown pages.",
            "Reset password immediately if suspicious activity detected."
        ]
    },
}
# -----------------------
# Schemas
# -----------------------
class ScamCreate(BaseModel):
    title: str
    description: str
    type: str
    reported_by: str

class MessageInput(BaseModel):
    message: str

class QRInput(BaseModel):
    qr_content: str

class ChatInput(BaseModel):
    message: str

# Temporary in-memory storage
scam_reports: List[dict] = []

# -----------------------
# DB session
# -----------------------
models.Base.metadata.create_all(bind=engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# -----------------------
# Entity Processing Helper
# -----------------------
def process_entity(entity_list, entity_type, db: Session, reasons: list = None):
    """
    Process entities (UPI, phone, URL), update DB and compute reputation boost
    """
    reputation_boost = 0
    for value in set(entity_list):
        value = value.strip().lower()
        existing = db.query(models.ScamEntity).filter(
            models.ScamEntity.entity_value == value
        ).first()
        if existing:
            existing.report_count += 1
            boost = min(existing.report_count * 10, 40)
            reputation_boost += boost
            if reasons is not None:
                reasons.append(f"{entity_type.upper()} repeated {existing.report_count} times")
        else:
            reputation_boost += 5
            new_entity = models.ScamEntity(
                entity_value=value,
                entity_type=entity_type,
                report_count=1
            )
            db.add(new_entity)
    return reputation_boost

def analyze_url(url):
    """
    Analyze a single URL for domain age, typosquatting, and suspicious patterns.
    Returns a dict with risk_score and reasons.
    """
    reasons = []
    risk_score = 0

    # Ensure URL has scheme
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    domain = parsed.netloc.lower()

    # A) Domain Age
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if creation_date:
            age_days = (datetime.utcnow() - creation_date).days
            if age_days < 180:  # <6 months
                risk_score += 25
                reasons.append(f"New domain (<6 months): {domain}")
    except:
        risk_score += 10
        reasons.append(f"Could not fetch domain age: {domain}")

    # B) Typosquatting
    for brand, legit_domains in LEGIT_BRANDS.items():
        for legit in legit_domains:
            clean_domain = domain.replace("www.", "")
            distance = Levenshtein.distance(clean_domain, legit)

            # Strong similarity check
            if 0 < distance <= 3:
                risk_score += 30
                reasons.append(
                    f"High typosquatting risk: {domain} is similar to official {brand.title()} domain"
                )
                break

            # Partial brand inside domain (e.g., amaz0n-login.com)
            if brand.replace(" ", "") in domain and legit not in domain:
                risk_score += 20
                reasons.append(
                    f"Brand name '{brand.title()}' detected in suspicious domain: {domain}"
                )
                break

    # C) Suspicious Patterns
    if domain.count(".") > 2:
        risk_score += 10
        reasons.append(f"Excessive subdomains: {domain}")
    if any(char.isdigit() for char in domain):
        risk_score += 10
        reasons.append(f"Domain contains random numbers: {domain}")
    if any(free_domain in domain for free_domain in FREE_HOST_DOMAINS):
        risk_score += 15
        reasons.append(f"Free hosting domain: {domain}")
    if parsed.scheme == "http":
        risk_score += 10
        reasons.append(f"HTTP used instead of HTTPS: {domain}")

    return {"url": url, "risk_score": risk_score, "reasons": reasons}

# -----------------------
# Risk Calculation Helper
# -----------------------
def calculate_risk(score):
    if score >= 75:
        return "HIGH"
    elif score >= 40:
        return "MEDIUM"
    return "LOW"

# -----------------------
# OAuth2
# -----------------------
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db)
):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email: str = payload.get("sub")
        if email is None:
            raise HTTPException(status_code=401, detail="Could not validate credentials")
        user = db.query(models.User).filter(models.User.email == email).first()
        if user is None:
            raise HTTPException(status_code=401, detail="User not found")
        return user
    except JWTError:
        raise HTTPException(status_code=401, detail="Could not validate credentials")

# -----------------------
# Register & Login
# -----------------------
@app.post("/register")
def register(user: schemas.UserCreate, db: Session = Depends(get_db)):
    existing_user = db.query(models.User).filter(
        (models.User.email == user.email) |
        (models.User.phone_number == user.phone_number) |
        (models.User.device_id == user.device_id)
    ).first()
    if existing_user:
        raise HTTPException(status_code=400, detail="Email already registered")
    hashed_password = auth.hash_password(user.password)
    new_user = models.User(
        name=user.name,
        email=user.email,
        password_hash=hashed_password,
        phone_number=user.phone_number,
        organization=user.organization,
        device_id=user.device_id,
        search_count=0,
        warnings=0,
        last_search_date=datetime.utcnow()
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return {"message": "User registered successfully"}

@app.post("/login")
def login(user: schemas.UserLogin, db: Session = Depends(get_db)):
    db_user = db.query(models.User).filter(models.User.email == user.email).first()

    if not db_user:
        raise HTTPException(status_code=400, detail="Invalid credentials")

    # 🔒 Check if account is locked
    if db_user.account_locked_until:
        if datetime.utcnow() < db_user.account_locked_until:
            raise HTTPException(
                status_code=403,
                detail="Account locked. Try again later."
            )
        else:
            db_user.account_locked_until = None
            db_user.failed_attempts = 0
            db.commit()

    # ❌ Wrong password
    if not auth.verify_password(user.password, db_user.password_hash):
        db_user.failed_attempts += 1

        if db_user.failed_attempts >= 5:
            db_user.account_locked_until = datetime.utcnow() + timedelta(hours=1)

        db.commit()
        raise HTTPException(status_code=400, detail="Invalid credentials")

    # ✅ Successful login → reset counter
    db_user.failed_attempts = 0
    db_user.account_locked_until = None
    db.commit()

    access_token = auth.create_access_token({"sub": db_user.email})
    return {"access_token": access_token, "token_type": "bearer"}

# -----------------------
# Dashboard
# -----------------------
@app.get("/dashboard")
def dashboard(current_user: models.User = Depends(get_current_user)):
    return {"message": f"Welcome {current_user.email} to ScamShield dashboard"}

# -----------------------
# Text Analysis Endpoint
# -----------------------
@app.post("/analyze-text")
def analyze_text(data: MessageInput, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    message = data.message
    reasons = []

    text_lower = message.lower()
    keyword_score = 0

    for word, weight in KEYWORD_WEIGHTS.items():
        if re.search(rf'\b{re.escape(word)}\b', text_lower):
            keyword_score += weight
            reasons.append(f"Detected keyword: {word} (weight {weight})")

    upi_ids = re.findall(UPI_PATTERN, text_lower)
    phone_numbers = re.findall(PHONE_PATTERN, text_lower)
    urls = re.findall(URL_PATTERN, text_lower)

    reputation_boost = 0
    reputation_boost += process_entity(upi_ids, "upi", db, reasons)
    reputation_boost += process_entity(phone_numbers, "phone", db, reasons)
    reputation_boost += process_entity(urls, "url", db, reasons)

    final_score = keyword_score + reputation_boost
    risk_level = calculate_risk(final_score)

    db.commit()

    return {
        "message": message,
        "risk_score": final_score,
        "risk_level": risk_level,
        "reputation_boost": reputation_boost,
        "reasons": reasons,
        "extracted_entities": {"upi_ids": upi_ids, "phone_numbers": phone_numbers, "urls": urls},
        "analyzed_by": current_user.email
    }

# -----------------------
# Report & List Scams
# -----------------------
@app.post("/scams")
def create_scam(scam: ScamCreate, current_user: models.User = Depends(get_current_user)):
    scam_dict = scam.dict()
    scam_reports.append(scam_dict)
    return {"message": "Scam reported successfully", "scam": scam_dict}

@app.get("/scams")
def list_scams(current_user: models.User = Depends(get_current_user)):
    return {"scams": scam_reports}

# -----------------------
# ML Scam Detection
# -----------------------
@app.post("/detect-scam")
def detect_scam(
    data: MessageInput,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    text = data.message.lower()
    reasons = []

    # -----------------------
    # NLP Intent Detection
    # -----------------------
    intent_labels = [
        "this is a phishing message",
        "this message is trying to steal personal information",
        "this is an impersonation scam",
        "this message is asking for money fraudulently",
        "this is a normal harmless conversation"
    ]

    intent_result = intent_classifier(text, candidate_labels=intent_labels)
    top_intent = intent_result["labels"][0]
    intent_confidence = round(intent_result["scores"][0], 2)

    intent_boost = 0
    if text.startswith("upi://"):
        reasons.append("QR contains direct UPI payment request")
        intent_boost += 20
    if intent_confidence > 0.6 and top_intent != "this is a normal harmless conversation":
        intent_boost += int(intent_confidence * 30)
        reasons.append(f"NLP detected: {top_intent}")

    
    # -----------------------
    # Entity Extraction
    # -----------------------
    upi_ids = re.findall(UPI_PATTERN, text)
    phone_numbers = re.findall(PHONE_PATTERN, text)
    urls = re.findall(URL_PATTERN, text)
    
    # -----------------------
    # URL-specific analysis
    # -----------------------
    url_analysis_results = []
    url_score = 0
    for u in urls:
        res = analyze_url(u)
        url_analysis_results.append(res)
        url_score += res["risk_score"]
        reasons.extend(res["reasons"])

    extracted_entities = {"upi_ids": upi_ids, "phone_numbers": phone_numbers, "urls": urls}

    # -----------------------
    # ML Prediction
    # -----------------------
    msg_tfidf = scam_vectorizer.transform([text])
    probability = scam_model.predict_proba(msg_tfidf)[0][1]
    ml_risk_score = int(probability * 100)

    # -----------------------
    # Keyword & Entity Risk
    # -----------------------
    keyword_score = 0
    for word, weight in KEYWORD_WEIGHTS.items():
        if re.search(rf'\b{re.escape(word)}\b', text, flags=re.IGNORECASE):
            keyword_score += weight
            reasons.append(f"Detected keyword: {word} (weight {weight})")

    entity_weights = {"upi": 22, "phone": 12, "url": 22}
    if upi_ids: keyword_score += entity_weights["upi"]; reasons.append(f"Contains UPI ID (weight {entity_weights['upi']})")
    if phone_numbers: keyword_score += entity_weights["phone"]; reasons.append(f"Contains phone number (weight {entity_weights['phone']})")
    if urls: keyword_score += entity_weights["url"]; reasons.append(f"Contains suspicious URL (weight {entity_weights['url']})")

    # -----------------------
    # Reputation Boost
    # -----------------------
    reputation_boost = 0
    reputation_boost += process_entity(upi_ids, "upi", db, reasons)
    reputation_boost += process_entity(phone_numbers, "phone", db, reasons)
    reputation_boost += process_entity(urls, "url", db, reasons)

    if keyword_score >= 50 and reputation_boost == 0:
        reputation_boost += 5
        reasons.append("Initial boost for high-risk keywords")

    final_score = keyword_score + ml_risk_score + intent_boost + reputation_boost + url_score
    risk_level = calculate_risk(final_score)

    # -----------------------
    # Save Analysis
    # -----------------------
    new_analysis = models.AnalysisHistory(
        user_email=current_user.email,
        message=data.message,
        risk_score=int(final_score),
        risk_level=risk_level,
        confidence=float(round(probability, 2))
    )
    db.add(new_analysis)
    db.commit()

    return {
        "message": data.message,
        "risk_score": final_score,
        "risk_level": risk_level,
        "confidence": float(round(probability, 2)),
        "detected_intent": top_intent,
        "intent_confidence": intent_confidence,
        "reputation_boost": reputation_boost,
        "reasons": reasons,
        "extracted_entities": extracted_entities,
        "analyzed_by": current_user.email,
        "analyzed_urls": url_analysis_results,
    }

# -----------------------
# QR Detection
# -----------------------
@app.post("/detect-qr")
def detect_qr(data: QRInput, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    qr_text = re.sub(r'\s+', ' ', data.qr_content.strip().lower())
    return detect_scam(MessageInput(message=qr_text), db, current_user)

# -----------------------
# User Analysis History
# -----------------------
@app.get("/history")
def get_history(
    current_user: models.User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    # Fetch all analysis rows for this user
    records = db.query(models.AnalysisHistory).filter(
        models.AnalysisHistory.user_email == current_user.email
    ).order_by(desc(models.AnalysisHistory.created_at)).all()

    return {
        "history": [
            {
                "id": r.id,
                "user_email": r.user_email,
                "message": r.message,
                "risk_score": r.risk_score,
                "risk_level": r.risk_level,
                "confidence": r.confidence,
                "created_at": r.created_at
            } for r in records
        ]
    }

# -----------------------
# Admin Stats
# -----------------------
@app.get("/admin/stats")
def admin_stats(db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    if not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Admin access required")
    total_users = db.query(models.User).count()
    total_scans = db.query(models.AnalysisHistory).count()
    high_risk = db.query(models.AnalysisHistory).filter(models.AnalysisHistory.risk_level=="HIGH").count()
    medium_risk = db.query(models.AnalysisHistory).filter(models.AnalysisHistory.risk_level=="MEDIUM").count()
    low_risk = db.query(models.AnalysisHistory).filter(models.AnalysisHistory.risk_level=="LOW").count()
    top_entities = db.query(models.ScamEntity).order_by(desc(models.ScamEntity.report_count)).limit(5).all()
    top_list = [{"entity": e.entity_value,"type": e.entity_type,"reports": e.report_count} for e in top_entities]

    return {
        "total_users": total_users,
        "total_scans": total_scans,
        "risk_distribution": {"high": high_risk,"medium": medium_risk,"low": low_risk},
        "top_scam_entities": top_list
    }

# -----------------------
# Reputation Lookup
# -----------------------
@app.get("/reputation/{entity_value}")
def get_reputation(entity_value: str, db: Session = Depends(get_db)):
    entity_value = entity_value.strip().lower()
    entity = db.query(models.ScamEntity).filter(models.ScamEntity.entity_value==entity_value).first()
    if not entity:
        return {"entity": entity_value, "report_count": 0, "risk_score": 0, "risk_level": "LOW"}

    score = min(entity.report_count * 10, 100)
    risk = calculate_risk(score)
    return {"entity": entity.entity_value,"entity_type": entity.entity_type,"report_count": entity.report_count,"risk_score": score,"risk_level": risk}

# -----------------------
# QR Image Scan
# -----------------------
@app.post("/scan-qr-image")
async def scan_qr_image(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    contents = await file.read()

    # Convert bytes to OpenCV image
    nparr = np.frombuffer(contents, np.uint8)
    img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)

    if img is None:
        raise HTTPException(status_code=400, detail="Invalid image file")

    detector = cv2.QRCodeDetector()
    data, bbox, _ = detector.detectAndDecode(img)

    extracted_text = ""
    if data:
        extracted_text = data
    else:
        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
        ocr_text = pytesseract.image_to_string(gray)
        if not ocr_text.strip():
            return {"message": "No QR code or readable text detected", "risk_score": 0, "risk_level": "LOW"}
        extracted_text = ocr_text

    extracted_text = re.sub(r'\s+', ' ', extracted_text).strip()

    upi_data = extract_upi_fields(extracted_text)
    detected_brand = detect_app_brand(extracted_text)

    result = detect_scam(MessageInput(message=extracted_text), db, current_user)

    # Attach structured info
    result["structured_upi_data"] = upi_data
    result["detected_app"] = detected_brand

    return result

# -----------------------
# Phone Number Lookup
# -----------------------
@app.get("/lookup-number/{phone_number}")
def lookup_number(phone_number: str, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):

    # Reset weekly search count if 7 days passed
    if not current_user.last_search_date or current_user.last_search_date + timedelta(days=7) < datetime.utcnow():
        current_user.search_count = 0
        current_user.warnings = 0
        current_user.last_search_date = datetime.utcnow()
        db.commit()

    # Check weekly search limit
    if current_user.search_count >= 2:
        current_user.warnings += 1
        db.commit()
        if current_user.warnings >= 3:
            raise HTTPException(status_code=403, detail="Account blocked due to repeated excess searches")
        else:
            raise HTTPException(status_code=403, detail=f"Weekly search limit reached. Warning {current_user.warnings}/3")

    # Increment search count
    current_user.search_count += 1
    current_user.last_search_date = datetime.utcnow()
    db.commit()

    # Log lookup in history
    encrypted_number = auth.encrypt_phone(phone_number)
    entity = db.query(models.ScamEntity).filter(models.ScamEntity.entity_value == encrypted_number).first()
    user = db.query(models.User).filter(models.User.phone_number == encrypted_number).first()

    risk_score = 0
    risk_level = "LOW"
    if entity:
        risk_score = min(entity.report_count * 10, 100)
        risk_level = calculate_risk(risk_score)

    lookup = models.NumberLookupHistory(
        user_id=current_user.id,
        phone_number=phone_number,
        risk_score=risk_score,
        risk_level=risk_level,
        timestamp=datetime.utcnow()
    )
    db.add(lookup)
    db.commit()
    
    if not user:
        return {"message": "Number not registered", "risk_score": risk_score, "risk_level": risk_level}

    return {
        "name": user.name,
        "organization": user.organization,
        "phone_number": user.phone_number,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "search_count": current_user.search_count,
        "warnings": current_user.warnings
    }

@app.post("/login-otp-request")
def login_otp_request(phone: str, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.phone_number == auth.encrypt_phone(phone)).first()
    if not user:
        raise HTTPException(status_code=404, detail="Phone number not registered")

    if user.account_locked_until:
        if datetime.utcnow() < user.account_locked_until:
            raise HTTPException(
                status_code=403,
                detail="Account locked. Try again later."
            )
        else:
            # Auto unlock after 1 hour
            user.account_locked_until = None
            user.failed_attempts = 0
            db.commit()

    if user.otp_expiry and datetime.utcnow() < user.otp_expiry:
        raise HTTPException(status_code=429, detail="OTP already sent. Please wait before requesting again.")

    # Generate OTP (6-digit)
    import random
    otp = random.randint(100000, 999999)

    # Store OTP in DB or cache with expiry (here, storing in User table for simplicity)
    hashed = hash_otp(str(otp))
    user.otp = hashed
    user.otp_expiry = datetime.utcnow() + timedelta(minutes=5)
    db.commit()

    # TODO: Send OTP via SMS using Twilio or other service
    try:
        send_otp_sms(phone, str(otp))
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Failed to send OTP. Please try again later."
        )

    return {"message": "OTP sent successfully"}

@app.post("/login-otp-verify")
def login_otp_verify(phone: str, otp: str, db: Session = Depends(get_db)):

    import hmac

    encrypted_phone = auth.encrypt_phone(phone)
    user = db.query(models.User).filter(
        models.User.phone_number == encrypted_phone
    ).first()

    if not user:
        raise HTTPException(status_code=404, detail="Phone number not registered")

    # 🔒 Check if account is locked
    if user.account_locked_until:
        if datetime.utcnow() < user.account_locked_until:
            raise HTTPException(
                status_code=403,
                detail="Account locked. Try again later."
            )
        else:
            user.account_locked_until = None
            user.failed_attempts = 0
            db.commit()

    if not user.otp or not user.otp_expiry or datetime.utcnow() > user.otp_expiry:
        raise HTTPException(status_code=400, detail="OTP expired or not requested")

    # ❌ Wrong OTP (constant-time comparison)
    if not hmac.compare_digest(user.otp, hash_otp(otp)):
        user.failed_attempts += 1

        if user.failed_attempts >= 5:
            user.account_locked_until = datetime.utcnow() + timedelta(hours=1)

        db.commit()
        raise HTTPException(status_code=400, detail="Invalid OTP")

    # ✅ Correct OTP
    user.failed_attempts = 0
    user.otp = None
    user.otp_expiry = None
    db.commit()

    access_token = auth.create_access_token({"sub": user.email})

    return {
        "message": "Login successful",
        "access_token": access_token,
        "token_type": "bearer"
    }

#Chatbot

@app.post("/ai-chat")
def ai_chat(
    data: ChatInput,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    user_message = data.message.strip()
    lowered = user_message.lower()

    # =====================================================
    # 1️⃣ Language Detection
    # =====================================================

    hindi_keywords = ["क्या", "नहीं", "धोखा", "बैंक", "ओटीपी", "पैसे"]
    is_hindi = any(word in user_message for word in hindi_keywords)

    # =====================================================
    # 2️⃣ Sentiment Detection
    # =====================================================

    urgency_words = ["urgent", "immediately", "asap", "now", "suspend"]
    fear_words = ["scared", "worried", "panic", "afraid", "help"]

    sentiment = "neutral"
    if any(w in lowered for w in urgency_words):
        sentiment = "urgent"
    elif any(w in lowered for w in fear_words):
        sentiment = "fear"

    # =====================================================
    # 3️⃣ Fraud Pattern Detection
    # =====================================================

    fraud_keywords = {
        "paytm": ["paytm", "kyc", "wallet"],
        "spotify": ["spotify", "premium", "subscription"],
        "upi": ["upi", "collect request", "upi pin"]
    }

    detected_platform = None
    for platform, words in fraud_keywords.items():
        if any(word in lowered for word in words):
            detected_platform = platform
            break

    # =====================================================
    # 4️⃣ Zero-Shot Scam Classification
    # =====================================================

    scam_labels = [
        "bank phishing scam",
        "upi payment fraud",
        "otp fraud",
        "investment scam",
        "lottery scam",
        "impersonation scam",
        "job scam",
        "harmless message"
    ]

    classification = intent_classifier(lowered, candidate_labels=scam_labels)

    detected_type = classification["labels"][0]
    confidence = round(classification["scores"][0], 3)

    # =====================================================
    # 5️⃣ Entity Extraction
    # =====================================================

    detected_upi = list(set(re.findall(UPI_PATTERN, lowered)))
    detected_urls = list(set(re.findall(URL_PATTERN, lowered)))
    detected_phones = list(set(re.findall(PHONE_PATTERN, lowered)))

    # =====================================================
    # 6️⃣ Adaptive Risk Scoring
    # =====================================================

    risk_score = 0

    if detected_type != "harmless message":
        risk_score += 40
    if detected_urls:
        risk_score += 20
    if detected_upi:
        risk_score += 15
    if detected_phones:
        risk_score += 10
    if sentiment in ["urgent", "fear"]:
        risk_score += 10
    if detected_platform:
        risk_score += 10

    risk_score = min(risk_score, 100)

    if risk_score >= 75:
        risk_level = "HIGH"
    elif risk_score >= 40:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    # =====================================================
    # 7️⃣ Explanation Engine
    # =====================================================

    if is_hindi:
        explanation = (
            f"यह संदेश '{detected_type}' के रूप में पहचाना गया है "
            f"(विश्वास स्तर: {confidence*100:.1f}%).\n\n"
            "धोखाधड़ी करने वाले लोग अक्सर डर और जल्दबाजी का उपयोग करते हैं।"
        )
    else:
        explanation = (
            f"This message is classified as '{detected_type}' "
            f"with {confidence*100:.1f}% confidence.\n\n"
            "Scammers often use urgency and fear to manipulate victims."
        )

    # =====================================================
    # 8️⃣ Safety Advice
    # =====================================================

    if risk_level == "HIGH":
        actions = [
            "Immediately stop communication.",
            "Do NOT share OTP, PIN, or passwords.",
            "Do NOT click suspicious links.",
            "Contact official support immediately."
        ]
    elif risk_level == "MEDIUM":
        actions = [
            "Verify through official channels.",
            "Avoid clicking unknown links."
        ]
    else:
        actions = [
            "Stay cautious.",
            "Do not share sensitive details."
        ]

    # =====================================================
    # 9️⃣ Official Routing
    # =====================================================

    official_help = None

    if detected_platform and detected_platform in OFFICIAL_RESOURCES:
        official_help = OFFICIAL_RESOURCES[detected_platform]
    elif detected_upi:
        official_help = OFFICIAL_RESOURCES["upi"]
    else:
        official_help = OFFICIAL_RESOURCES["cybercrime"]

    # =====================================================
    # 🔟 Final Response
    # =====================================================

    return {
        "analysis": {
            "detected_scam_type": detected_type,
            "confidence": confidence,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "sentiment": sentiment,
            "language": "Hindi" if is_hindi else "English"
        },
        "extracted_entities": {
            "upi_ids": detected_upi,
            "urls": detected_urls,
            "phone_numbers": detected_phones
        },
        "ai_explanation": explanation,
        "recommended_actions": actions,
        "official_assistance": official_help
    }