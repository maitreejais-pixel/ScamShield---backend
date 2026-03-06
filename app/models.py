from sqlalchemy import Column, Integer, String, Boolean, DateTime, Float, ForeignKey
from datetime import datetime
from sqlalchemy.sql import func
from .database import Base


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    email = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)
    phone_number = Column(String, unique=True, index=True, nullable=False)  # new
    organization = Column(String, nullable=True)  # optional
    device_id = Column(String, unique=True, nullable=False)  # new: unique device ID
    search_count = Column(Integer, default=0)  # track weekly searches
    warnings = Column(Integer, default=0)      # warning counter
    last_search_date = Column(DateTime, default=datetime.utcnow)
    is_verified = Column(Boolean, default=False)
    is_admin = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    failed_attempts = Column(Integer, default=0)
    account_locked_until = Column(DateTime, nullable=True)
    otp = Column(String, nullable=True)
    otp_expiry = Column(DateTime, nullable=True)

class AnalysisHistory(Base):
    __tablename__ = "analysis_history"

    id = Column(Integer, primary_key=True, index=True)
    user_email = Column(String, index=True, nullable=False)
    message = Column(String, nullable=False)
    risk_score = Column(Integer, nullable=False)
    risk_level = Column(String, nullable=False)
    confidence = Column(Float, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

class ScamEntity(Base):
    __tablename__ = "scam_entities"

    id = Column(Integer, primary_key=True, index=True)
    entity_value = Column(String, unique=True, index=True, nullable=False)
    entity_type = Column(String, nullable=False)  # upi / phone / url
    report_count = Column(Integer, default=1)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

class SearchHistory(Base):
    __tablename__ = "search_history"
    id = Column(Integer, primary_key=True, index=True)
    user_email = Column(String, nullable=False)
    searched_number = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

class NumberLookupHistory(Base):
    __tablename__ = "number_lookup_history"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    phone_number = Column(String)
    risk_score = Column(Integer)       
    risk_level = Column(String)
    timestamp = Column(DateTime, default=datetime.utcnow)





