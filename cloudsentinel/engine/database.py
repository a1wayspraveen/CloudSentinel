"""Database engine using SQLAlchemy - supports both SQLite (dev) and PostgreSQL (prod)."""
import os
from sqlalchemy import create_engine, Column, Integer, String, Text, DateTime
from sqlalchemy.orm import declarative_base, sessionmaker
from datetime import datetime

# Read DATABASE_URL from env (Docker sets this) or fallback to SQLite (local dev)
DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "sqlite:///./snapshots/cloudsentinel.db"
)

# Fix for Postgres URL used by SQLAlchemy 2.0+
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)
    # Force SQLAlchemy to use psycopg3 driver (not psycopg2)
if DATABASE_URL.startswith("postgresql://") and "+psycopg" not in DATABASE_URL:
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)

engine = create_engine(DATABASE_URL, echo=False, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()

# ---------- Models ----------

class ScanRecord(Base):
    __tablename__ = "scans"
    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    provider = Column(String(50))
    account_id = Column(String(100))
    highest_score = Column(Integer)
    critical_paths = Column(Integer)

class AuditLog(Base):
    __tablename__ = "audit_log"
    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    username = Column(String(100))
    action = Column(String(50))
    details = Column(Text)

class User(Base):
    __tablename__ = "users"
    username = Column(String(100), primary_key=True)
    password_hash = Column(String(200))
    role = Column(String(20))

def init_db():
    """Create all tables."""
    Base.metadata.create_all(bind=engine)

def get_db():
    """Yield a session (for use in context managers)."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()