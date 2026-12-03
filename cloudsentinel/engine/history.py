"""History tracking using SQLAlchemy."""
from cloudsentinel.engine.database import SessionLocal, ScanRecord, init_db

def save_scan(provider: str, account_id: str, highest_score: int, critical_paths: int):
    init_db()
    db = SessionLocal()
    try:
        record = ScanRecord(
            provider=provider,
            account_id=account_id,
            highest_score=highest_score,
            critical_paths=critical_paths
        )
        db.add(record)
        db.commit()
    finally:
        db.close()

def get_history(limit: int = 10):
    init_db()
    db = SessionLocal()
    try:
        rows = db.query(ScanRecord).order_by(ScanRecord.id.desc()).limit(limit).all()
        return [(r.timestamp.isoformat(), r.highest_score, r.critical_paths) for r in reversed(rows)]
    finally:
        db.close()