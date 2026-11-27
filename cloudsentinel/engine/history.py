"""Manages historical scan data using SQLite."""
import sqlite3
import json
from datetime import datetime
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent.parent / "snapshots" / "history.db"

def init_db():
    """Create the scans table if it doesn't exist."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            provider TEXT,
            account_id TEXT,
            highest_score INTEGER,
            critical_paths INTEGER
        )
    """)
    conn.commit()
    conn.close()

def save_scan(provider: str, account_id: str, highest_score: int, critical_paths: int):
    """Save a scan result to the history database."""
    init_db()
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO scans (timestamp, provider, account_id, highest_score, critical_paths)
        VALUES (?, ?, ?, ?, ?)
    """, (datetime.now().isoformat(), provider, account_id, highest_score, critical_paths))
    conn.commit()
    conn.close()

def get_history(limit: int = 10):
    """Fetch the last N scans for the trend graph."""
    init_db()
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT timestamp, highest_score, critical_paths 
        FROM scans 
        ORDER BY id DESC LIMIT ?
    """, (limit,))
    rows = cursor.fetchall()
    conn.close()
    return rows[::-1] # Reverse so oldest is first (for the graph)