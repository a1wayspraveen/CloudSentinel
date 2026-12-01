"""Authentication and RBAC engine for CloudSentinel."""
import sqlite3
import hashlib
import secrets
from datetime import datetime
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent.parent / "snapshots" / "auth.db"

# Role permissions
ROLES = {
    "admin":   {"scan", "view", "fix", "manage_users"},
    "analyst": {"scan", "view", "fix"},
    "viewer":  {"view"},
}

def _hash_password(password: str, salt: str = None) -> str:
    """Hash a password using SHA-256 with a salt."""
    if salt is None:
        salt = secrets.token_hex(16)
    hashed = hashlib.sha256((salt + password).encode()).hexdigest()
    return f"{salt}${hashed}"

def _verify_password(password: str, stored: str) -> bool:
    """Verify a password against a stored salted hash."""
    salt, _ = stored.split("$")
    return _hash_password(password, salt) == stored

def init_auth_db():
    """Create the users and audit_log tables if they don't exist."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password_hash TEXT,
            role TEXT
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            username TEXT,
            action TEXT,
            details TEXT
        )
    """)
    conn.commit()
    conn.close()

def create_user(username: str, password: str, role: str):
    """Create a new user (admin only)."""
    if role not in ROLES:
        raise ValueError(f"Invalid role: {role}. Must be one of {list(ROLES.keys())}")
    
    init_auth_db()
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO users VALUES (?, ?, ?)",
            (username, _hash_password(password), role)
        )
        conn.commit()
    except sqlite3.IntegrityError:
        raise ValueError(f"User '{username}' already exists.")
    finally:
        conn.close()

def authenticate(username: str, password: str) -> dict | None:
    """Verify credentials and return the user's role if valid."""
    init_auth_db()
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT password_hash, role FROM users WHERE username = ?", (username,))
    row = cursor.fetchone()
    conn.close()
    
    if row and _verify_password(password, row[0]):
        return {"username": username, "role": row[1]}
    return None

def log_action(username: str, action: str, details: str = ""):
    """Record an audit log entry."""
    init_auth_db()
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO audit_log (timestamp, username, action, details) VALUES (?, ?, ?, ?)",
        (datetime.now().isoformat(), username, action, details)
    )
    conn.commit()
    conn.close()

def get_audit_log(limit: int = 50) -> list:
    """Retrieve the latest audit log entries."""
    init_auth_db()
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT timestamp, username, action, details FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    return rows

def has_permission(role: str, action: str) -> bool:
    """Check if a role has permission to perform an action."""
    return action in ROLES.get(role, set())