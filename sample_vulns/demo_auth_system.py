"""
demo_auth_system.py — Authentication & session management with security flaws.
Scans for: CRYPT-001, CRYPT-002, CRYPT-003, SEC-001, ACL-001, LOG-001
"""

import hashlib
import random
import sqlite3

# ── Hardcoded admin credential ─────────────────────────────────────────────────
ADMIN_PASSWORD = "admin123"                                # SEC-001
JWT_SECRET = "my_jwt_secret_key_hardcoded"                 # SEC-001

# ── Password hashing with MD5 ─────────────────────────────────────────────────
def store_password(username, password):
    """Stores password using broken MD5 hash."""
    hashed = hashlib.md5(password.encode()).hexdigest()    # CRYPT-001
    conn = sqlite3.connect("users.db")
    cur = conn.cursor()
    cur.execute(f"INSERT INTO users VALUES ('{username}', '{hashed}')")  # INJ-001
    conn.commit()

def verify_password(username, password):
    """Retrieves and compares — SHA1 for 'extra security'."""
    sig = hashlib.sha1(password.encode()).hexdigest()      # CRYPT-002
    conn = sqlite3.connect("users.db")
    cur = conn.cursor()
    query = "SELECT * FROM users WHERE username='%s' AND password='%s'" % (username, sig)  # INJ-001
    cur.execute(query)
    return cur.fetchone()

# ── Insecure session token generation ─────────────────────────────────────────
def generate_session_token():
    token = random.randint(100000, 999999)                 # CRYPT-003
    return str(token)

def generate_password_reset_token():
    secret = random.random()                               # CRYPT-003
    return str(secret)[2:]

# ── assert-based auth ─────────────────────────────────────────────────────────
def get_admin_data(user):
    assert user.is_authenticated                           # ACL-001
    assert user.is_admin                                   # ACL-001
    return {"secret": "admin-only data"}

# ── Credential logging ────────────────────────────────────────────────────────
def debug_login(user, password):
    print(f"DEBUG: user={user} password={password}")       # LOG-001
