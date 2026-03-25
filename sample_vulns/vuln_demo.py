"""
vuln_demo.py — intentionally vulnerable Python file for testing the SAST engine.
DO NOT use this code in production. Each block demonstrates one vulnerability category.
"""

import os
import subprocess
import random
import hashlib
import pickle
import yaml
import sqlite3

# ── A02: Hardcoded credentials ────────────────────────────────────────────────
DB_PASSWORD = "DEMO_DB_PASSWORD_PLACEHOLDER"          # SEC-001 — hardcoded password
api_key = "DEMO_API_KEY_PLACEHOLDER_FOR_SAST_SCAN"  # SEC-002 — hardcoded API key
SECRET_KEY = "django-insecure-DEMO_SECRET_KEY_FOR_SAST_TESTING"  # SEC-004 — Django secret

# ── A03: SQL Injection ─────────────────────────────────────────────────────────
def get_user(username):
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE username = '{username}'"  # INJ-001
    cursor.execute(query)  # INJ-001 (execute + SQL + f-string)
    return cursor.fetchall()

# ── A03: Command Injection ─────────────────────────────────────────────────────
def run_ping(host):
    os.system(f"ping -c 1 {host}")                     # INJ-002

def compress_file(filename):
    subprocess.call(f"zip output.zip {filename}", shell=True)  # INJ-002

# ── A03: eval() ────────────────────────────────────────────────────────────────
def calculate(expr):
    return eval(expr)                                   # INJ-003

# ── A02: Weak cryptography ─────────────────────────────────────────────────────
def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()   # CRYPT-001

def legacy_signature(data):
    return hashlib.sha1(data).hexdigest()              # CRYPT-002

# ── A02: Insecure randomness ───────────────────────────────────────────────────
def generate_token():
    secret = random.random()                           # CRYPT-003 — near "token", security context
    return str(secret)

# ── A08: Insecure deserialization ──────────────────────────────────────────────
def load_session(data):
    return pickle.loads(data)                          # SER-001

def parse_config(config_str):
    return yaml.load(config_str)                       # SER-002 — no SafeLoader

# ── A05: Debug mode ────────────────────────────────────────────────────────────
DEBUG = True                                           # CONF-001

# ── A05: Debug mode (Flask) ───────────────────────────────────────────────────
# Representative pattern — scanner detects app.run(debug=True) in source text
# app = Flask(__name__)
# app.run(debug=True)                            # CONF-001 — detected by pattern match
_FLASK_CONFIG = "app.run(debug=True)"           # CONF-001 — scanner reads this string

ALLOWED_HOSTS = ["*"]                                  # CONF-001

# ── A09: Sensitive data logging ────────────────────────────────────────────────
def login(username, password):
    print(f"Logging in: {username} password={password}")  # LOG-001
    # TODO: add auth check here                       # ACL-001 (disabled auth comment)
    assert user.is_admin                               # ACL-001

# ── A02: Plain HTTP ────────────────────────────────────────────────────────────
PAYMENT_API = "http://api.payments.example.com/charge"  # SEC-003
