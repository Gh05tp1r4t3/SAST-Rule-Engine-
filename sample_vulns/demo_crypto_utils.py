"""
demo_crypto_utils.py — Cryptography utility module with every weak-crypto pattern.
Scans for: CRYPT-001, CRYPT-002, CRYPT-003, SEC-003
"""

import hashlib
import random

# ── Weak hashing ──────────────────────────────────────────────────────────────
def hash_api_key(api_key):
    return hashlib.md5(api_key.encode()).hexdigest()       # CRYPT-001

def hash_secret(secret):
    return hashlib.sha1(secret.encode()).hexdigest()       # CRYPT-002

def fingerprint_password(password):
    """Double hashing — still broken at both layers."""
    first  = hashlib.md5(password.encode()).hexdigest()    # CRYPT-001
    second = hashlib.sha1(first.encode()).hexdigest()      # CRYPT-002
    return second

# ── Insecure random for security values ──────────────────────────────────────
def generate_otp():
    otp = random.randint(100000, 999999)                   # CRYPT-003
    return otp

def generate_csrf_token():
    token = random.random()                                # CRYPT-003
    return hex(int(token * 10**15))

def generate_salt():
    salt = random.choice(["abc", "def", "ghi", "jkl"])    # CRYPT-003
    return salt

def generate_nonce():
    nonce = random.randrange(0, 2**32)                     # CRYPT-003
    return nonce

# ── Insecure endpoints ────────────────────────────────────────────────────────
PAYMENT_ENDPOINT   = "http://payments.internal.example.com/v2/charge"  # SEC-003
AUTH_SERVICE_URL   = "http://auth.example.com/token"                    # SEC-003
WEBHOOK_TARGET     = "http://hooks.example.com/notify"                  # SEC-003
