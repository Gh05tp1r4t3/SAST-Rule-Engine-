"""
demo_flask_api.py — Flask REST API with common security mistakes.
Scans for: SEC-001, SEC-002, INJ-003, LOG-001, ACL-001, CONF-001
"""

import os
import hashlib

# ── Hardcoded secrets ─────────────────────────────────────────────────────────
SECRET_KEY = "flask-secret-DEMO_SECRET_KEY_PLACEHOLDER"              # SEC-004
STRIPE_API_KEY = "DEMO_STRIPE_KEY_PLACEHOLDER_FOR_SAST_TESTING_ONLY"        # SEC-002
SENDGRID_API_KEY = "DEMO_SENDGRID_KEY_PLACEHOLDER_FOR_SAST_TESTING"         # SEC-002

# ── Eval-based calculator endpoint ───────────────────────────────────────────
def calculate_route(expression):
    """DO NOT do this — eval on user input."""
    result = eval(expression)                              # INJ-003
    return {"result": result}

# ── Weak password hashing ─────────────────────────────────────────────────────
def hash_user_password(password):
    return hashlib.md5(password.encode()).hexdigest()      # CRYPT-001

def verify_token_sha1(token):
    return hashlib.sha1(token.encode()).hexdigest()        # CRYPT-002

# ── Broken access control ─────────────────────────────────────────────────────
def admin_panel(user):
    assert user.role == "admin"                            # ACL-001
    return {"data": "sensitive admin data"}

def delete_user(current_user, target_user_id):
    # TODO: add authorization check                       # ACL-001
    pass

# ── Sensitive logging ─────────────────────────────────────────────────────────
def process_payment(card_number, token):
    print(f"Processing payment with token: {token}")      # LOG-001
    print(f"Card: {card_number}")

# ── Debug mode ────────────────────────────────────────────────────────────────
DEBUG = True                                               # CONF-001
