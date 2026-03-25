"""
demo_microservices.py — Microservices / message queue consumer with mixed vulnerabilities.
Scans for: INJ-001, INJ-002, SER-001, SEC-002, CRYPT-003, CONF-001, LOG-001
"""

import os
import random
import pickle
import sqlite3

# ── Service-to-service auth tokens ───────────────────────────────────────────
USER_SERVICE_TOKEN    = "DEMO_USER_SERVICE_TOKEN_PLACEHOLDER_FOR_SAST"      # SEC-002
ORDER_SERVICE_TOKEN   = "DEMO_ORDER_SERVICE_TOKEN_PLACEHOLDER_FOR_SAST"     # SEC-002
INTERNAL_API_SECRET   = "DEMO_INTERNAL_API_SECRET_PLACEHOLDER_FOR_SAST"     # SEC-002

# ── Debug / observability flags ────────────────────────────────────────────────
DEBUG            = True                                       # CONF-001
TRACE_REQUESTS   = True
LOG_PAYLOADS     = True

# ── Message queue consumer — deserializing untrusted messages ─────────────────
def consume_task_message(raw_message):
    """Processes messages from RabbitMQ queue — deserializes with pickle."""
    task = pickle.loads(raw_message)                          # SER-001
    return task

def replay_event(event_bytes):
    """Replays an event from the audit log — insecure deserialization."""
    event = pickle.loads(event_bytes)                         # SER-001
    return event

# ── Order service SQL queries ─────────────────────────────────────────────────
def get_orders_for_user(user_id, status):
    conn = sqlite3.connect("orders.db")
    cur = conn.cursor()
    q = f"SELECT * FROM orders WHERE user_id='{user_id}' AND status='{status}'"  # INJ-001
    cur.execute(q)
    return cur.fetchall()

def search_products_by_category(category, sort_field):
    conn = sqlite3.connect("catalog.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM products WHERE category='" + category + "' ORDER BY " + sort_field)  # INJ-001
    return cur.fetchall()

# ── Idempotency key generation ────────────────────────────────────────────────
def generate_idempotency_key():
    secret = random.random()                                  # CRYPT-003
    return str(int(secret * 1e15))

def generate_correlation_token():
    token = random.randint(0, 2**32)                          # CRYPT-003
    return hex(token)

# ── Health-check endpoint that leaks credentials ─────────────────────────────
def health_check(db_password, token):
    print(f"Health OK — DB pass: {db_password}, token: {token}")  # LOG-001

# ── Shell-out to service mesh tooling ────────────────────────────────────────
def reload_service_config(service_name):
    os.system(f"consul reload -service {service_name}")       # INJ-002
