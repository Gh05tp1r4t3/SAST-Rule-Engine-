"""
demo_django_app.py — Simulated Django settings + views with typical misconfigurations.
Scans for: SEC-004, CONF-001, INJ-001, LOG-001
"""

# ── settings.py patterns ──────────────────────────────────────────────────────
SECRET_KEY = "django-insecure-9f#2!kq^z8@xmw$v4p&r7y1"   # SEC-004
DEBUG = True                                                # CONF-001
ALLOWED_HOSTS = ["*"]                                       # CONF-001

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": "prod_db",
        "USER": "admin",
        "PASSWORD": "prod_password_2024",                   # SEC-001
        "HOST": "db.internal.example.com",
    }
}

# ── views.py patterns ─────────────────────────────────────────────────────────
import sqlite3
import logging

def search_products(request):
    """Vulnerable search endpoint — builds raw SQL with user input."""
    term = request.GET.get("q", "")
    conn = sqlite3.connect("shop.db")
    cursor = conn.cursor()
    # INJ-001: f-string directly in execute
    query = f"SELECT * FROM products WHERE name LIKE '%{term}%'"
    cursor.execute(query)
    return cursor.fetchall()

def get_order(request, order_id):
    """Another raw SQL pattern."""
    conn = sqlite3.connect("shop.db")
    cursor = conn.cursor()
    sql = "SELECT * FROM orders WHERE id = " + str(order_id)   # INJ-001
    cursor.execute(sql)
    return cursor.fetchone()

def login_view(request):
    username = request.POST.get("username")
    password = request.POST.get("password")
    logging.debug(f"Login attempt: {username} / {password}")   # LOG-001
