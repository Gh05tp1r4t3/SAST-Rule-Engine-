"""
demo_database.py — Database access layer with SQL injection across multiple DB libraries.
Scans for: INJ-001 (many patterns), SEC-001
"""

import sqlite3
import os

DB_PASSWORD = "db_root_password!"                         # SEC-001

# ── sqlite3 patterns ──────────────────────────────────────────────────────────
def find_user_by_email(email):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE email = '" + email + "'")  # INJ-001
    return cur.fetchall()

def find_user_by_name(name):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    query = "SELECT id, role FROM users WHERE name='%s'" % name        # INJ-001
    cur.execute(query)
    return cur.fetchone()

def search_logs(search_term, date):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    sql = f"SELECT * FROM audit_log WHERE message LIKE '%{search_term}%' AND date='{date}'"  # INJ-001
    cur.execute(sql)
    return cur.fetchall()

def delete_record(table, record_id):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("DELETE FROM %s WHERE id=%s" % (table, record_id))    # INJ-001
    conn.commit()

def update_user_role(user_id, new_role):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    statement = f"UPDATE users SET role = '{new_role}' WHERE id = {user_id}"  # INJ-001
    cur.execute(statement)
    conn.commit()

def raw_report_query(filter_col, filter_val):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    q = "SELECT * FROM reports WHERE " + filter_col + " = '" + filter_val + "'"  # INJ-001
    cur.execute(q)
    return cur.fetchall()
